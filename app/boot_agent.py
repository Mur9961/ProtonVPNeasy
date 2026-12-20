#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""boot_agent.py — ProtonVPNeasy 登录前后台守护（LaunchDaemon，root 运行）

为什么需要它：
    桌面程序（ui.py）必须进入用户的图形会话（Aqua）才能显示窗口，而图形会话
    只有在“登录之后”才存在。所以“登录前就连上 VPN”不能靠 LaunchAgent，
    只能是系统级 LaunchDaemon + 无界面进程。

职责：
    1. 开机（FileVault 解锁后、桌面登录前）读用户设置，按“自动最优”建立隧道；
    2. 桌面程序未运行时做健康检查、断线重连（遵循 AutoReconnect / AutoBest）；
    3. 桌面程序启动后（写 .gui-active 心跳）立即让位，不与其抢控制权；
    4. 用户在前台点“断开”会写 .manual-off，守护进程不会偷偷连回来。

启动方式（由 core.install_boot_agent 写入）：
    /Library/LaunchDaemons/com.protonvpneasy.bootagent.plist
"""
from __future__ import annotations

import fcntl
import json
import os
import pwd
import re
import signal
import socket
import subprocess
import sys
import time

APP_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP_DIR)

_STOP = False
OWNER = None
_T0 = time.time()


def _boot_time():
    try:
        out = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.boottime"],
                             capture_output=True, timeout=10).stdout.decode("utf-8", "replace")
        m = re.search(r"sec\s*=\s*(\d+)", out)
        return int(m.group(1)) if m else 0
    except Exception:
        return 0


def _early_log(msg):
    """在 import core 之前也能写日志：用来确认 launchd 究竟何时拉起我们。"""
    try:
        p = os.path.join(os.path.expanduser("~"), "Library", "Application Support",
                         "ProtonVPNeasy", "logs", "boot-agent.log")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            f.write("%s [BOOT] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def _resolve_user():
    """root 下 ~ 会指向 /var/root，必须先把 HOME 纠正为真实用户的家目录，
    否则 core 里的配置/服务器/日志目录全部会跑偏。"""
    global OWNER
    if os.geteuid() != 0:
        OWNER = (os.getuid(), os.getgid())
        return True
    name = (os.environ.get("PVNEASY_USER") or "").strip()
    if not name:
        home = os.environ.get("HOME", "")
        try:
            name = pwd.getpwuid(os.stat(home).st_uid).pw_name
        except Exception:
            name = ""
    try:
        pw = pwd.getpwnam(name)
    except Exception:
        return False
    os.environ["HOME"] = pw.pw_dir
    os.environ["USER"] = pw.pw_name
    os.environ["LOGNAME"] = pw.pw_name
    OWNER = (pw.pw_uid, pw.pw_gid)
    return True


if not _resolve_user():
    sys.stderr.write("boot_agent: 无法确定运行用户，退出\n")
    sys.exit(2)

BOOT_TS = _boot_time()
_early_log("进程启动 pid=%d euid=%d%s" % (
    os.getpid(), os.geteuid(),
    ("，开机后 %.0f 秒" % (_T0 - BOOT_TS)) if BOOT_TS else ""))

import core  # noqa: E402


def _on_signal(signum, frame):
    global _STOP
    _STOP = True


signal.signal(signal.SIGTERM, _on_signal)
signal.signal(signal.SIGINT, _on_signal)


def _chown(path):
    if not OWNER or os.geteuid() != 0:
        return
    try:
        os.chown(path, OWNER[0], OWNER[1])
    except Exception:
        pass


def _fix_owner():
    """把 root 写过的运行文件交还给用户，否则前台程序无法再改写它们。"""
    import glob
    paths = [core.AUTH_FILE, core.STATE_FILE, core.BOOT_STATE, core.LOG_FILE,
             os.path.join(core.LOG_DIR, "openvpn.log"),
             os.path.join(core.LOG_DIR, "openvpn.pid")]
    paths += glob.glob(os.path.join(core.CONFIG_DIR, "ovpn-run-*.ovpn"))
    paths += glob.glob(os.path.join(core.LOG_DIR, "probe_*.log"))
    for p in paths:
        _chown(p)


def _trim_log(path, limit=1024 * 512):
    try:
        if os.path.getsize(path) > limit:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()[-2000:]
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
    except Exception:
        pass


def _log(msg):
    line = "%s [BOOT] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        os.makedirs(os.path.dirname(core.BOOT_LOG), exist_ok=True)
        with open(core.BOOT_LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        _trim_log(core.BOOT_LOG)
    except Exception:
        pass
    try:
        print(line, flush=True)
    except Exception:
        pass


def _write_state(obj):
    try:
        os.makedirs(os.path.dirname(core.BOOT_STATE), exist_ok=True)
        tmp = core.BOOT_STATE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False)
        os.replace(tmp, core.BOOT_STATE)
        _chown(core.BOOT_STATE)
    except Exception:
        pass


def _wait_network(timeout=90, heartbeat=None):
    """等默认路由出现就返回。

    不再强求“能连通公网”：Wi-Fi 关联、DHCP 往往比登录慢十几秒，而 OpenVPN
    自己会无限重试（resolv-retry / ping-restart），所以只要有路由就先把进程拉起来，
    能省掉一段纯等待。
    """
    t0 = time.time()
    last_hb = 0.0
    while time.time() - t0 < timeout and not _STOP:
        try:
            if subprocess.run(["/sbin/route", "-n", "get", "default"],
                              capture_output=True, timeout=10).returncode == 0:
                return True
        except Exception:
            pass
        if heartbeat and time.time() - last_hb >= 3:
            last_hb = time.time()
            try:
                heartbeat()
            except Exception:
                pass
        time.sleep(1)
    return False


def _connect(settings, exclude="", fast=False):
    """选优并连接。返回 (ok, server_name, note)。

    fast=True：开机第一次先直连"上次可用"的节点，跳过全场延迟扫描，
    通常 2~3 秒就能建链；失败再退回完整选优。
    """
    if core.gui_marker_active():
        return False, "", "界面已启动，让出控制权"
    proto = (settings.get("Protocol") or "udp").lower()
    servers = core.get_server_inventory()
    if not servers:
        return False, "", "服务器清单为空"
    try:
        core.apply_latency_cache(servers)
    except Exception:
        pass

    if fast:
        name0, _p0 = core._read_state()
        cand = next((s for s in servers
                     if name0 and s.get("Name") == name0 and s.get("Name") != exclude), None)
        if cand is not None:
            if core.gui_marker_active():
                return False, name0, "界面已启动，让出控制权"
            _log("先直连上次可用节点 %s（跳过扫描，最快建链）" % name0)
            try:
                core.start_vpn(cand, proto)
                if core.wait_vpn_connected(45):
                    _fix_owner()
                    return True, name0, ""
            except Exception as e:
                _log("直连 %s 失败：%s" % (name0, e))
            _fix_owner()
            try:
                core.stop_vpn()
            except Exception:
                pass
            _log("上次节点不可用，改为完整选优")

    best = None
    if settings.get("AutoBest", True):
        try:
            best = core.select_best_server(servers, proto, top_n=8, exclude_name=exclude)
        except Exception as e:
            _log("选优出错：%s" % e)
    if best is None:
        name, _p = core._read_state()
        best = next((s for s in servers if s.get("Name") == name and s.get("Name") != exclude), None)
    if best is None:
        best = next((s for s in servers if s.get("Ip") and s.get("Name") != exclude), None)
    if best is None:
        return False, "", "没有可用服务器"
    name = best.get("Name", "")
    if core.gui_marker_active():
        return False, name, "界面已启动，让出控制权"
    try:
        _log("正在连接 %s [%s] ..." % (name, proto.upper()))
        core.start_vpn(best, proto)
    except Exception as e:
        _fix_owner()
        return False, name, "启动失败：%s" % e
    ok = False
    try:
        ok = core.wait_vpn_connected(45)
    except Exception:
        ok = False
    _fix_owner()
    if ok:
        return True, name, ""
    return False, name, "连接超时（见 openvpn.log）"


def main():
    core.initialize_app()

    lock_f = None
    try:
        lock_f = open(core.BOOT_LOCK, "w")
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except Exception:
        _log("已有守护进程在运行，退出")
        return 0
    _chown(core.BOOT_LOCK)

    settings = core.get_settings()
    if not settings.get("BootBeforeLogin"):
        # 不再直接退出：plist 里 KeepAlive 会把它重新拉起，形成无意义的反复启停。
        # 留在内存里待命，用户一勾选就能立刻接手。
        _log("未启用「开机即连（登录前）」，守护待命（每 60 秒复查设置）")
        try:
            os.remove(core.BOOT_STATE)
        except Exception:
            pass
        while not _STOP and not core.get_settings().get("BootBeforeLogin"):
            time.sleep(60)
        if _STOP:
            return 0
        settings = core.get_settings()
        _log("检测到「开机即连」已启用，守护开始工作")

    _log("守护启动 pid=%d user=%s%s" % (
        os.getpid(), os.environ.get("USER", "?"),
        ("，开机后 %.0f 秒" % (_T0 - BOOT_TS)) if BOOT_TS else ""))
    _write_state({"Pid": os.getpid(), "Ts": int(time.time()), "State": "starting",
                  "StartTs": int(_T0), "Gui": False, "Manual": False})

    # 每次开机重新开始：只在标记早于本次开机时间时清掉（避免崩溃重启后违背用户手动断开）
    try:
        if os.path.exists(core.MANUAL_OFF):
            bt = _boot_time()
            if not bt or os.path.getmtime(core.MANUAL_OFF) < bt:
                os.remove(core.MANUAL_OFF)
                _log("已清理上次开机遗留的“手动断开”标记")
    except Exception:
        pass

    if not _wait_network(90, heartbeat=lambda: _write_state(
            {"Pid": os.getpid(), "Ts": int(time.time()), "State": "starting",
             "StartTs": int(_T0), "Reason": "等待网络", "Gui": False, "Manual": False})):
        _log("等待网络超时，仍继续尝试连接")
    else:
        _log("网络已就绪")

    down_since = 0.0
    last_try = 0.0
    attempts = 0
    failed = ""
    first = True
    state = "starting"
    prev_state = ""
    server = ""
    reason = ""

    while not _STOP:
        try:
            # 每轮重读设置：用户在界面里改协议/开关后，守护无需重启即可跟随
            settings = core.get_settings()
            if not settings.get("BootBeforeLogin"):
                _log("设置里已关闭「开机即连」，守护转入待命")
                while not _STOP and not core.get_settings().get("BootBeforeLogin"):
                    _write_state({"Pid": os.getpid(), "Ts": int(time.time()), "State": "idle",
                                  "StartTs": int(_T0), "Gui": False, "Manual": False})
                    time.sleep(60)
                if _STOP:
                    break
                settings = core.get_settings()
                _log("检测到「开机即连」已启用，守护恢复工作")

            st = core.get_vpn_status()
            health = core.test_vpn_session_alive(st)
            gui = core.gui_marker_active()
            manual = os.path.exists(core.MANUAL_OFF)
            now = time.time()

            if health["Up"]:
                down_since = 0.0
                attempts = 0
                failed = ""
                state = "connected"
                server = st.get("Server") or ""
                reason = ""
            else:
                if not down_since:
                    down_since = now
                state = "disconnected"
                server = ""
                reason = health.get("Reason", "")

            # 前台程序在跑，或用户手动断开：只观察，不抢控制权
            if not health["Up"] and (gui or manual):
                state = "standby"

            # 首次（开机）连接是「开机即连」的本意，不受“断线自动重连”开关限制
            can_retry = (not health["Up"] and not gui and not manual
                         and (first or settings.get("AutoReconnect", True)))
            if can_retry:
                grace = 0 if first else 8
                wait = 8 if attempts < 5 else 30
                if now - down_since >= grace and now - last_try >= wait:
                    last_try = now
                    why = reason or ("刚启动" if first else "未知")
                    _log("未连接（%s），开始选优/重连（第 %d 次）" % (why, attempts + 1))
                    ok, name, note = _connect(settings, exclude=failed, fast=first)
                    first = False
                    if ok:
                        attempts = 0
                        failed = ""
                        down_since = 0.0
                        state = "connected"
                        server = name
                        _log("已连接：%s" % name)
                    elif "让出控制权" in note:
                        state = "standby"
                        _log("前台界面已接管，守护转为待命")
                    else:
                        attempts += 1
                        failed = name or failed
                        down_since = time.time()
                        state = "retrying"
                        _log("连接失败：%s %s" % (name or "-", note))

            if state == "standby" and prev_state != "standby":
                _log("待命中（%s）" % ("界面在运行" if gui else "用户已手动断开"))
            prev_state = state

            _write_state({"Pid": os.getpid(), "Ts": int(now), "State": state,
                          "Server": server, "Protocol": (settings.get("Protocol") or "udp"),
                          "Gui": gui, "Manual": manual, "Attempts": attempts,
                          "StartTs": int(_T0), "Reason": reason})
            _fix_owner()
        except Exception as e:
            _log("循环异常：%s" % e)
        time.sleep(5)

    try:
        _write_state({"Pid": 0, "Ts": int(time.time()), "State": "stopped"})
    except Exception:
        pass
    _log("守护退出")
    return 0


if __name__ == "__main__":
    sys.exit(main())
