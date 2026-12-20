# -*- coding: utf-8 -*-
"""
core.py - ProtonVPNeasy (macOS) 核心逻辑（功能层）
服务器清单 / 测速 / 选优 / OpenVPN 连接（免密码 sudo 一次性授权）/ 归档 / 局域网共享 / 日志

版本：1.2.0（macOS 版）
依赖的 OpenVPN 客户端软件（源码 / 开发机原始目录：/Users/macmini/Desktop/ProtonVPNeasy/openvpn）：
  - macOS：Tunnelblick-10.0.1-build-6570-macOS.dmg（程序自动查找 Tunnelblick 自带 openvpn）
  - Windows：OpenVPN-2.7.8-stable-amd64-Windows.msi
  两个安装包与说明已随仓库上传到 openvpn/ 目录，详见 openvpn/说明.txt。
  源码直接运行时，openvpn/ 目录需位于源码根目录（ROOT/openvpn）；打包为 .app 后位于 Resources/openvpn。
"""
from __future__ import annotations

APP_VERSION = "1.2.0"

import base64
import getpass
import glob as _glob
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta

APP_DIR = os.path.dirname(os.path.abspath(__file__))
_BUNDLE_RES = os.environ.get("PVNEASY_BUNDLE", "").strip()
if _BUNDLE_RES and os.path.isdir(_BUNDLE_RES):
    # 以独立 .app 运行：代码/素材/种子数据在 bundle（只读），可写数据在 Application Support
    ROOT = os.path.expanduser("~/Library/Application Support/ProtonVPNeasy")
    SEED_SERVERS = os.path.join(_BUNDLE_RES, "服务器")
    SEED_EXTRACT = os.path.join(_BUNDLE_RES, "提取工具")
    OVPN_DIR = os.path.join(_BUNDLE_RES, "openvpn")
else:
    # 开发模式：全部在程序目录内
    ROOT = os.path.dirname(APP_DIR)
    SEED_SERVERS = ""
    SEED_EXTRACT = ""
    OVPN_DIR = os.path.join(ROOT, "openvpn")
SERVER_ROOT = os.path.join(ROOT, "服务器")
DELETED_DIR = os.path.join(SERVER_ROOT, "已删除")
CONFIG_DIR = os.path.join(ROOT, "config")
LOG_DIR = os.path.join(ROOT, "logs")
LOG_FILE = os.path.join(LOG_DIR, "app.log")
SETTINGS_FILE = os.path.join(CONFIG_DIR, "settings.json")
AUTH_FILE = os.path.join(CONFIG_DIR, "openvpn-auth.txt")
AUTH_FILE2 = os.path.join(CONFIG_DIR, "openvpn-auth2.txt")
LATENCY_CACHE = os.path.join(CONFIG_DIR, "latency-cache.json")
STATE_FILE = os.path.join(CONFIG_DIR, "vpn-state.json")
EXTRACT_TOOL = os.path.join(ROOT, "提取工具")

_lock = threading.RLock()
_log_lock = threading.Lock()

_vpn_server = ""
_vpn_protocol = ""

COUNTRY_MAP = {
    "NL": "荷兰", "US": "美国", "JP": "日本", "SG": "新加坡", "CA": "加拿大",
    "MX": "墨西哥", "RO": "罗马尼亚", "CH": "瑞士", "PL": "波兰", "NO": "挪威",
    "DE": "德国", "FR": "法国", "GB": "英国", "AU": "澳大利亚", "BR": "巴西",
    "IN": "印度", "IT": "意大利", "SE": "瑞典", "ES": "西班牙", "HK": "香港",
    "TW": "台湾", "KR": "韩国", "CR": "哥斯达黎加", "IE": "爱尔兰", "AT": "奥地利",
    "BE": "比利时", "DK": "丹麦", "FI": "芬兰", "CZ": "捷克", "HU": "匈牙利",
    "IL": "以色列", "NZ": "新西兰", "ZA": "南非", "AR": "阿根廷", "CL": "智利",
    "CO": "哥伦比亚", "PE": "秘鲁", "PT": "葡萄牙", "SK": "斯洛伐克", "TR": "土耳其",
    "UA": "乌克兰", "AE": "阿联酋", "NG": "尼日利亚", "EG": "埃及", "MY": "马来西亚",
    "TH": "泰国", "VN": "越南", "ID": "印度尼西亚", "PH": "菲律宾", "PK": "巴基斯坦",
    "BD": "孟加拉", "LK": "斯里兰卡", "RS": "塞尔维亚", "BG": "保加利亚", "GR": "希腊",
    "EE": "爱沙尼亚", "LV": "拉脱维亚", "LT": "立陶宛",
}

DEFAULTS = {
    "Protocol": "udp", "LanPort": 7891, "AutoReconnect": True, "AutoBest": True,
    "DisconnectOnExit": True, "CloseBehavior": "exit", "AutoConnectBest": True,
    "AutoShareOnConnect": False, "AutoStartBoot": False, "StartMinimized": False,
    "BootBeforeLogin": False,
    "LocalSplitCN": False,
    "TzAutoSwitch": True,
    "DualAccount": True,
    "DualSecondServer": "",     # 副隧道服务器（空=跟主隧道同服务器；填节点名如 jp-free-13 则不同服务器聚合）
    "ProxyRateLimitMBps": 6.0,  # 代理总限速（MB/s，所有经代理连接合计；0=不限）
    "ProxyPerUplinkConcurrency": 1,  # 每个账号/隧道同时允许的并发连接数（1=一账号一并发；0=不限；仅聚合模式生效）
    "DualFailover": True,       # True=双账号智能切换（不聚合：一次只用一条隧道，被限速自动切号并重连）；False=聚合
    "ExtractPlatform": "both", "LanAlias": "pr.vpn",
}


# ---------------------------------------------------------------- 基础
def _seed_copy(src, dst):
    """首次运行：把 bundle 内的种子数据复制到可写数据目录（目标非空则跳过）。"""
    if not src or not os.path.isdir(src):
        return
    try:
        if os.path.isdir(dst):
            for n in os.listdir(dst):
                if not n.startswith(".") and n != "已删除":
                    return
    except Exception:
        return
    try:
        os.makedirs(dst, exist_ok=True)
        for root, dirs, files in os.walk(src):
            rel = os.path.relpath(root, src)
            target = dst if rel == "." else os.path.join(dst, rel)
            os.makedirs(target, exist_ok=True)
            for f in files:
                try:
                    shutil.copy2(os.path.join(root, f), os.path.join(target, f))
                except Exception:
                    pass
    except Exception:
        pass


def initialize_app():
    for d in (CONFIG_DIR, LOG_DIR):
        os.makedirs(d, exist_ok=True)
    if _BUNDLE_RES:
        _seed_copy(SEED_SERVERS, SERVER_ROOT)
        _seed_copy(SEED_EXTRACT, EXTRACT_TOOL)
    for d in (SERVER_ROOT, DELETED_DIR):
        os.makedirs(d, exist_ok=True)


def log(msg: str, level: str = "INFO"):
    line = "%s [%s] %s" % (datetime.now().strftime("%H:%M:%S"), level, msg)
    initialize_app()
    try:
        with _log_lock:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except Exception:
        pass
    return line


# ---------------------------------------------------------------- 设置（Keychain 优先，JSON 兜底）
def _keychain_add(account, value):
    try:
        r = subprocess.run(["security", "add-generic-password", "-U",
                            "-a", "ProtonVPNeasy", "-s", account, "-w", value],
                           capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _keychain_get(account):
    try:
        r = subprocess.run(["security", "find-generic-password",
                            "-a", "ProtonVPNeasy", "-s", account, "-w"],
                           capture_output=True, timeout=10)
        if r.returncode == 0:
            return r.stdout.decode("utf-8", "replace").rstrip("\n")
    except Exception:
        pass
    return ""


def _enc(t):
    return base64.b64encode(t.encode("utf-8")).decode("ascii") if t else ""


def _dec(t):
    try:
        return base64.b64decode(t).decode("utf-8") if t else ""
    except Exception:
        return ""


def get_settings():
    s = dict(DEFAULTS)
    o = {}
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                o = json.load(f)
            if isinstance(o, dict):
                for k in DEFAULTS:
                    if k in o:
                        s[k] = o[k]
        except Exception:
            pass
    s["OvpnUser"] = _dec(o.get("OvpnUserEnc", ""))
    s["OvpnPass"] = _dec(o.get("OvpnPassEnc", ""))
    s["OvpnUser2"] = _dec(o.get("OvpnUser2Enc", ""))
    s["OvpnPass2"] = _dec(o.get("OvpnPass2Enc", ""))
    return s


def save_settings(s):
    initialize_app()
    o = {k: s.get(k, DEFAULTS[k]) for k in DEFAULTS}
    o["OvpnUserEnc"] = _enc(s.get("OvpnUser", ""))
    o["OvpnPassEnc"] = _enc(s.get("OvpnPass", ""))
    o["OvpnUser2Enc"] = _enc(s.get("OvpnUser2", ""))
    o["OvpnPass2Enc"] = _enc(s.get("OvpnPass2", ""))
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(o, f, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- 服务器清单
def _read_ovpn_ports(path):
    ip, ports = "", []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^\s*remote\s+(\S+)\s+(\d+)", line)
                if m:
                    if not ip:
                        ip = m.group(1)
                    p = int(m.group(2))
                    if p not in ports:
                        ports.append(p)
    except Exception:
        pass
    return ip, ports


def get_server_inventory():
    if not os.path.isdir(SERVER_ROOT):
        return []
    entries = {}
    for name in sorted(os.listdir(SERVER_ROOT)):
        if re.match(r"^\d\d-", name) or name == "已删除":
            continue
        d = os.path.join(SERVER_ROOT, name)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".ovpn"):
                continue
            proto = "udp" if ".udp.ovpn" in fn else ("tcp" if ".tcp.ovpn" in fn else None)
            if not proto:
                continue
            sname = re.sub(r"\.protonvpn\.(udp|tcp)\.ovpn$", "", fn)
            key = name + "|" + sname
            if key not in entries:
                entries[key] = {"Country": name, "Name": sname, "Ip": "",
                                "UdpPorts": [], "TcpPorts": [], "UdpConfig": "", "TcpConfig": "",
                                "Latency": None, "Reachable": None, "Status": "未知"}
            s = entries[key]
            full = os.path.join(d, fn)
            if proto == "udp":
                s["UdpConfig"] = full
            else:
                s["TcpConfig"] = full
            ip, ports = _read_ovpn_ports(full)
            if ip:
                s["Ip"] = ip
            if proto == "udp":
                s["UdpPorts"] = ports
            else:
                s["TcpPorts"] = ports
    out = list(entries.values())
    out.sort(key=lambda x: (x["Country"], x["Name"]))
    return out


def server_config_path(server, protocol):
    return server["TcpConfig"] if protocol == "tcp" else server["UdpConfig"]


# ---------------------------------------------------------------- 提取结果导入
EXTRACT_COUNTRY_CN = {
    "PL": "波兰", "NL": "荷兰", "CA": "加拿大", "RO": "罗马尼亚", "US": "美国",
    "MX": "墨西哥", "NO": "挪威", "JP": "日本", "CH": "瑞士", "SG": "新加坡",
}


def _country_dir_for(cc):
    """服务器目录里的国家文件夹：优先复用已有 `CC-中文`，没有就新建。"""
    cc = (cc or "").upper()
    try:
        for name in sorted(os.listdir(SERVER_ROOT)):
            if name.upper().startswith(cc + "-") and os.path.isdir(os.path.join(SERVER_ROOT, name)):
                return name
    except Exception:
        pass
    cn = EXTRACT_COUNTRY_CN.get(cc, "")
    return (cc + "-" + cn) if cn else cc


def _deleted_filenames():
    """「已删除」归档区里出现过的文件名（小写），导入时尊重用户删过的配置。

    `下线-*` 子目录是提取后自动归档的「官方已下线」配置，不是用户主动删除的：
    如果该服务器以后重新出现在官方清单里，应当允许重新导入。
    """
    names = set()
    try:
        if os.path.isdir(DELETED_DIR):
            for root, dirs, fns in os.walk(DELETED_DIR):
                rel = os.path.relpath(root, DELETED_DIR)
                if any(part.startswith("下线-") for part in rel.split(os.sep)):
                    continue
                names.update(fn.lower() for fn in fns)
    except Exception:
        pass
    return names


def _read_official_manifest(src):
    """读提取工具写下的官方免费服务器清单，返回 (服务器名集合, 生成时间)。没有/不可信返回 (set(), '')。"""
    p = os.path.join(src, "官方清单.json")
    try:
        with open(p, "r", encoding="utf-8") as f:
            j = json.load(f)
        names = set()
        for n in j.get("servers") or []:
            m = re.match(r"^([A-Za-z]{2})-free#?(\d+)$", str(n).strip(), flags=re.I)
            if m:
                names.add("%s-free-%s" % (m.group(1).lower(), m.group(2)))
        if len(names) < 5:
            return set(), ""
        return names, str(j.get("generatedAt") or "")
    except Exception:
        return set(), ""


def prune_offline_servers(official, exclude=()):
    """把不在官方清单里的本地免费服务器配置移入「已删除/下线-时间戳」（可恢复）。

    只处理 `xx-free-N.protonvpn.(udp|tcp).ovpn` 这类免费服务器配置；非免费命名（自建/付费）
    一律不动。当前正在连接的服务器由 exclude 排除，避免把活连接的重连配置归档掉。
    返回 {"Pruned": 文件数, "Servers": [服务器名...]}。
    """
    initialize_app()
    res = {"Pruned": 0, "Servers": []}
    if not official:
        return res
    excl = set(x.lower() for x in exclude if x)
    paths, srv_seen = [], set()
    try:
        for name in sorted(os.listdir(SERVER_ROOT)):
            if name == "已删除" or re.match(r"^\d\d-", name):
                continue
            d = os.path.join(SERVER_ROOT, name)
            if not os.path.isdir(d):
                continue
            for fn in sorted(os.listdir(d)):
                m = re.match(r"^([A-Za-z]{2}-free-\d+)\.protonvpn\.(udp|tcp)\.ovpn$", fn, flags=re.I)
                if not m:
                    continue
                sname = m.group(1).lower()
                if sname in official or sname in excl:
                    continue
                paths.append(os.path.join(d, fn))
                srv_seen.add(sname)
    except Exception:
        pass
    if not paths:
        return res
    stamp = "下线-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    root = os.path.join(DELETED_DIR, stamp)
    for p in paths:
        try:
            country = os.path.basename(os.path.dirname(p))
            target = os.path.join(root, country, os.path.basename(p))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.move(p, target)
            try:
                os.utime(target, None)   # 归档时间从「移入时刻」算，别让旧 mtime 被 24 小时清理立刻删掉
            except Exception:
                pass
            res["Pruned"] += 1
        except Exception:
            pass
    res["Servers"] = sorted(srv_seen)
    if res["Pruned"]:
        log("已归档官方下线的旧服务器：%d 台 / %d 个配置（可在「已删除」恢复）"
            % (len(srv_seen), res["Pruned"]), "INFO")
    return res


def import_extracted_servers(src_root=None, prune=False):
    """把「一键提取」下载的 .ovpn 导入到界面读取的 服务器/ 目录。

    提取工具输出：<src>/<Windows|macOS>/<UDP|TCP>/<国家>/<US-FREE#38>.ovpn
    界面读取结构：服务器/<US-美国>/<us-free-38>.protonvpn.udp.ovpn
    两个平台各一份同样的配置，按 (服务器, 协议) 去重（macOS 优先）；
    已存在于「已删除」归档区的条目跳过，不复活用户删过的服务器。
    prune=True 时（仅在一次完整提取成功后）再按官方清单把本地已下线的旧配置归档。
    """
    initialize_app()
    src = src_root or os.path.join(ROOT, "下载", "免费服务器")
    result = {"Added": 0, "Updated": 0, "Same": 0, "SkippedDeleted": 0,
              "Failed": 0, "Total": 0, "Pruned": 0, "PrunedServers": []}
    if not os.path.isdir(src):
        return result
    deleted = _deleted_filenames()
    picked = {}  # (cc, sname, proto) -> (优先值, 源文件)
    for root, _, fns in os.walk(src):
        for fn in fns:
            if not fn.lower().endswith(".ovpn"):
                continue
            full = os.path.join(root, fn)
            parts = os.path.relpath(full, src).split(os.sep)
            low_dirs = [p.lower() for p in parts[:-1]]
            base = re.sub(r"\.ovpn$", "", fn, flags=re.I)
            m = re.match(r"^([A-Za-z]{2})-free#?(\d+)", base, flags=re.I)
            if not m:
                continue
            proto = "udp" if "udp" in low_dirs else ("tcp" if "tcp" in low_dirs else "")
            if not proto:
                ml = re.search(r"\.protonvpn\.(udp|tcp)$", base, flags=re.I)
                proto = ml.group(1).lower() if ml else ""
            if not proto:
                continue
            cc = m.group(1).upper()
            sname = "%s-free-%s" % (cc.lower(), m.group(2))
            key = (cc, sname, proto)
            prefer = 0 if "macos" in low_dirs else 1
            if key not in picked or prefer < picked[key][0]:
                picked[key] = (prefer, full)
    for (cc, sname, proto), (_, srcfile) in sorted(picked.items()):
        result["Total"] += 1
        fname = "%s.protonvpn.%s.ovpn" % (sname, proto)
        if fname.lower() in deleted:
            result["SkippedDeleted"] += 1
            continue
        try:
            with open(srcfile, "rb") as f:
                data = f.read()
            if len(data) < 500:
                result["Failed"] += 1
                continue
            d = os.path.join(SERVER_ROOT, _country_dir_for(cc))
            os.makedirs(d, exist_ok=True)
            dst = os.path.join(d, fname)
            if os.path.exists(dst):
                try:
                    with open(dst, "rb") as f:
                        if f.read() == data:
                            result["Same"] += 1
                            continue
                except Exception:
                    pass
                with open(dst, "wb") as f:
                    f.write(data)
                result["Updated"] += 1
            else:
                with open(dst, "wb") as f:
                    f.write(data)
                result["Added"] += 1
        except Exception:
            result["Failed"] += 1
    log("导入提取结果：新增 %d / 更新 %d / 未变化 %d / 跳过已删除 %d / 失败 %d（共 %d）"
        % (result["Added"], result["Updated"], result["Same"], result["SkippedDeleted"],
           result["Failed"], result["Total"]),
        "OK" if result["Failed"] == 0 else "WARN")
    if prune:
        official, _gen = _read_official_manifest(src)
        if not official:
            log("未找到有效的官方清单（官方清单.json），跳过下线服务器归档", "WARN")
        else:
            try:
                st = _read_state() or ("", "")
                cur = st[0] if isinstance(st, (tuple, list)) and st else ""
                pr = prune_offline_servers(official, exclude=(_vpn_server, cur))
                result["Pruned"] = pr["Pruned"]
                result["PrunedServers"] = pr["Servers"]
            except Exception as e:
                log("归档下线服务器失败：%s" % e, "WARN")
    return result


# ---------------------------------------------------------------- 延迟缓存 / 测速
def save_latency_cache(servers):
    initialize_app()
    items = [{"country": s["Country"], "name": s["Name"], "lat": s.get("Latency"),
              "ok": s.get("Reachable")} for s in servers
             if s.get("Latency") is not None or s.get("Reachable") is not None]
    try:
        with open(LATENCY_CACHE, "w", encoding="utf-8") as f:
            json.dump({"savedAt": datetime.now().isoformat(), "items": items}, f, ensure_ascii=False)
    except Exception:
        pass


def apply_latency_cache(servers, max_age_hours=48):
    if not os.path.exists(LATENCY_CACHE):
        return 0
    try:
        with open(LATENCY_CACHE, "r", encoding="utf-8") as f:
            o = json.load(f)
        if not o or not o.get("items"):
            return 0
        saved = o.get("savedAt")
        if saved:
            try:
                if datetime.fromisoformat(saved) < datetime.now() - timedelta(hours=max_age_hours):
                    return 0
            except Exception:
                pass
        m = {it["country"] + "|" + it["name"]: it for it in o["items"]}
        n = 0
        for s in servers:
            it = m.get(s["Country"] + "|" + s["Name"])
            if not it:
                continue
            s["Latency"] = it.get("lat")
            s["Reachable"] = bool(it.get("ok"))
            s["Status"] = "可达" if it.get("ok") else "不可达"
            n += 1
        return n
    except Exception:
        return 0


def measure_latency_batch(servers, port=443, timeout_ms=1500, bind_if=""):
    """测各服务器延迟。bind_if 指定物理网卡时绕过隧道（IP_BOUND_IF）。

    开启「本机分流」后，0/1 路由把默认出口劫持进 utun，此时若直接 connect
    探测的是「经当前隧道到目标服务器」的延迟，等于给所有节点加了同一段绕路，
    会把最优节点选错。绑定 en1 才能测得本地宽带的真实往返。
    """
    targets = [s for s in servers if s.get("Ip")]
    if not targets:
        return []
    results = [None] * len(targets)
    if_index = 0
    if bind_if:
        try:
            if_index = socket.if_nametoindex(bind_if)
        except Exception:
            if_index = 0

    def probe(i, s):
        t0 = time.time()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout_ms / 1000.0)
            if if_index:
                try:
                    # macOS IP_BOUND_IF：level 必须是 IPPROTO_IP(0)，选项号 25，
                    # 参数是 4 字节的接口索引（原来写成 SOL_SOCKET 层级，被静默忽略，
                    # 结果测的是「经当前隧道」的延迟）。
                    sock.setsockopt(socket.IPPROTO_IP, 25, struct.pack("I", if_index))
                except Exception:
                    pass
            sock.connect((s["Ip"], port))
            sock.close()
            results[i] = {"Name": s["Name"], "Country": s["Country"], "Ip": s["Ip"],
                          "Reachable": True, "Latency": int((time.time() - t0) * 1000)}
        except Exception:
            results[i] = {"Name": s["Name"], "Country": s["Country"], "Ip": s["Ip"],
                          "Reachable": False, "Latency": None}

    ts = [threading.Thread(target=probe, args=(i, s), daemon=True) for i, s in enumerate(targets)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout_ms / 1000.0 + 0.5)
    return [r for r in results if r is not None]


# ---------------------------------------------------------------- OpenVPN 检测 / 免密码授权
def find_openvpn():
    cands = []
    tb = "/Applications/Tunnelblick.app/Contents/Resources/openvpn"
    if os.path.isdir(tb):
        for v in sorted([d for d in os.listdir(tb) if d.startswith("openvpn-")], reverse=True):
            cands.append(os.path.join(tb, v, "openvpn"))
    cands += ["/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn", shutil.which("openvpn") or ""]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return ""


def find_tunnelblick():
    return os.path.isdir("/Applications/Tunnelblick.app")


def find_installer_dmg():
    if not os.path.isdir(OVPN_DIR):
        return ""
    d = _glob.glob(os.path.join(OVPN_DIR, "Tunnelblick*.dmg"))
    return d[0] if d else ""


def _run_admin(shell_cmd):
    esc = shell_cmd.replace("\\", "\\\\").replace('"', '\\"')
    script = 'do shell script "%s" with administrator privileges' % esc
    try:
        r = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=180)
        return r.returncode == 0, (r.stdout + r.stderr).decode("utf-8", "replace")
    except Exception as e:
        return False, str(e)


def has_passwordless_sudo(ovpn=None):
    ovpn = ovpn or find_openvpn()
    if not ovpn:
        return False
    try:
        if subprocess.run(["sudo", "-n", ovpn, "--version"], capture_output=True, timeout=15).returncode != 0:
            return False
        if subprocess.run(["sudo", "-n", "/usr/sbin/networksetup", "-listallnetworkservices"],
                          capture_output=True, timeout=15).returncode != 0:
            return False
        return True
    except Exception:
        return False


def setup_passwordless_sudo(ovpn=None):
    """一次性写入 sudoers NOPASSWD 规则：之后连 VPN 不再弹密码。"""
    ovpn = ovpn or find_openvpn()
    if not ovpn:
        return False, "未找到 openvpn"
    user = _current_user()
    rule = "%s ALL=(root) NOPASSWD: %s, /bin/kill, /usr/bin/pkill, /usr/sbin/networksetup, /usr/bin/killall, /sbin/pfctl, /sbin/route, /usr/sbin/sysctl, %s %s *\n" % (user, ovpn, sys.executable, _dns_script())
    b64 = base64.b64encode(rule.encode("utf-8")).decode("ascii")
    cmd = ("printf '%%s' '%s' | base64 -D > /tmp/protonvpneasy.sudoers && "
           "/usr/sbin/visudo -cf /tmp/protonvpneasy.sudoers && "
           "cp /tmp/protonvpneasy.sudoers /etc/sudoers.d/protonvpneasy && "
           "chmod 440 /etc/sudoers.d/protonvpneasy && rm -f /tmp/protonvpneasy.sudoers") % b64
    ok, out = _run_admin(cmd)
    verified = has_passwordless_sudo(ovpn)
    return verified, ("" if verified else out)


# ---------------------------------------------------------------- 认证 / 状态
def init_auth_file(user="", password=""):
    if not user:
        st = get_settings()
        user = st.get("OvpnUser", "")
        password = st.get("OvpnPass", "")
    if not user or not password:
        return None
    initialize_app()
    with open(AUTH_FILE, "w", encoding="ascii") as f:
        f.write(user + "\n" + password + "\n")
    return AUTH_FILE


def init_auth_file2(user="", password=""):
    """第二组账号的认证文件（副隧道用，与主隧道同服务器）。"""
    if not user:
        st = get_settings()
        user = st.get("OvpnUser2", "")
        password = st.get("OvpnPass2", "")
    if not user or not password:
        return None
    initialize_app()
    with open(AUTH_FILE2, "w", encoding="ascii") as f:
        f.write(user + "\n" + password + "\n")
    try:
        os.chmod(AUTH_FILE2, 0o600)
    except Exception:
        pass
    return AUTH_FILE2


def _read_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            o = json.load(f)
        return o.get("server", ""), o.get("protocol", "udp")
    except Exception:
        return "", "udp"


def _write_state(server, protocol):
    initialize_app()
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({"server": server, "protocol": protocol}, f)
    except Exception:
        pass


def _openvpn_pids():
    """所有 openvpn 进程 PID。"""
    pids = []
    try:
        out = subprocess.run(["ps", "-Aww", "-o", "pid=,command="], capture_output=True,
                             timeout=6).stdout.decode("utf-8", "replace")
    except Exception:
        return pids
    for line in out.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not m:
            continue
        pid, cmd = int(m.group(1)), m.group(2)
        if "openvpn" in cmd:
            pids.append(pid)
    return pids


def _pidfile():
    return os.path.join(LOG_DIR, "openvpn.pid")


def get_vpn_status():
    global _vpn_server, _vpn_protocol
    running = False
    pf = _pidfile()
    if os.path.exists(pf):
        try:
            pid = int(open(pf).read().strip())
            # root 启动的 openvpn 从普通用户 kill(pid,0) 会得到 EPERM，那也说明进程活着
            running = _pid_alive(pid)
        except Exception:
            running = False
    if not running:
        try:
            running = bool(_openvpn_pids())
        except Exception:
            running = False
    ip = ""
    if running:
        ip, _ = _parse_vpn_ip()
    srv, proto = _read_state()
    if srv:
        _vpn_server, _vpn_protocol = srv, proto
    return {"Running": running, "AdapterUp": bool(ip), "Ip": ip,
            "Server": _vpn_server, "Protocol": _vpn_protocol}


def test_vpn_session_alive(status=None):
    """判断真实隧道是否还活着。

    服务器失效时 OpenVPN 进程常常还在（ping-restart 重试），但 utun 适配器
    已经没有地址，因此不能再用 Running 作为“已连接”的依据。
    """
    st = status if status is not None else get_vpn_status()
    if not st.get("AdapterUp") or not st.get("Ip"):
        return {"Up": False, "Reason": "VPN 适配器已断开（服务器可能已失效）"}
    if not st.get("Running"):
        return {"Up": False, "Reason": "OpenVPN 进程已退出"}
    lp = os.path.join(LOG_DIR, "openvpn.log")
    if os.path.exists(lp):
        try:
            with open(lp, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 16384))
                text = f.read().decode("utf-8", "replace")
            lines = text.splitlines()[-40:]
        except Exception:
            lines = []
        last_ok = -1
        for i, line in enumerate(lines):
            if "Initialization Sequence Completed" in line:
                last_ok = i
        fatal = ("AUTH_FAILED", "Exiting due to fatal error", "Inactivity timeout",
                 "ping-exit", "SIGTERM", "SIGUSR1", "TLS Error",
                 "VERIFY ERROR", "Could not resolve", "Connection reset by peer")
        for line in lines[last_ok + 1:]:
            for marker in fatal:
                if marker in line:
                    return {"Up": False, "Reason": "OpenVPN 日志出现终止错误：" + marker}
    return {"Up": True, "Reason": ""}


def _run_quiet(args, timeout=6):
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout)
        return r.returncode, (r.stdout or b"").decode("utf-8", "replace"), \
            (r.stderr or b"").decode("utf-8", "replace")
    except Exception as e:
        return -1, "", str(e)


def _iface_exists(name):
    try:
        return subprocess.run(["/sbin/ifconfig", name], capture_output=True,
                              timeout=4).returncode == 0
    except Exception:
        return False


def _pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except PermissionError:
        return True         # root 进程从用户态探测会报 EPERM，存在即算活着
    except Exception:
        return False


def _secondary_claim_iface():
    """副隧道确实活着的接口名，用于把副接口从主接口候选里排除。

    必须同时核对 state 里的接口存在 + openvpn2.pid 指向的进程还在：
    只看 state 会在副隧道崩溃后留下脏记录，主隧道若复用了同一个 utun 编号，
    主接口就会被当成副接口排除掉。
    """
    try:
        iface = (_second_state_read().get("Iface") or "").strip()
        if not iface or not _iface_exists(iface):
            return ""
        try:
            pid = int(open(SECOND_PID).read().strip())
        except Exception:
            pid = 0
        return iface if pid and _pid_alive(pid) else ""
    except Exception:
        return ""


def _parse_vpn_ip():
    # 先定位主隧道自己的 utun：日志里 "Opened utun device utunN" 是最准的，
    # 不能靠「第一个有 10.x 地址的 utun」，多隧道时编号不可靠。
    lp = os.path.join(LOG_DIR, "openvpn.log")
    if os.path.exists(lp):
        try:
            txt = open(lp, "r", encoding="utf-8", errors="replace").read()
            units = re.findall(r"Opened utun device utun(\d+)", txt)
            if units:
                rc, out, _ = _run_quiet(["/sbin/ifconfig", "utun" + units[-1]])
                if rc == 0:
                    m = re.search(r"inet\s+(10\.\d{1,3}\.\d{1,3}\.\d{1,3})", out)
                    if m:
                        return m.group(1), True
        except Exception:
            pass
    # 再读实际接口（最可靠，避免把 PUSH 里的 netmask 当成 IP）；
    # 必须跳过副隧道的接口，否则主隧道正在重连时会把副隧道的 IP 当主隧道。
    try:
        sec = _secondary_claim_iface()
        txt = subprocess.run(["ifconfig"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        cur = ""
        for line in txt.splitlines():
            if re.match(r"^utun\d+", line):
                cur = line.split(":")[0]
            elif re.match(r"^\S", line):
                cur = ""
            elif cur and cur != sec:
                m = re.search(r"inet\s+(10\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                if m:
                    return m.group(1), True
    except Exception:
        pass
    # 日志兜底：跳过 255.x / 0.x 这类掩码
    lp = os.path.join(LOG_DIR, "openvpn.log")
    if os.path.exists(lp):
        try:
            txt = open(lp, "r", encoding="utf-8", errors="replace").read()
            for m in re.finditer(r"ifconfig\s+(?:utun\d+\s+)?(\d{1,3}(?:\.\d{1,3}){3})", txt):
                ip = m.group(1)
                if not ip.startswith("255.") and not ip.startswith("0.") and not ip.startswith("127."):
                    return ip, True
        except Exception:
            pass
    return "", False


def start_vpn(server, protocol):
    global _vpn_server, _vpn_protocol
    # 先校验，确认可以启动后再停止已有连接（避免“停了旧的、新的又起不来”）
    ovpn = find_openvpn()
    if not ovpn:
        raise RuntimeError("找不到 openvpn，请先安装 Tunnelblick（openvpn 目录内有 dmg）")
    cfg = server_config_path(server, protocol)
    if not cfg or not os.path.exists(cfg):
        raise RuntimeError("缺少 %s 配置：%s" % (protocol, server["Name"]))
    auth = init_auth_file()
    if not auth:
        raise RuntimeError("请先填写 OpenVPN 用户名和密码")
    if get_vpn_status()["Running"]:
        stop_vpn()
        time.sleep(0.8)
    initialize_app()
    logfile = os.path.join(LOG_DIR, "openvpn.log")
    pidfile = _pidfile()
    for f in (logfile, pidfile):
        try:
            if os.path.exists(f):
                os.remove(f)
        except Exception:
            pass
    # 预创建为用户所有，openvpn 以 root 写入后仍可被本程序读取
    for f in (logfile, pidfile):
        try:
            open(f, "w").close()
            os.chmod(f, 0o644)
        except Exception:
            pass
    if not has_passwordless_sudo(ovpn):
        ok, msg = setup_passwordless_sudo(ovpn)
        if not ok:
            raise RuntimeError("免密码授权未完成：%s" % msg)
    cfg = _sanitize_config(cfg)
    # 隧道 MTU：配置里是 tun-mtu 1500 + mssfix 0，UDP 封装后单包会到 ~1560 字节，
    # 超过以太网 1500 就被 IP 分片，而分片包一丢整个 TCP 段就废。
    # 实测 1400B 的 ICMP 丢包 3.3%、100B 为 0%，HTTPS 握手（3~4KB 证书）经常直接超时。
    # 注意：服务器会通过 PUSH_REPLY 下发 tun-mtu 1500 覆盖本地值（日志里的
    # "OPTIONS IMPORT: tun-mtu set to 1500"），必须用 pull-filter 忽略它才生效。
    args = ["sudo", "-n", ovpn, "--config", cfg, "--auth-user-pass", auth,
            "--pull-filter", "ignore", "tun-mtu",
            "--tun-mtu", "1400", "--mssfix", "1360",
            "--daemon", "--writepid", pidfile, "--log", logfile,
            "--ping", "10", "--ping-restart", "120", "--verb", "3"]
    r = subprocess.run(args, capture_output=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError("启动 openvpn 失败：" + r.stderr.decode("utf-8", "replace").strip())
    _vpn_server, _vpn_protocol = server["Name"], protocol
    _write_state(server["Name"], protocol)
    threading.Thread(target=_post_connect_dns, daemon=True).start()
    # 副隧道不在这里拉：以前这里开一个线程、界面心跳又开一个线程，
    # 两边同时 stop+start 会互相杀掉对方的握手，表现为「副隧道握手超时」。
    # 现在统一由界面在主隧道连上后调 start_second_tunnel（内部有全局锁 + 幂等）。
    return {"LogPath": logfile, "PidFile": pidfile}


def stop_vpn():
    try:
        stop_second_tunnel()
    except Exception:
        pass
    pidfile = _pidfile()
    ok = False
    if os.path.exists(pidfile):
        try:
            pid = int(open(pidfile).read().strip())
            subprocess.run(["sudo", "-n", "/bin/kill", str(pid)], capture_output=True, timeout=10)
            ok = True
        except Exception:
            pass
    try:
        for pid in _openvpn_pids():
            subprocess.run(["sudo", "-n", "/bin/kill", str(pid)], capture_output=True, timeout=10)
        ok = True
    except Exception:
        pass
    time.sleep(0.6)
    try:
        if os.path.exists(pidfile):
            os.remove(pidfile)
    except Exception:
        pass
    _write_state("", "")
    try:
        _proxy_mod().set_uplinks([])
    except Exception:
        pass
    try:
        restore_vpn_dns()
    except Exception:
        pass
    return ok


# ---------------------------------------------------------------- 双账号聚合（同服务器两条隧道）
# 两个账号各建一条到**同一台服务器**的隧道：
#   主隧道 照旧承载本机流量（0/1、128/1 → utunA），国内直连不受影响；
#   副隧道 只给局域网共享的代理按连接分摊，出口路由带 -ifscope，
#          仅对「显式绑定到该 utun 的 socket」生效，不会抢走主隧道和国内直连的路由。
SECOND_LOG = os.path.join(LOG_DIR, "openvpn2.log")
SECOND_PID = os.path.join(LOG_DIR, "openvpn2.pid")
SECOND_STATE = os.path.join(CONFIG_DIR, "second-tunnel.json")
SECOND_NETS = ("0/1", "128.0/1")
# 副隧道的启停/路由改动全局串行：界面心跳、启动接管、重连后的补建可能同时进来，
# 并发 stop+start 会把彼此正在握手的 openvpn 杀掉（日志里的「握手超时」多由此而来）。
_DUAL_LOCK = threading.RLock()


def has_second_account():
    st = get_settings()
    return bool((st.get("OvpnUser2") or "").strip() and (st.get("OvpnPass2") or "").strip())


def _second_pids():
    """副隧道进程：靠 --log openvpn2.log 区分，绝不误杀主隧道。

    先用 pgrep（轻、不依赖 ps 权限）；ps 仅在 pgrep 不可用时兜底。
    之前只靠 `ps -Aww -o pid=,command=`，ps 被环境限制时永远返回空，
    会把健康的副隧道判成未运行（聚合状态字消失、守卫反复重建）。
    """
    pids = []
    try:
        p = subprocess.run(["pgrep", "-f", "openvpn2.log"], capture_output=True, timeout=5)
        if p.returncode in (0, 1):
            for tok in p.stdout.decode("utf-8", "replace").split():
                if tok.isdigit() and int(tok) > 1:
                    pids.append(int(tok))
            return pids
    except Exception:
        pass
    try:
        out = subprocess.run(["ps", "-Aww", "-o", "pid=,command="], capture_output=True,
                             timeout=6).stdout.decode("utf-8", "replace")
    except Exception:
        return pids
    for line in out.splitlines():
        if "openvpn2.log" not in line:
            continue
        m = re.match(r"^\s*(\d+)", line)
        if m:
            pids.append(int(m.group(1)))
    return pids


def _second_state_read():
    try:
        with open(SECOND_STATE, "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def _second_state_write(d):
    initialize_app()
    try:
        with open(SECOND_STATE, "w", encoding="utf-8") as f:
            json.dump(d, f)
    except Exception:
        pass


def second_tunnel_iface():
    """副隧道的真实 utun 名：只读它自己的日志，避免和主隧道混淆。"""
    try:
        txt = open(SECOND_LOG, "r", encoding="utf-8", errors="replace").read()
        units = re.findall(r"Opened utun device utun(\d+)", txt)
        if units:
            return "utun" + units[-1]
    except Exception:
        pass
    return ""


def _del_second_routes(iface):
    """只删「确实带 ifscope」的那条。

    以前无条件 `route delete -net 0/1 -ifscope <副接口>`：副隧道那条没加成 scoped 时，
    这条命令会把主隧道同目标的 0/1、128/1 一起删掉，本机国外流量随即静默退回直连。
    """
    if not iface:
        return
    for net in SECOND_NETS:
        if _route_scoped_exists(net, iface):
            subprocess.run(["sudo", "-n", "/sbin/route", "-n", "delete", "-net", net,
                            "-ifscope", iface], capture_output=True, timeout=10)


def _vpn_gateway():
    """主隧道的内网网关（ProtonVPN 通常是 10.96.0.1）。"""
    try:
        out = subprocess.run(["/sbin/route", "-n", "get", "1.1.1.1"],
                             capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
        if m and m.group(1).startswith("10."):
            return m.group(1)
    except Exception:
        pass
    return ""


def _route_iface(args):
    """跑一次 `route -n get`，取出口接口名（args 是 get 后面的参数）。"""
    try:
        out = subprocess.run(["/sbin/route", "-n", "get"] + args,
                             capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        m = re.search(r"interface:\s*(\S+)", out)
        return m.group(1) if m else ""
    except Exception:
        return ""


def ensure_main_defaults():
    """主隧道默认路由自愈入口：全局串行，避免和副隧道路由注入互相踩。

    用带超时的取锁：心跳在主线程每 30 秒调一次，若此时后台正在握副隧道（最长 ~25 秒），
    宁可这轮跳过也不能卡住界面——正在建副隧道的那条线程自己会处理主路由。
    """
    if not _DUAL_LOCK.acquire(timeout=0.2):
        return 0
    try:
        return _ensure_main_defaults()
    finally:
        _DUAL_LOCK.release()


def _ensure_main_defaults():
    """主隧道的 0/1、128/1 是默认出口，被副隧道覆盖或被误删时必须补回来。

    丢了这两条的表象是「VPN 显示已连接、代理却全超时、本机流量静默退回直连」，
    很难一眼看出来，所以做成可反复调用的自愈检查（正常时只读，不写路由）。

    注意必须用 `-interface <utun>` 直接挂接口：带网关的写法要靠 10.96.0.0/16
    去递归解析网关，那条路由一旦也不在，内核会把默认路由挂到 en1（直连）上，
    表面加成功、实际仍然没走隧道。
    """
    try:
        if not get_vpn_status()["AdapterUp"]:
            return 0
        iface = _vpn_interface()
        if not iface:
            return 0
        sec = _secondary_claim_iface()
        if sec and iface == sec:
            return 0            # 主副接口撞名：宁可不动，也不能把默认路由挂到副隧道上
        fixed = 0
        # 隧道内网段（10.96.0.0/16）先补上，否则按网关加路由会被解析到物理网卡
        if _route_iface(["-net", "10.96.0.0/16"]) != iface:
            for verb in ("add", "change"):
                subprocess.run(["sudo", "-n", "/sbin/route", "-n", verb, "-net", "10.96.0.0/16",
                                "-interface", iface], capture_output=True, timeout=10)
                if _route_iface(["-net", "10.96.0.0/16"]) == iface:
                    fixed += 1
                    break
        for net in SECOND_NETS:
            if _route_iface(["-net", net]) == iface:
                continue
            # 先清掉指向错误接口的旧条目（add 会 File exists）
            if _route_iface(["-net", net]):
                subprocess.run(["sudo", "-n", "/sbin/route", "-n", "delete", "-net", net],
                               capture_output=True, timeout=10)
            for verb, extra in (("add", ["-interface", iface]),
                                ("add", ["10.96.0.1", "128.0.0.0"]),
                                ("change", ["-interface", iface])):
                subprocess.run(["sudo", "-n", "/sbin/route", "-n", verb, "-net", net] + extra,
                               capture_output=True, timeout=10)
                if _route_iface(["-net", net]) == iface:
                    fixed += 1
                    break
        if fixed:
            log("已恢复主隧道默认路由 %d 条（0/1、128/1 → %s）" % (fixed, iface), "WARN")
        return fixed
    except Exception:
        return 0


def _route_scoped_exists(net, iface):
    """必须按 ifscope 查，且要求 flags 里真有 IFSCOPE。

    只看 interface 不够：副隧道那条万一被写成普通路由，普通查询也会显示副接口，
    于是「看起来加成功了」，实际已经顶掉主隧道的默认路由。
    """
    try:
        out = subprocess.run(["/sbin/route", "-n", "get", "-net", net, "-ifscope", iface],
                             capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        m = re.search(r"interface:\s*(\S+)", out)
        f = re.search(r"flags:\s*<([^>]*)>", out)
        return bool(m and m.group(1) == iface and f and "IFSCOPE" in f.group(1).upper())
    except Exception:
        return False


def _add_second_routes(iface):
    """加带 -ifscope 的出口路由：只对绑定该 utun 的 socket 生效。

    绝不能退化成不带 scope 的写法——那会顶掉主隧道的 0/1，本机流量全跑到副隧道。
    判定不看 "File exists"（那说明和主隧道撞了、没加成），一律用「flags 含 IFSCOPE」
    的 ifscope 查询核对；万一已经写成普通路由、把主路由顶掉了，就地删掉并恢复主路由。
    """
    ok, detail = 0, []
    gw = _vpn_gateway() or "10.96.0.1"
    main_iface = _vpn_interface()
    variants = [
        ["-net", None, "-ifscope", iface],
        ["-net", None, "-interface", iface, "-ifscope", iface],
        ["-net", None, "-ifscope", iface, "-interface", iface],
        ["-net", None, gw, "-ifscope", iface],
    ]
    for net in SECOND_NETS:
        if _route_scoped_exists(net, iface):
            ok += 1
            continue
        for v in variants:
            args = [x if x is not None else net for x in v]
            p = subprocess.run(["sudo", "-n", "/sbin/route", "-n", "add"] + args,
                               capture_output=True, timeout=10)
            if _route_scoped_exists(net, iface):
                ok += 1
                break
            # 没加成 scoped 路由：最坏情况是写成了普通路由，把主隧道那条顶掉了
            plain = _route_iface(["-net", net])
            if plain and main_iface and plain != main_iface:
                subprocess.run(["sudo", "-n", "/sbin/route", "-n", "delete", "-net", net],
                               capture_output=True, timeout=10)
                detail.append("%s 被「%s」写成普通路由（出口 %s），已删除"
                              % (net, " ".join(args), plain))
                ensure_main_defaults()
            else:
                err = p.stderr.decode("utf-8", "replace").strip()
                detail.append("%s %s => %s" % (net, " ".join(args), err[:90] or "rc=%d" % p.returncode))
    if ok < len(SECOND_NETS):
        ensure_main_defaults()
    return ok, detail


def dual_status():
    st = _second_state_read()
    iface = st.get("Iface") or ""
    running = bool(_second_pids())
    # 进程在、接口在、scoped 路由也在才算真的可用；否则交给 _guard_dual_tunnel 重建
    healthy = bool(running and iface and _iface_exists(iface)
                   and _route_scoped_exists("0/1", iface))
    return {"Enabled": healthy, "Iface": iface,
            "Server": st.get("Server") or "", "Running": running,
            "Account2": has_second_account()}


def _find_openvpn_pid_by_log(logname, exclude=()):
    """按 openvpn 命令行里的日志文件名找对应进程 pid（pidfile 被旧进程退出时删掉时的兜底）。"""
    try:
        out = subprocess.run(["pgrep", "-f", logname], capture_output=True, timeout=5)
        txt = (out.stdout or b"").decode("utf-8", "replace")
    except Exception:
        txt = ""
    for tok in txt.split():
        try:
            p = int(tok)
        except Exception:
            continue
        if p not in exclude:
            return p
    return 0


def restart_main_only(server, protocol, wait=25):
    """只重连主隧道（账号 1），**不动副隧道进程与 scoped 路由**。
    智能切换模式专用：主账号被限速时先切到副隧道承载连接，再单独刷新主账号会话。
    返回 (ok, 新主接口名 或 错误说明)。"""
    global _vpn_server, _vpn_protocol
    with _DUAL_LOCK:
        ovpn = find_openvpn()
        if not ovpn:
            return False, "找不到 openvpn"
        cfg_src = server_config_path(server, protocol)
        if not cfg_src or not os.path.exists(cfg_src):
            return False, "缺少服务器配置"
        auth = init_auth_file()
        if not auth:
            return False, "缺少第一组 OpenVPN 账号"
        sec_pid = None
        try:
            sec_pid = int(open(SECOND_PID).read().strip())
        except Exception:
            sec_pid = None
        sec_iface0 = _second_state_read().get("Iface") or ""
        pidfile = _pidfile()
        old_pid = None
        try:
            old_pid = int(open(pidfile).read().strip())
        except Exception:
            old_pid = None
        if not old_pid:
            old_pid = _find_openvpn_pid_by_log("openvpn.log", exclude=((sec_pid or 0),))
        if not old_pid:
            return False, "找不到主隧道进程 pid"
        if not (sec_pid and old_pid == sec_pid):
            subprocess.run(["sudo", "-n", "/bin/kill", str(old_pid)], capture_output=True, timeout=10)
        # 必须等旧进程真的退出：OpenVPN 退出时会 unlink 自己的 pidfile，
        # 提前拉起新进程会被旧进程退出时把新 pidfile 删掉（之后就无法再定位主隧道进程）
        gone = False
        end = time.time() + 8
        while time.time() < end:
            if not _pid_alive(old_pid):
                gone = True
                break
            time.sleep(0.2)
        if not gone:
            subprocess.run(["sudo", "-n", "/bin/kill", "-9", str(old_pid)], capture_output=True, timeout=10)
            end = time.time() + 3
            while time.time() < end:
                if not _pid_alive(old_pid):
                    gone = True
                    break
                time.sleep(0.2)
        if not gone:
            return False, "主隧道旧进程未退出（pid=%s）" % old_pid
        time.sleep(0.2)
        logfile = os.path.join(LOG_DIR, "openvpn.log")
        for f in (logfile, pidfile):
            try:
                if os.path.exists(f):
                    os.remove(f)
            except Exception:
                pass
        for f in (logfile, pidfile):
            try:
                open(f, "w").close()
                os.chmod(f, 0o644)
            except Exception:
                pass
        cfg = _sanitize_config(cfg_src)
        args = ["sudo", "-n", ovpn, "--config", cfg, "--auth-user-pass", auth,
                "--pull-filter", "ignore", "tun-mtu",
                "--tun-mtu", "1400", "--mssfix", "1360",
                "--daemon", "--writepid", pidfile, "--log", logfile,
                "--ping", "10", "--ping-restart", "120", "--verb", "3"]
        r = subprocess.run(args, capture_output=True, timeout=30)
        if r.returncode != 0:
            return False, "主隧道重启失败：" + r.stderr.decode("utf-8", "replace").strip()
        _vpn_server, _vpn_protocol = server["Name"], protocol
        _write_state(server["Name"], protocol)
        deadline = time.time() + wait
        ok = False
        while time.time() < deadline:
            try:
                txt = open(logfile, "r", encoding="utf-8", errors="replace").read()
            except Exception:
                txt = ""
            if "Initialization Sequence Completed" in txt:
                ok = True
                break
            if "AUTH_FAILED" in txt or "Exiting due to fatal error" in txt:
                return False, "主隧道账号认证/初始化失败"
            time.sleep(0.5)
        if not ok:
            return False, "主隧道重连超时"
        new_iface = ""
        deadline2 = time.time() + 8
        while time.time() < deadline2:
            new_iface = _vpn_interface()
            if new_iface and (not sec_iface0 or new_iface != sec_iface0):
                break
            time.sleep(0.3)
        if not new_iface or (sec_iface0 and new_iface == sec_iface0):
            return False, "主隧道新接口异常：%s" % (new_iface or "?")
        # 自愈 pidfile（极端情况下被旧进程退出时删掉）：写回真实主进程 pid
        try:
            cur = 0
            try:
                cur = int(open(pidfile).read().strip())
            except Exception:
                cur = 0
            # 注意 root 的 openvpn 对普通用户触发 EPERM，必须用 _pid_alive 判断，
            # 否则每次重连都会误以为 pidfile 丢了、去 pgrep 重写一遍
            alive = bool(cur and _pid_alive(cur))
            if not alive:
                p = _find_openvpn_pid_by_log("openvpn.log", exclude=((sec_pid or 0),))
                if p:
                    with open(pidfile, "w") as f:
                        f.write(str(p))
                    os.chmod(pidfile, 0o644)
                    log("主隧道 pid 文件已恢复（pid=%d）" % p, "WARN")
        except Exception:
            pass
        ensure_main_defaults()
        threading.Thread(target=_post_connect_dns, daemon=True).start()
        log("主账号已重连：新接口 %s（副隧道保持不变）" % new_iface, "OK")
        return True, new_iface


def stop_second_tunnel():
    with _DUAL_LOCK:
        return _stop_second_tunnel()


def _stop_second_tunnel():
    st = _second_state_read()
    iface0 = st.get("Iface") or ""
    _del_second_routes(iface0)
    pids = _second_pids()
    for pid in pids:
        subprocess.run(["sudo", "-n", "/bin/kill", str(pid)], capture_output=True, timeout=10)
    if pids:
        # 必须等旧进程真的退出再拉起新进程：OpenVPN 退出时会 unlink 自己的 pidfile，
        # 提前拉起会让旧进程删掉新 pidfile（副隧道状态核对就找不到接口了）。
        deadline = time.time() + 5
        while time.time() < deadline:
            if not any(_pid_alive(p) for p in pids):
                break
            time.sleep(0.1)
        alive = [p for p in pids if _pid_alive(p)]
        if alive:
            for pid in alive:
                subprocess.run(["sudo", "-n", "/bin/kill", "-9", str(pid)], capture_output=True, timeout=10)
            deadline = time.time() + 3
            while time.time() < deadline and any(_pid_alive(p) for p in alive):
                time.sleep(0.1)
    try:
        if os.path.exists(SECOND_PID):
            os.remove(SECOND_PID)
    except Exception:
        pass
    _second_state_write({})
    try:
        lp = _proxy_mod()
        if hasattr(lp, "remove_uplink"):
            #智能切换模式下只摘掉副隧道，保留主隧道与当前活动状态
            lp.remove_uplink(iface0)
        else:
            lp.set_uplinks([])
    except Exception:
        pass
    return True


def start_second_tunnel(server, protocol, wait=25):
    """同服务器 + 第二组账号再建一条隧道，供代理分摊。返回 (ok, 说明)。

    全程持 _DUAL_LOCK 串行执行；同一服务器且接口/scoped 路由都健在时直接复用。
    """
    with _DUAL_LOCK:
        if not has_second_account():
            return False, "未填写第二组 OpenVPN 账号"
        # 主隧道没就绪时先等它：连上之前路由是空的，这时候建副隧道只会把状态搅乱
        deadline = time.time() + 8
        main_iface = ""
        while time.time() < deadline:
            try:
                if get_vpn_status()["AdapterUp"]:
                    main_iface = _vpn_interface()
                    if main_iface:
                        break
            except Exception:
                pass
            time.sleep(0.4)
        if not main_iface:
            return False, "主隧道尚未就绪"
        # 幂等：已经在跑、同服务器、副接口不是主接口、两条 scoped 路由都在 → 直接复用
        st0 = dual_status()
        sec0 = st0.get("Iface") or ""
        if (st0["Enabled"] and st0.get("Server") == server.get("Name")
                and sec0 and sec0 != main_iface
                and _route_scoped_exists("0/1", sec0)
                and _route_scoped_exists("128.0/1", sec0)):
            return True, sec0
        return _start_second_tunnel(server, protocol, wait, main_iface)


def _start_second_tunnel(server, protocol, wait, main_iface):
    ovpn = find_openvpn()
    cfg = server_config_path(server, protocol)
    if not ovpn or not cfg or not os.path.exists(cfg):
        return False, "缺少服务器配置"
    auth = init_auth_file2()
    if not auth:
        return False, "第二组账号不完整"
    stop_second_tunnel()
    initialize_app()
    for f in (SECOND_LOG, SECOND_PID):
        try:
            open(f, "w").close()
            os.chmod(f, 0o644)
        except Exception:
            pass
    # 复制一份再 sanitize：主副隧道各用各的 ovpn-run 文件，互不覆盖
    dual_src = os.path.join(CONFIG_DIR, "dual-" + os.path.basename(cfg))
    try:
        shutil.copyfile(cfg, dual_src)
    except Exception:
        return False, "无法复制配置文件"
    san = _sanitize_config(dual_src)
    args = ["sudo", "-n", ovpn, "--config", san, "--auth-user-pass", auth,
            "--route-nopull",
            "--pull-filter", "ignore", "tun-mtu",
            "--tun-mtu", "1400", "--mssfix", "1360",
            "--daemon", "--writepid", SECOND_PID, "--log", SECOND_LOG,
            "--ping", "10", "--ping-restart", "120", "--verb", "3"]
    r = subprocess.run(args, capture_output=True, timeout=30)
    if r.returncode != 0:
        return False, "副隧道启动失败：" + r.stderr.decode("utf-8", "replace").strip()
    deadline = time.time() + wait
    while time.time() < deadline:
        try:
            txt = open(SECOND_LOG, "r", encoding="utf-8", errors="replace").read()
        except Exception:
            txt = ""
        if "Initialization Sequence Completed" in txt:
            break
        if "AUTH_FAILED" in txt:
            stop_second_tunnel()
            return False, "第二组账号认证失败"
        if "Exiting due to fatal error" in txt:
            stop_second_tunnel()
            return False, "副隧道初始化失败"
        time.sleep(0.5)
    else:
        stop_second_tunnel()
        return False, "副隧道握手超时"
    iface = second_tunnel_iface()
    if not iface:
        stop_second_tunnel()
        return False, "副隧道未分配接口"
    # 副隧道开了之后主接口可能正好在重连/换名：重新确认，避免拿旧名字做安全检查
    cur_main = _vpn_interface()
    if cur_main and cur_main != main_iface:
        stop_second_tunnel()
        return False, "主隧道已切换，稍后重建副隧道"
    if iface == (cur_main or main_iface):
        stop_second_tunnel()
        return False, "副隧道与主隧道接口重名（%s）" % iface
    ensure_main_defaults()          # 注入前先把主隧道的 0/1、128/1 补齐
    n_ok, detail = _add_second_routes(iface)
    if n_ok < 2:
        _del_second_routes(iface)
        stop_second_tunnel()
        ensure_main_defaults()
        return False, "副隧道路由注入失败：" + (" | ".join(detail[:3]) or "未知原因")
    # 安全检查：主隧道的默认出口（0/1、128/1 的普通查询）必须仍在主接口上。
    # 以前只查 8.8.8.8，主路由一旦缺失，无论如何都会误报「抢占」。
    if main_iface:
        taken = [n for n in SECOND_NETS if _route_iface(["-net", n]) != main_iface]
        if taken:
            _del_second_routes(iface)
            stop_second_tunnel()
            ensure_main_defaults()
            return False, "副隧道抢占了主隧道路由（%s），已回滚并恢复主路由" % "、".join(taken)
    _second_state_write({"Iface": iface, "Server": server.get("Name"), "Ts": time.time()})
    return True, iface


def wait_vpn_connected(timeout_sec=25):
    lp = os.path.join(LOG_DIR, "openvpn.log")
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        time.sleep(0.5)
        if os.path.exists(lp):
            try:
                txt = open(lp, "r", encoding="utf-8", errors="replace").read()
                if "Initialization Sequence Completed" in txt:
                    return True
                if "Exiting due to fatal error" in txt or "AUTH_FAILED" in txt:
                    return False
            except Exception:
                pass
        st = get_vpn_status()
        if st["AdapterUp"] and st["Ip"]:
            return True
        if not st["Running"]:
            return False
    return False


def get_last_vpn_log_lines(count=6):
    lp = os.path.join(LOG_DIR, "openvpn.log")
    if not os.path.exists(lp):
        return []
    try:
        return open(lp, "r", encoding="utf-8", errors="replace").read().splitlines()[-count:]
    except Exception:
        return []


def _sanitize_config(cfg):
    """去掉 Windows 专属选项（block-outside-dns 等），生成 macOS openvpn 可用的副本。"""
    try:
        with open(cfg, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        out = []
        for line in lines:
            if re.match(r"^(block-outside-dns|register-dns|route-method)\b", line.strip(), re.I):
                continue
            out.append(line)
        dst = os.path.join(CONFIG_DIR, "ovpn-run-" + os.path.basename(cfg))
        with open(dst, "w", encoding="utf-8") as f:
            f.writelines(out)
        return dst
    except Exception:
        return cfg


def export_ovpn(server, protocol, dest, router_mode=False):
    """导出 .ovpn；router_mode=True 时生成路由器兼容版（单 remote + 443/TCP）。"""
    cfg = server.get("UdpConfig") if protocol == "udp" else server.get("TcpConfig")
    if not cfg or not os.path.exists(cfg):
        raise RuntimeError("找不到 %s 的 .ovpn 配置" % protocol)
    raw = open(cfg, "r", encoding="utf-8", errors="replace").read()
    if not router_mode:
        out = []
        for line in raw.splitlines(True):
            if re.match(r"^(block-outside-dns|register-dns|route-method)\b", line.strip(), re.I):
                continue
            out.append(line)
        with open(dest, "w", encoding="utf-8") as f:
            f.writelines(out)
        return dest
    # 路由器兼容：单 remote + TCP 443（或 UDP 1194），去掉 remote-random 等
    m = re.search(r"^remote\s+(\S+)", raw, re.M)
    ip = m.group(1) if m else ""
    ca = re.search(r"<ca>.*?</ca>", raw, re.S)
    tc = re.search(r"<tls-crypt>.*?</tls-crypt>", raw, re.S)
    proto = "tcp" if protocol == "tcp" else "udp"
    port = 443 if protocol == "tcp" else 1194
    lines = [
        "client", "dev tun", "proto %s" % proto, "remote %s %d" % (ip, port),
        "resolv-retry infinite", "nobind", "cipher AES-256-GCM",
        "remote-cert-tls server", "auth-user-pass", "persist-key", "persist-tun",
    ]
    if ca:
        lines.append(ca.group(0))
    if tc:
        lines.append(tc.group(0))
    with open(dest, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return dest


def system_dns_servers():
    """当前系统 DNS 列表。"""
    try:
        out = subprocess.run(["scutil", "--dns"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        return re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", out)
    except Exception:
        return []


def system_dns_is_vpn():
    """系统 DNS 是否指向 VPN 的 10.96.x 或本机分流中继（127.0.0.1）。"""
    s = system_dns_servers()
    return any(x.startswith("10.96.") for x in s) or any(x == "127.0.0.1" for x in s)


def _active_network_service():
    """找到有 IPv4 的物理网口对应的网络服务名（排除 VPN 的 utun）。"""
    ifaces = []
    try:
        txt = subprocess.run(["ifconfig"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        cur = ""
        for line in txt.splitlines():
            if re.match(r"^\S", line):
                cur = line.split(":")[0]
            elif cur and re.match(r"^\s+inet\s+\d", line) and not cur.startswith("utun") and not cur.startswith("lo"):
                if cur not in ifaces:
                    ifaces.append(cur)
    except Exception:
        ifaces = []
    if not ifaces:
        return ""
    try:
        out = subprocess.run(["networksetup", "-listallhardwareports"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        for block in out.split("\n\n"):
            m = re.search(r"Hardware Port:\s*(.+)", block)
            d = re.search(r"Device:\s*(\S+)", block)
            if m and d and d.group(1) in ifaces:
                return m.group(1).strip()
    except Exception:
        pass
    # 兜底：默认路由接口映射
    try:
        out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        m = re.search(r"interface:\s*(\S+)", out)
        if m:
            iface = m.group(1)
            out2 = subprocess.run(["networksetup", "-listallhardwareports"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
            for block in out2.split("\n\n"):
                if ("Device: %s" % iface) in block:
                    mm = re.search(r"Hardware Port:\s*(.+)", block)
                    if mm:
                        return mm.group(1).strip()
    except Exception:
        pass
    return ""


def set_vpn_dns(dns_list=None):
    """连接后把系统 DNS 换成干净解析（避免 DNS 污染导致 google/youtube 打不开）。"""
    dns_list = dns_list or ["10.96.0.1", "1.1.1.1"]
    svc = _active_network_service()
    if not svc:
        return False
    try:
        r = subprocess.run(["sudo", "-n", "/usr/sbin/networksetup", "-setdnsservers", svc] + dns_list,
                           capture_output=True, timeout=10)
        subprocess.run(["sudo", "-n", "/usr/bin/killall", "-HUP", "mDNSResponder"], capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _clear_proxy_dns_cache():
    """分流 DNS 一变，代理里缓存的旧地址（可能是污染结果）必须一起清掉。"""
    try:
        _proxy_mod().clear_dns_cache()
    except Exception:
        pass


def set_local_split_dns():
    """本机分流的 DNS：把系统 DNS 指向本机中继。

    中继先用路由器 DNS 解析（结果贴近本地、快），拿到结果后判断是不是国内 IP：
    是 → 用它；不是 → 再用 VPN DNS 重新解析一遍（避免污染、拿到正确海外节点）。
    这样 baidu.com 不会再被解析到百度海外节点。
    """
    svc = _active_network_service()
    if not svc:
        return False
    # 已经生效就别再折腾，重启中继会带来 1 秒左右的解析空窗；
    # 但中继脚本被更新过（mtime 变了）就必须重启，否则跑的还是旧代码。
    try:
        s = set(system_dns_servers())
        if split_dns_running() and "127.0.0.1" in s and len(s) >= 2:
            if _dns_stamp_read() == _dns_script_stamp():
                # 配置没变也要刷一次系统解析缓存：重连/换节点后 mDNSResponder 里
                # 可能还留着旧的解析结果（例如 baidu 被解析成 103.235.47.188 这个
                # 海外节点，走隧道访问要 4 秒，而正确的国内 IP 只要 0.12 秒）。
                try:
                    subprocess.run(["sudo", "-n", "/usr/bin/killall", "-HUP", "mDNSResponder"],
                                   capture_output=True, timeout=8)
                except Exception:
                    pass
                _clear_proxy_dns_cache()
                return True
    except Exception:
        pass
    if not has_dns_privileges():
        ok0, _msg = setup_passwordless_sudo()
        if not ok0 or not has_dns_privileges():
            return False
    cn = cn_list_path()
    if not (os.path.exists(cn) and os.path.getsize(cn) > 1000):
        cn = ""
    if not start_split_dns(cn_ip=cn):
        return False
    # 备用解析器：中继万一挂了，macOS 超时后会退到它，不至于整台机器断网
    dns_list = ["127.0.0.1"]
    try:
        gw = _lan_gateway()
        if gw:
            dns_list.append(gw)
    except Exception:
        pass
    try:
        r = subprocess.run(["sudo", "-n", "/usr/sbin/networksetup", "-setdnsservers", svc] + dns_list,
                           capture_output=True, timeout=10)
        subprocess.run(["sudo", "-n", "/usr/bin/killall", "-HUP", "mDNSResponder"],
                       capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def restore_vpn_dns():
    """断开后恢复 DHCP 自动 DNS。"""
    svc = _active_network_service()
    if not svc:
        return False
    try:
        r = subprocess.run(["sudo", "-n", "/usr/sbin/networksetup", "-setdnsservers", svc, "Empty"],
                           capture_output=True, timeout=10)
        subprocess.run(["sudo", "-n", "/usr/bin/killall", "-HUP", "mDNSResponder"], capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _post_connect_dns():
    """后台等隧道建立后设置 DNS。"""
    lp = os.path.join(LOG_DIR, "openvpn.log")
    deadline = time.time() + 25
    while time.time() < deadline:
        try:
            if os.path.exists(lp):
                txt = open(lp, "r", encoding="utf-8", errors="replace").read()
                if "Initialization Sequence Completed" in txt:
                    # 开了本机分流就走分流 DNS，否则会把国内解析又推回海外节点
                    split = False
                    try:
                        split = bool(get_settings().get("LocalSplitCN")) and local_split_status()["Enabled"]
                    except Exception:
                        split = False
                    if split:
                        ok = set_local_split_dns()
                        log("已保持分流 DNS（国内走路由器、国外走 VPN）：%s" % ("成功" if ok else "失败"),
                            "OK" if ok else "WARN")
                        # 新连接会重写 0/1 路由，已下发的国内直连段可能被一并清掉。
                        # 这里立刻核验并补回，避免重连后国内站点又绕道海外（延迟骤增）。
                        try:
                            if not split_routes_present():
                                log("本机分流路由在新连接中丢失，正在重新下发...", "WARN")
                                threading.Thread(target=enable_local_split, daemon=True).start()
                        except Exception:
                            pass
                        return
                    ok = set_vpn_dns()
                    log("已设置干净 DNS（10.96.0.1 / 1.1.1.1）：%s" % ("成功" if ok else "失败"), "OK" if ok else "WARN")
                    return
                if "AUTH_FAILED" in txt or "Exiting due to fatal error" in txt:
                    return
        except Exception:
            pass
        time.sleep(0.5)


def test_protocol_handshake(server, protocol, timeout_ms=8000):
    cfg = server_config_path(server, protocol)
    if not cfg or not os.path.exists(cfg):
        return {"Ok": False, "Note": "无配置", "Ms": 0}
    auth = init_auth_file()
    if not auth:
        return {"Ok": False, "Note": "缺少凭据", "Ms": 0}
    ovpn = find_openvpn()
    if not ovpn:
        return {"Ok": False, "Note": "无 openvpn", "Ms": 0}
    lp = os.path.join(LOG_DIR, "probe_%s_%s.log" % (server["Name"], protocol))
    try:
        if os.path.exists(lp):
            os.remove(lp)
    except Exception:
        pass
    cfg = _sanitize_config(cfg)
    args = [ovpn, "--config", cfg, "--dev", "null", "--ifconfig-noexec", "--route-noexec",
            "--route-nopull", "--auth-user-pass", auth, "--verb", "3", "--log", lp,
            "--connect-retry-max", "1", "--hand-window", "4", "--ping-exit", "6"]
    t0 = time.time()
    try:
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        return {"Ok": False, "Note": "启动失败", "Ms": 0}
    while (time.time() - t0) * 1000 < timeout_ms:
        time.sleep(0.25)
        if p.poll() is not None:
            break
        if os.path.exists(lp):
            try:
                txt = open(lp, "r", encoding="utf-8", errors="replace").read()
                if re.search(r"Peer Connection Initiated|Initialization Sequence Completed|AUTH_FAILED", txt):
                    break
            except Exception:
                pass
    ms = int((time.time() - t0) * 1000)
    try:
        if p.poll() is None:
            p.kill()
    except Exception:
        pass
    txt = ""
    if os.path.exists(lp):
        try:
            txt = open(lp, "r", encoding="utf-8", errors="replace").read()
        except Exception:
            pass
        try:
            os.remove(lp)
        except Exception:
            pass
    ok, note = False, "无响应"
    if "AUTH_FAILED" in txt:
        ok, note = True, "认证失败(链路通)"
    elif "Initialization Sequence Completed" in txt:
        ok, note = True, "完整连接"
    elif "Peer Connection Initiated" in txt:
        ok, note = True, "TLS 通过"
    elif "TLS: Initial packet from" in txt:
        ok, note = True, "有回应"
    return {"Ok": ok, "Note": note, "Ms": ms}


# ---------------------------------------------------------------- 时区选优
# 国家代码 → 该国「主时区」的 UTC 偏移（小时）。跨多时区的大国取覆盖主要人口/机房
# 的近似值；对「按本地时段错峰选服务器」这个目的已经足够。缺省的国家返回 None，
# 参与选优时按「时区未知」处理（不参与时区筛选，回退到纯延迟）。
COUNTRY_TZ_OFFSET = {
    "AF": 4.5, "AL": 1, "DZ": 1, "AD": 1, "AO": 1, "AR": -3, "AM": 4, "AU": 10,
    "AT": 1, "AZ": 4, "BH": 3, "BD": 6, "BY": 3, "BE": 1, "BO": -4, "BA": 1,
    "BR": -3, "BG": 2, "KH": 7, "CA": -5, "CL": -4, "CN": 8, "CO": -5,
    "CR": -6, "HR": 1, "CY": 2, "CZ": 1, "DK": 1, "DO": -4, "EC": -5, "EG": 2,
    "SV": -6, "EE": 2, "FI": 2, "FR": 1, "GE": 4, "DE": 1, "GR": 2, "GT": -6,
    "HK": 8, "HU": 1, "IS": 0, "IN": 5.5, "ID": 7, "IE": 0, "IL": 2, "IT": 1,
    "JP": 9, "JO": 3, "KZ": 6, "KE": 3, "KR": 9, "LV": 2, "LT": 2, "LU": 1,
    "MY": 8, "MT": 1, "MX": -6, "MD": 2, "MC": 1, "MN": 8, "ME": 1, "MA": 1,
    "MM": 6.5, "NP": 5.75, "NL": 1, "NZ": 12, "NG": 1, "MK": 1, "NO": 1, "PK": 5,
    "PA": -5, "PY": -4, "PE": -5, "PH": 8, "PL": 1, "PT": 0, "QA": 3, "RO": 2,
    "RU": 3, "SA": 3, "RS": 1, "SG": 8, "SK": 1, "SI": 1, "ZA": 2, "ES": 1,
    "LK": 5.5, "SE": 1, "CH": 1, "TW": 8, "TH": 7, "TR": 3, "UA": 2, "AE": 4,
    "GB": 0, "US": -5, "UY": -3, "UZ": 5, "VN": 7,
}


def _local_tz_offset():
    """本机时区相对 UTC 的小时偏移（自动读系统，跨 DST 时按当前时刻算）。"""
    try:
        # time.timezone 是「本地 = UTC - timezone/3600」的秒数，西半球为正
        off = -time.timezone / 3600.0
        if time.daylight and time.localtime().tm_isdst:
            off += 1.0
        return off
    except Exception:
        return None


def _country_tz_offset(country):
    """从 Country 字段（形如 'JP-日本'）提取国家代码并查 UTC 偏移；未知返回 None。"""
    if not country:
        return None
    code = str(country).split("-", 1)[0].strip().upper()
    return COUNTRY_TZ_OFFSET.get(code)


def _tz_distance(hours):
    """两时区偏移的「环向距离」，0~12 小时（12 = 正好地球对面）。"""
    if hours is None:
        return None
    d = abs(hours) % 24
    return min(d, 24 - d)


def tz_selection_rule():
    """根据本地当前时间返回选优倾向：
      ('near', off)   晚 20:00 后 → 选时区近似本机（差 0~3 小时）
      ('far',  off)   早 08:00 后 → 选与本机差约 12 时区（差 9~12 小时）
      None            其它时段 → 不按时区干预，纯延迟
    返回值里的 off 是本机 UTC 偏移。"""
    off = _local_tz_offset()
    if off is None:
        return None
    now = datetime.now()
    h = now.hour + now.minute / 60.0
    if h >= 20.0 or h < 8.0:
        return ("near", off)          # 晚 8 点后（含跨到凌晨）→ 同区/邻近
    if 8.0 <= h < 20.0:
        return ("far", off)           # 早 8 点后到晚上 → 错峰，选差 12 时区
    return None


def tz_rule_tag():
    """当前时段规则的稳定标识（'near' / 'far'），用于跨 20:00 / 08:00 的自动切换判定。

    只取模式名、不带偏移，这样 DST 变化不会误判成「时段切换」。
    """
    r = tz_selection_rule()
    return r[0] if r else ""


def _tz_rank_for(server, rule):
    """给定选优规则，返回该服务器的时区吻合度分值（越小越优先）；None=不参与时区筛选。"""
    if not rule:
        return None
    mode, off = rule
    s_off = _country_tz_offset(server.get("Country"))
    d = _tz_distance(s_off - off) if s_off is not None else None
    if d is None:
        return None
    if mode == "near":
        # 时区差越小越好；差 >3 小时视为不吻合，不参与时区优先
        return d if d <= 3 else None
    if mode == "far":
        # 越接近 12 小时越好；差 <6 小时视为不吻合
        return (12 - d) if d >= 6 else None
    return None


def select_best_server(servers, protocol, top_n=15, progress=None, exclude_name=""):
    pool = [s for s in servers
            if s.get("Ip") and server_config_path(s, protocol)
            and (not exclude_name or s.get("Name") != exclude_name)]
    if not pool:
        return None
    probes = measure_latency_batch(pool, 443, 1500, bind_if=_lan_iface())
    alive = sorted([p for p in probes if p["Reachable"]],
                   key=lambda p: p["Latency"] if p["Latency"] is not None else 999999)
    if progress:
        progress("延迟扫描完成：%d/%d 可达" % (len(alive), len(pool)))
    if not alive:
        return None
    # 时区选优：命中规则时，先筛「时区吻合」的节点，再在其中按延迟从低到高选
    rule = tz_selection_rule()
    ranked = []
    for c in alive[:top_n]:
        srv = next((s for s in pool if s["Name"] == c["Name"] and s["Country"] == c["Country"]), None)
        if not srv:
            continue
        r = _tz_rank_for(srv, rule)
        ranked.append((srv, c["Latency"] if c["Latency"] is not None else 999999, r))
    if rule and any(r is not None for _, _, r in ranked):
        # 有时区吻合的候选 → 时区优先（分值升序），区内延迟升序
        ranked.sort(key=lambda x: (x[2] if x[2] is not None else 999, x[1]))
        if progress:
            mode = "同区/邻近" if rule[0] == "near" else "错峰(差12时区)"
            progress("按时区选优（%s）：优先时区吻合节点" % mode)
    else:
        ranked.sort(key=lambda x: x[1])
    for srv, lat, _ in ranked:
        hs = test_protocol_handshake(srv, protocol, 6000)
        if hs["Ok"]:
            srv["Latency"] = lat
            srv["Reachable"] = True
            if progress:
                progress("选定 %s (%s ms, %s)" % (srv["Name"], lat, hs["Note"]))
            return srv
        if progress:
            progress("跳过 %s：%s" % (srv["Name"], hs["Note"]))
    return None


# ---------------------------------------------------------------- 归档区
def get_deleted_stats():
    initialize_app()
    if not os.path.isdir(DELETED_DIR):
        return {"Count": 0, "SizeMB": 0.0, "OldestHours": 0}
    files = []
    for root, _, fns in os.walk(DELETED_DIR):
        for fn in fns:
            p = os.path.join(root, fn)
            try:
                files.append((p, os.path.getmtime(p)))
            except Exception:
                pass
    size = sum(os.path.getsize(p) for p, _ in files if os.path.exists(p))
    oldest = min((mt for _, mt in files), default=None)
    hours = int((time.time() - oldest) / 3600) if oldest else 0
    return {"Count": len(files), "SizeMB": round(size / (1024 * 1024), 1), "OldestHours": hours}


def move_server_config_to_deleted(paths, stamp=""):
    initialize_app()
    stamp = stamp or datetime.now().strftime("%Y%m%d-%H%M%S")
    root = os.path.join(DELETED_DIR, stamp)
    moved = 0
    for p in paths:
        if not p or not os.path.exists(p):
            continue
        country = os.path.basename(os.path.dirname(p))
        target = os.path.join(root, country, os.path.basename(p))
        try:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.move(p, target)
            try:
                os.utime(target, None)   # 归档保留期从「移入时刻」算
            except Exception:
                pass
            moved += 1
        except Exception:
            pass
    return {"Moved": moved}


def remove_expired_deleted(hours=24, all_=False):
    initialize_app()
    if not os.path.isdir(DELETED_DIR):
        return {"Removed": 0}
    limit = time.time() - hours * 3600
    removed = 0
    for name in sorted(os.listdir(DELETED_DIR)):
        d = os.path.join(DELETED_DIR, name)
        if not os.path.isdir(d):
            continue
        try:
            stamp = datetime.strptime(name, "%Y%m%d-%H%M%S").timestamp()
        except Exception:
            stamp = os.path.getmtime(d)
        if all_ or stamp < limit:
            n = sum(len(fns) for _, _, fns in os.walk(d))
            try:
                shutil.rmtree(d)
                removed += n
            except Exception:
                pass
        else:
            for root, _, fns in os.walk(d):
                for fn in fns:
                    p = os.path.join(root, fn)
                    try:
                        if os.path.getmtime(p) < limit:
                            os.remove(p)
                            removed += 1
                    except Exception:
                        pass
    return {"Removed": removed}


def clear_deleted_all():
    return remove_expired_deleted(all_=True)


# ---------------------------------------------------------------- 系统代理 / 局域网 IP
def get_system_proxy_address():
    try:
        txt = subprocess.run(["scutil", "--proxy"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        for proto in ("HTTP", "HTTPS", "SOCKS"):
            m = re.search(r"%sProxy\s*:\s*1.*?%sPort\s*:\s*(\d+)" % (proto, proto), txt, re.S)
            if m:
                hm = re.search(r"%sProxy\s*:\s*([^\s]+)" % proto, txt)
                if hm:
                    return "%s:%s" % (hm.group(1), m.group(1))
    except Exception:
        pass
    return ""


def system_proxy_status():
    """当前活动网络服务的 HTTP 代理状态（用于界面勾选同步与退出清理）。"""
    svc = _active_network_service()
    d = {"Enabled": False, "Service": svc, "Host": "", "Port": 0}
    if not svc:
        return d
    try:
        out = subprocess.run(["networksetup", "-getwebproxy", svc],
                             capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        en = re.search(r"Enabled:\s*(\w+)", out)
        host = re.search(r"Server:\s*(\S+)", out)
        port = re.search(r"Port:\s*(\d+)", out)
        d["Enabled"] = bool(en and en.group(1).lower().startswith("y"))
        d["Host"] = host.group(1) if host else ""
        d["Port"] = int(port.group(1)) if port else 0
    except Exception:
        pass
    return d


def set_system_proxy(enable, port=7891, host="127.0.0.1"):
    """本机系统代理开关：开 = 当前活动网络服务的 HTTP/HTTPS 代理指向本机共享端口；
    关 = 关闭这两项系统代理。返回 (ok, 服务名或错误说明)。
    这样本机浏览器等跟随系统代理的应用也会走 7891（从而受总限速与双账号切换控制）。"""
    svc = _active_network_service()
    if not svc:
        return False, "找不到当前活动的网络服务"
    ns = "/usr/sbin/networksetup"
    try:
        if enable:
            cmds = [
                ["sudo", "-n", ns, "-setwebproxy", svc, host, str(int(port))],
                ["sudo", "-n", ns, "-setsecurewebproxy", svc, host, str(int(port))],
                ["sudo", "-n", ns, "-setwebproxystate", svc, "on"],
                ["sudo", "-n", ns, "-setsecurewebproxystate", svc, "on"],
            ]
        else:
            cmds = [
                ["sudo", "-n", ns, "-setwebproxystate", svc, "off"],
                ["sudo", "-n", ns, "-setsecurewebproxystate", svc, "off"],
            ]
        for c in cmds:
            r = subprocess.run(c, capture_output=True, timeout=10)
            if r.returncode != 0:
                err = (r.stderr or b"").decode("utf-8", "replace").strip()
                return False, err or ("networksetup 返回 %d" % r.returncode)
        return True, svc
    except Exception as e:
        return False, str(e)


def get_lan_ip_addresses():
    ips = []
    try:
        txt = subprocess.run(["ifconfig"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        cur = ""
        for line in txt.splitlines():
            if re.match(r"^\S", line):
                cur = line.split(":")[0]
            if cur.startswith("utun"):
                continue
            m = re.search(r"inet\s+(\d{1,3}(?:\.\d{1,3}){3})", line)
            if m:
                a = m.group(1)
                if not a.startswith("127.") and not a.startswith("169.254.") and a not in ips:
                    ips.append(a)
    except Exception:
        pass
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ips = [s.getsockname()[0]]
            s.close()
        except Exception:
            pass
    return ips


# ---------------------------------------------------------------- 局域网共享（lanproxy.py）
_proxy = None


def _proxy_mod():
    global _proxy
    if _proxy is None:
        import lanproxy
        _proxy = lanproxy
    return _proxy


def start_lan_share(port=7891):
    lp = _proxy_mod()
    vpn = get_vpn_status()
    up = "" if vpn["AdapterUp"] else get_system_proxy_address()
    lp.upstream_proxy = up
    lp.log_path = os.path.join(LOG_DIR, "lanproxy.log")
    lp.active_iface_file = os.path.join(CONFIG_DIR, "active-uplink.txt")
    # 代理总限速（单连接/并发合计上限）；每次启动共享都按当前设置重新下发
    try:
        lp.set_rate_limit(get_settings().get("ProxyRateLimitMBps", 0))
    except Exception as e:
        log("设置代理限速失败：%s" % e, "WARN")
    try:
        lp.set_per_uplink_conns(get_settings().get("ProxyPerUplinkConcurrency", 0))
    except Exception as e:
        log("设置每账号并发失败：%s" % e, "WARN")
    try:
        lp.set_failover(bool(get_settings().get("DualFailover", True)))
        lp.set_failover_callback(_dispatch_tunnel_failover)
    except Exception as e:
        log("设置双账号切换模式失败：%s" % e, "WARN")
    try:
        lp.clear_dns_cache()
    except Exception:
        pass
    # 上一个实例刚退出时端口可能还没被系统释放（EADDRINUSE），
    # 直接放弃会让「共享」一直处于关闭态，本机以外的设备就连不上了
    last = None
    for i in range(4):
        try:
            lp.start(port)
            last = None
            break
        except OSError as e:
            last = e
            if getattr(e, "errno", 0) != 48:
                raise
            time.sleep(1.2)
        except Exception as e:
            raise
    if last is not None:
        raise last
    # 共享重启后把双账号的两条隧道重新挂上（隧道可能建得比共享早）
    try:
        st = dual_status()
        if st["Enabled"]:
            lp.set_uplinks([_vpn_interface(), st["Iface"]])
    except Exception:
        pass
    return {"Port": port, "Running": lp.is_running(), "Upstream": up}


def stop_lan_share(port=7891):
    _proxy_mod().stop()


def set_lan_share_rate(mbps):
    """设置代理总限速（MB/s，0=不限）。立即生效于 7891 的所有连接（含已建立的）。"""
    try:
        val = max(0.0, float(mbps or 0))
    except Exception:
        val = 0.0
    _proxy_mod().set_rate_limit(val)
    return val


def set_lan_share_per_uplink(n):
    """设置每个上游账号的并发连接上限（1=一账号一并发；0=不限）。立即生效。"""
    try:
        val = max(0, int(n or 0))
    except Exception:
        val = 0
    _proxy_mod().set_per_uplink_conns(val)
    return val


def set_lan_share_failover(enabled):
    """切换双账号模式：True=主备智能切换（不聚合）；False=聚合。立即生效。"""
    ok = bool(enabled)
    _proxy_mod().set_failover(ok)
    return ok


_FAILOVER_HANDLER = None


def set_tunnel_failover_handler(fn):
    """界面启动时注册：代理检测到某账号被限速并切换后，回调 fn(old_iface, new_iface)。"""
    global _FAILOVER_HANDLER
    _FAILOVER_HANDLER = fn


def _dispatch_tunnel_failover(old_iface, new_iface):
    fn = _FAILOVER_HANDLER
    log("账号隧道 %s 被限速 → 已切换到 %s，需要重连旧账号" % (old_iface, new_iface), "WARN")
    if fn:
        try:
            fn(old_iface, new_iface)
        except Exception as e:
            log("故障切换回调异常：%s" % e, "WARN")




def get_lan_share_clients():
    raw = _proxy_mod().client_list()
    groups = {}
    for c in raw:
        groups.setdefault(c.get("Ip", ""), []).append(c)
    out = []
    for ip, items in groups.items():
        items.sort(key=lambda x: x.get("Since", ""))
        last = max(items, key=lambda x: x.get("LastAt", ""))
        out.append({"Ip": ip, "Connections": len(items), "Since": items[0].get("Since", ""),
                    "LastAt": last.get("LastAt", ""), "Target": last.get("Target", "") or "—",
                    "Requests": sum(int(x.get("Requests", 0)) for x in items)})
    out.sort(key=lambda x: x["Ip"])
    return out


def get_lan_share_upstream():
    if get_vpn_status()["AdapterUp"]:
        return {"Mode": "vpn", "Text": "VPN 隧道（直连外网）", "Proxy": ""}
    px = get_system_proxy_address()
    if px:
        return {"Mode": "proxy", "Text": "上游代理 " + px, "Proxy": px}
    return {"Mode": "direct", "Text": "直连（无 VPN、无代理，可能没有外网）", "Proxy": ""}


def sync_lan_share_upstream():
    lp = _proxy_mod()
    changed = []
    if not lp.is_running():
        return changed
    want = get_lan_share_upstream()["Proxy"]
    if lp.upstream_proxy != want:
        lp.upstream_proxy = want
        changed.append("上游 -> " + (want or "直连"))
        try:
            lp.clear_dns_cache()
        except Exception:
            pass
    return changed


# ---------------------------------------------------------------- 固定局域网地址（Bonjour 别名）
# 把 pr.vpn.local 这类固定名字发布到局域网，始终指向本机当前 LAN IP。
# 设备只要支持 mDNS（macOS / iOS / Windows 10 1803+ / Android 12+）就能直接用
# pr.vpn.local:端口 作代理，不用再记会变的 192.168.x.x。
_alias_lock = threading.Lock()
_alias_state = {"Name": "", "Host": "", "Ip": "", "Port": 0,
                "Running": False, "Err": "", "Proc": None}
_alias_stop = threading.Event()
_alias_thread = None


def normalize_alias(name):
    n = (name or "").strip().lower()
    n = re.sub(r"[^a-z0-9.\-]+", "-", n)
    n = re.sub(r"\.{2,}", ".", n)
    n = re.sub(r"-{2,}", "-", n)
    n = n.strip(".-")[:40]
    n = re.sub(r"\.local\.?$", "", n).strip(".-")
    return n or "pr.vpn"


def alias_host(name=None):
    nm = name if name is not None else _alias_state.get("Name")
    return normalize_alias(nm) + ".local"


def _lan_ip_for_alias():
    ips = get_lan_ip_addresses()
    for ip in ips:
        if ip.startswith("192.168.") or ip.startswith("10.") or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip):
            return ip
    return ips[0] if ips else ""


def _kill_proc(p):
    if not p:
        return
    try:
        p.terminate()
        p.wait(timeout=3)
    except Exception:
        try:
            p.kill()
        except Exception:
            pass


def _alias_reader(proc):
    try:
        for ln in proc.stdout:
            if "Name now registered" in ln:
                with _alias_lock:
                    _alias_state["Running"] = True
                    _alias_state["Err"] = ""
            elif "onflict" in ln or "Error" in ln or "error" in ln:
                with _alias_lock:
                    _alias_state["Err"] = ln.strip()[:200]
    except Exception:
        pass


def _alias_worker(name, port):
    host = normalize_alias(name) + ".local"
    while not _alias_stop.is_set():
        ip = _lan_ip_for_alias()
        if not ip:
            _alias_stop.wait(3)
            continue
        with _alias_lock:
            _alias_state.update({"Host": host, "Ip": ip, "Port": int(port),
                                 "Running": False, "Err": ""})
        proc = None
        try:
            proc = subprocess.Popen(
                ["/usr/bin/dns-sd", "-P", "ProtonVPNeasy", "_http._tcp", "local",
                 str(int(port)), host, ip],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, errors="replace", bufsize=1)
            with _alias_lock:
                _alias_state["Proc"] = proc
            threading.Thread(target=_alias_reader, args=(proc,), daemon=True).start()
            while not _alias_stop.is_set() and proc.poll() is None:
                if _lan_ip_for_alias() != ip:   # 换了网络：重新发布
                    break
                _alias_stop.wait(5)
        except Exception as e:
            with _alias_lock:
                _alias_state["Err"] = str(e)[:200]
        finally:
            with _alias_lock:
                _alias_state["Running"] = False
                _alias_state["Proc"] = None
            _kill_proc(proc)
        if not _alias_stop.is_set():
            _alias_stop.wait(1)


def start_alias(name=None, port=7891):
    """发布固定地址（如 pr.vpn → pr.vpn.local），失败时静默降级为 IP 访问。"""
    global _alias_thread
    stop_alias()
    nm = normalize_alias(name)
    _alias_stop.clear()
    with _alias_lock:
        _alias_state.update({"Name": nm, "Host": nm + ".local", "Ip": "",
                             "Port": int(port), "Running": False, "Err": "", "Proc": None})
    _alias_thread = threading.Thread(target=_alias_worker, args=(nm, int(port)), daemon=True)
    _alias_thread.start()
    t0 = time.time()
    while time.time() - t0 < 3:
        if get_alias_status()["Running"]:
            break
        time.sleep(0.2)
    return get_alias_status()


def stop_alias():
    global _alias_thread
    _alias_stop.set()
    with _alias_lock:
        proc = _alias_state.get("Proc")
        _alias_state["Proc"] = None
        _alias_state["Running"] = False
    _kill_proc(proc)
    t = _alias_thread
    if t is not None and t.is_alive() and t is not threading.current_thread():
        t.join(timeout=4)
    _alias_thread = None


def get_alias_status():
    with _alias_lock:
        st = {k: v for k, v in _alias_state.items() if k != "Proc"}
    st["Running"] = bool(st.get("Running")) and _alias_thread is not None and _alias_thread.is_alive()
    return st


def get_alias_address(port=None):
    """返回可直接给设备用的固定地址，例如 pr.vpn.local:7891；未发布时返回空。"""
    st = get_alias_status()
    if not st["Running"]:
        return ""
    p = port if port is not None else st.get("Port")
    return "%s:%s" % (st["Host"], p)


def _vpn_interface():
    """主隧道接口。只认主隧道日志里最后打开的 utun，并排除副隧道；猜不准就返回空，
    绝不能退回「第一个有 10.x 的 utun」——那会把副隧道当成主隧道，导致
    `ensure_main_defaults` 把默认路由挂到副接口上，主隧道随即被判定「被抢占」而反复重建。
    """
    try:
        sec = _secondary_claim_iface()
        ip = ""
        try:
            ip = get_vpn_status()["Ip"] or ""
        except Exception:
            ip = ""
        # 1) 主隧道自己的日志：每次连接都会重建 openvpn.log，最后一条就是当前这条
        try:
            txt = open(os.path.join(LOG_DIR, "openvpn.log"), "r",
                       encoding="utf-8", errors="replace").read()
            units = re.findall(r"Opened utun device utun(\d+)", txt)
            for u in reversed(units):
                name = "utun" + u
                if name == sec or not _iface_exists(name):
                    continue
                if ip:
                    rc, out, _ = _run_quiet(["/sbin/ifconfig", name])
                    if rc == 0 and re.search(r"inet\s+%s\b" % re.escape(ip), out):
                        return name
                else:
                    rc, out, _ = _run_quiet(["/sbin/ifconfig", name])
                    if rc == 0 and re.search(r"inet\s+10\.", out):
                        return name
        except Exception:
            pass
        # 2) 按 IP 匹配，跳过副隧道
        out = subprocess.run(["ifconfig"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        cur = ""
        for line in out.splitlines():
            if re.match(r"^utun\d+", line):
                cur = line.split(":")[0]
            elif re.match(r"^\S", line):
                cur = ""
            elif cur and cur != sec and ip and re.search(r"inet\s+%s\b" % re.escape(ip), line):
                return cur
    except Exception:
        pass
    return ""


def _lan_subnet():
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        cur = ""
        best = ""
        for line in out.splitlines():
            if re.match(r"^\S", line):
                cur = line.split(":")[0]
            elif cur.startswith("en") and "inet " in line and "netmask" in line:
                m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+)", line)
                if not m:
                    continue
                ip = m.group(1)
                mask = int(m.group(2), 16)
                parts = [int(x) for x in ip.split(".")]
                mp = [(mask >> (24 - 8 * i)) & 0xFF for i in range(4)]
                net = ".".join(str(parts[i] & mp[i]) for i in range(4))
                plen = bin(mask).count("1")
                best = "%s/%d" % (net, plen)
                if plen == 24:
                    return best
        return best
    except Exception:
        return ""


CN_LIST_URL = "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt"


def cn_list_path():
    return os.path.join(CONFIG_DIR, "china_ip.txt")


def fetch_cn_list(force=False):
    """下载并缓存国内 IP 段（供分流使用）。"""
    p = cn_list_path()
    if not force and os.path.exists(p) and os.path.getsize(p) > 1000:
        return p
    initialize_app()
    try:
        import urllib.request
        req = urllib.request.Request(CN_LIST_URL, headers={"User-Agent": "ProtonVPNeasy"})
        data = urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "replace")
        lines = [l.strip() for l in data.splitlines() if "/" in l and not l.startswith("#")]
        if len(lines) < 100:
            return ""
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return p
    except Exception:
        return ""


# ---------------------------------------------------------------- 本机分流（国内直连）
# 连上 VPN 后 OpenVPN 用 0/1 + 128.0/1 两条比 default 更具体的路由，把整台机器的出口
# 劫持进隧道，国内网站因此绕道海外（上海->美国->上海）。这里把国内网段重新指回局域网
# 网关：/8~/20 比 /1 更具体，于是本机国内流量直连、国外仍落进 0/1 走 VPN。
# 局域网设备用的是代理端口，不经过本机路由表，因此不受影响。
LOCAL_SPLIT_STATE = os.path.join(CONFIG_DIR, "local-split.json")
CN_SUPERNET_FILE = os.path.join(CONFIG_DIR, "cn-split-routes.txt")
# 这些地址即使被国内超网覆盖，也必须继续走隧道（本机 DNS 上游、公共 DNS）
LOCAL_SPLIT_KEEP_TUN = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"]


def build_cn_supernets(threshold=None, tail_prefix=None):
    """把国内 CIDR 列表合并成尽量少的**零误伤**网段。

    关键：只做「完整覆盖」的合并——仅当一个超网内的每个地址都属于国内段时才合并。
    绝不能用「覆盖率 xx% 就合并」的启发式：那样 1.0.0.0/8 会被整段划给国内，
    把 1.1.1.1（Cloudflare）等上亿海外地址一起拉进直连，国外站直接打不开。
    零误伤的代价是条数多（约 7000 条），单条约 1.6ms，串行下发约 12 秒，可接受。
    """
    src = fetch_cn_list()
    if not src:
        return []
    try:
        import ipaddress
        nets = []
        with open(src, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if "/" not in line or line.startswith("#"):
                    continue
                try:
                    n = ipaddress.ip_network(line, strict=False)
                except Exception:
                    continue
                if n.version == 4:
                    nets.append(n)
        if len(nets) < 100:
            return []
        chosen, remaining = [], set(nets)
        for L in range(8, 17):
            groups = {}
            for n in remaining:
                if n.prefixlen <= L:
                    continue
                groups.setdefault(n.supernet(new_prefix=L), []).append(n)
            for sup, kids in sorted(groups.items()):
                cover = sum(int(k.num_addresses) for k in kids)
                if cover == sup.num_addresses:  # 完整覆盖 → 零误伤，可安全合并
                    chosen.append(sup)
                    for k in kids:
                        remaining.discard(k)
        chosen += list(remaining)
        chosen.sort(key=lambda n: (int(n.network_address), n.prefixlen))
        initialize_app()
        with open(CN_SUPERNET_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(str(n) for n in chosen) + "\n")
        return [str(n) for n in chosen]
    except Exception:
        return []


def local_split_routes():
    try:
        with open(CN_SUPERNET_FILE, "r", encoding="utf-8") as f:
            return [l.strip() for l in f if "/" in l]
    except Exception:
        return []


# ---------------------------------------------------------------- 国内 IP 判定
_CN_RANGES = None
_CN_RANGE_LOCK = threading.Lock()


def _cn_ranges():
    """把 china_ip.txt 展开成 (start, end) 区间并排序，供 is_cn_ip 二分查找。"""
    global _CN_RANGES
    if _CN_RANGES is not None:
        return _CN_RANGES
    with _CN_RANGE_LOCK:
        if _CN_RANGES is not None:
            return _CN_RANGES
        out = []
        try:
            import ipaddress
            with open(cn_list_path(), "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if "/" not in line or line.startswith("#"):
                        continue
                    try:
                        n = ipaddress.ip_network(line, strict=False)
                    except Exception:
                        continue
                    if n.version == 4:
                        out.append((int(n.network_address), int(n.broadcast_address)))
        except Exception:
            out = []
        out.sort()
        _CN_RANGES = out
    return _CN_RANGES


def is_cn_ip(ip):
    """目的地是否在中国大陆网段内（用于代理决定走直连还是隧道）。"""
    try:
        r = _cn_ranges()
        if not r:
            return False
        v = int(__import__("ipaddress").ip_address(ip))
        lo, hi = 0, len(r) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            s, e = r[mid]
            if v < s:
                hi = mid - 1
            elif v > e:
                lo = mid + 1
            else:
                return True
        return False
    except Exception:
        return False



def has_route_privileges():
    try:
        return subprocess.run(["sudo", "-n", "/sbin/route", "-n", "get", "default"],
                              capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


def _split_state_read():
    try:
        with open(LOCAL_SPLIT_STATE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def local_split_status():
    st = _split_state_read()
    return {"Enabled": bool(st.get("Enabled")), "Count": len(st.get("Routes") or []),
            "Gateway": st.get("Gateway") or "", "Ts": float(st.get("Ts") or 0)}


def split_routes_present(sample=8):
    """核验分流路由**是否真的还在路由表里**（不能只信 local-split.json）。

    VPN 重连时 OpenVPN 会重写 0/1、128/1，之前下发过的国内路由会一并丢失；
    而状态文件仍是 Enabled=True、条数也没变，程序就以为分流还在、永远不重放，
    表现就是「国内网站又开始绕道海外、延迟变大」。这里抽样 route get 做真实核验。
    """
    st = _split_state_read()
    routes = st.get("Routes") or []
    if not routes:
        return False
    try:
        import ipaddress
        step = max(1, len(routes) // sample)
        picks = [routes[i] for i in range(0, len(routes), step)][:sample]
        up = checked = 0
        for r in picks:
            try:
                n = ipaddress.ip_network(r, strict=False)
            except Exception:
                continue
            ip = str(n.network_address + 1) if n.num_addresses > 2 else str(n.network_address)
            p = subprocess.run(["/sbin/route", "-n", "get", ip],
                               capture_output=True, timeout=5)
            m = re.search(r"interface:\s*(\S+)", p.stdout.decode("utf-8", "replace"))
            if not m:
                continue
            checked += 1
            if not m.group(1).startswith("utun"):
                up += 1
        return checked > 0 and up >= max(1, (checked + 1) // 2)
    except Exception:
        return False


def enable_local_split():
    """把国内网段指向局域网网关。返回 (是否成功, 说明)。"""
    gw = _lan_gateway()
    if not gw:
        return False, "找不到局域网网关（确认 WiFi/网线已连）"
    st0 = _split_state_read()
    if st0.get("Enabled") and st0.get("Gateway") and st0.get("Gateway") != gw:
        # 换了网络（网关变了）：旧路由指向已不存在的网关，必须先清掉再重加
        disable_local_split()
    routes = local_split_routes() or build_cn_supernets()
    if not routes:
        return False, "国内 IP 段获取失败（需要联网下载一次）"
    # 路由集发生变化（例如修正了超网误伤）时必须先清掉旧条目，
    # 否则旧的宽网段会残留，继续把海外地址拉进直连。
    if st0.get("Enabled") and st0.get("Routes") and st0.get("Routes") != routes:
        log("国内网段清单已更新（%d -> %d 条），重放下发"
            % (len(st0.get("Routes") or []), len(routes)), "INFO")
        disable_local_split()
    if not has_route_privileges():
        ok0, msg0 = setup_passwordless_sudo()
        if not ok0 or not has_route_privileges():
            return False, "需要一次管理员授权（写入 route 免密）：" + (msg0 or "")
    okn = 0

    def _plen(r):
        try:
            return int(str(r).split("/")[1])
        except Exception:
            return 32

    # 大网段优先：/8~/13 覆盖了绝大多数国内访问，先下发可让国内站点在几秒内恢复直连，
    # 细碎网段随后补齐。否则逐条 sudo route add（约 8ms/条）要等一分钟以上，
    # 这段时间里国内网站仍在绕道海外。
    ordered = sorted(routes, key=_plen)
    CHUNK = 250
    for i in range(0, len(ordered), CHUNK):
        part = ordered[i:i + CHUNK]
        script = "n=0; " + "".join(
            "if /sbin/route -n add -net %s %s >/dev/null 2>&1; then n=$((n+1)); "
            "elif /sbin/route -n change -net %s %s >/dev/null 2>&1; then n=$((n+1)); fi; "
            % (r, gw, r, gw) for r in part) + 'echo "N=$n"'
        batch_ok = False
        try:
            p = subprocess.run(["sudo", "-n", "/bin/sh", "-c", script],
                               capture_output=True, timeout=120)
            m = re.search(rb"N=(\d+)", p.stdout)
            if m:
                okn += int(m.group(1))
                batch_ok = True
        except Exception:
            batch_ok = False
        if not batch_ok:
            # 批量执行失败时退回逐条，保证路由一定配上
            for r in part:
                p = subprocess.run(["sudo", "-n", "/sbin/route", "-n", "add", "-net", r, gw],
                                   capture_output=True, timeout=10)
                err = p.stderr.decode("utf-8", "replace")
                if p.returncode == 0 or "File exists" in err or "already in table" in err:
                    okn += 1
    # 保护地址显式拉回隧道：1.1.1.1 落在 1.0.0.0/8 里，不拉回来本机 DNS 会跑到直连
    utun = _vpn_interface()
    keep = []
    if utun:
        for ip in LOCAL_SPLIT_KEEP_TUN:
            p = subprocess.run(["sudo", "-n", "/sbin/route", "-n", "add", "-host", ip,
                                "-interface", utun], capture_output=True, timeout=10)
            if p.returncode == 0 or "File exists" in p.stderr.decode("utf-8", "replace"):
                keep.append(ip)
    dns_ok = False
    try:
        dns_ok = set_local_split_dns()
    except Exception:
        dns_ok = False
    initialize_app()
    with open(LOCAL_SPLIT_STATE, "w", encoding="utf-8") as f:
        json.dump({"Enabled": True, "Gateway": gw, "Routes": routes,
                   "KeepTun": keep, "Dns": dns_ok, "Ts": time.time()}, f)
    log("本机分流已应用：%d 条国内网段直连（网关 %s，DNS 中继 %s）"
        % (okn, gw, "已切换" if dns_ok else "未启用"), "OK" if okn else "WARN")
    return okn > 0, "已应用 %d 条国内网段，DNS %s" % (okn, "已分流" if dns_ok else "未分流")


def disable_local_split():
    st = _split_state_read()
    for r in (st.get("Routes") or []):
        subprocess.run(["sudo", "-n", "/sbin/route", "-n", "delete", "-net", r],
                       capture_output=True, timeout=10)
    for ip in (st.get("KeepTun") or []):
        subprocess.run(["sudo", "-n", "/sbin/route", "-n", "delete", "-host", ip],
                       capture_output=True, timeout=10)
    # 先恢复 DNS 再停中继，避免中间出现「DNS 指向已死进程」的空窗
    try:
        if get_vpn_status()["AdapterUp"]:
            set_vpn_dns()
        else:
            restore_vpn_dns()
    except Exception:
        pass
    try:
        stop_split_dns()
    except Exception:
        pass
    try:
        os.remove(LOCAL_SPLIT_STATE)
    except Exception:
        pass
    return True


def _lan_iface():
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        cur = ""
        for line in out.splitlines():
            if re.match(r"^\S", line):
                cur = line.split(":")[0]
            elif cur.startswith("en") and "inet " in line and "netmask" in line:
                return cur
    except Exception:
        pass
    return ""


def _lan_gateway():
    svc = _active_network_service()
    if svc:
        try:
            out = subprocess.run(["networksetup", "-getinfo", svc], capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
            m = re.search(r"Router:\s*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        except Exception:
            pass
    sub = _lan_subnet()
    if sub:
        return sub.split("/")[0].rsplit(".", 1)[0] + ".1"
    return ""


def has_tun_privileges():
    try:
        a = subprocess.run(["sudo", "-n", "/sbin/pfctl", "-s", "info"], capture_output=True, timeout=10).returncode
        b = subprocess.run(["sudo", "-n", "/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"], capture_output=True, timeout=10).returncode
        return a == 0 and b == 0
    except Exception:
        return False


def _gw_state_file():
    return os.path.join(CONFIG_DIR, "gateway.json")


def gateway_status():
    st = {}
    try:
        with open(_gw_state_file(), "r", encoding="utf-8") as f:
            st = json.load(f)
    except Exception:
        st = {}
    on = False
    if st.get("Enabled"):
        try:
            r = subprocess.run(["sudo", "-n", "/sbin/pfctl", "-a", "com.apple/pvneasy", "-s", "nat"],
                               capture_output=True, timeout=10)
            on = r.returncode == 0 and b"nat on" in r.stdout
        except Exception:
            on = False
    return {"Enabled": on, "Utun": st.get("Utun", ""), "Subnet": st.get("Subnet", "")}


def _dns_script():
    return os.path.join(APP_DIR, "dns_split.py")


def _dns_pidfile():
    return os.path.join(CONFIG_DIR, "dns_split.pid")


DNS_STAMP = os.path.join(CONFIG_DIR, "dns_split.stamp")
DNS_ARGS = os.path.join(CONFIG_DIR, "dns-relay-args.json")


def _dns_args_read():
    try:
        with open(DNS_ARGS, "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def _dns_args_write(d):
    try:
        with open(DNS_ARGS, "w", encoding="utf-8") as f:
            json.dump(d, f)
    except Exception:
        pass


def _dns_script_stamp():
    try:
        return str(int(os.path.getmtime(_dns_script())))
    except Exception:
        return ""


def _dns_stamp_read():
    try:
        return open(DNS_STAMP, "r", encoding="utf-8").read().strip()
    except Exception:
        return ""


def _dns_stamp_write():
    try:
        with open(DNS_STAMP, "w", encoding="utf-8") as f:
            f.write(_dns_script_stamp())
    except Exception:
        pass


def has_dns_privileges():
    try:
        r = subprocess.run(["sudo", "-n", sys.executable, _dns_script(), "--check"],
                           capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


_dns_probe_cache = {"ts": 0.0, "ok": False}


def _dns_udp_probe(host="www.google.com", timeout=0.8):
    """直接问一次 127.0.0.1:53，确认中继真的在服务（pidfile 可能已失真）。"""
    try:
        qid = int(time.time() * 1000) & 0xFFFF
        q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        for part in host.split("."):
            b = part.encode()
            q += bytes([len(b)]) + b
        q += b"\x00" + struct.pack(">HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(q, ("127.0.0.1", 53))
            data, _ = s.recvfrom(1500)
        finally:
            s.close()
        return len(data) >= 12 and data[:2] == struct.pack(">H", qid)
    except Exception:
        return False


def dns_relay_ok(timeout=0.8, cache=5.0):
    now = time.time()
    if now - _dns_probe_cache["ts"] < cache:
        return _dns_probe_cache["ok"]
    ok = _dns_udp_probe(timeout=timeout)
    _dns_probe_cache["ts"] = now
    _dns_probe_cache["ok"] = ok
    return ok


def split_dns_running():
    try:
        pid = int(open(_dns_pidfile()).read().strip())
    except Exception:
        pid = 0
    if pid:
        try:
            os.kill(pid, 0)
            return True
        except PermissionError:
            # 中继以 root 运行，普通用户 kill(0) 会拿到 EPERM —— 这代表它还活着
            return True
        except Exception:
            pass
    # pidfile 指向已退出的实例（并发启动/绑定失败时会互相覆盖），用真实查询兜底
    return dns_relay_ok()


def start_split_dns(domestic=None, foreign="10.96.0.1", port=53, cn_ip=""):
    domestic = domestic or _lan_gateway() or "192.168.5.1"
    active_file = os.path.join(CONFIG_DIR, "active-uplink.txt")
    want = {"domestic": domestic, "foreign": foreign, "port": port,
            "script": _dns_script_stamp(), "active": active_file}
    # 参数没变且中继确实在服务 → 直接复用。盲目重启会带来解析空窗，
    # 端口被上一个实例占着时新实例还会绑定失败（DNS 于是被反复回退到 DHCP）。
    if split_dns_running() and _dns_args_read() == want:
        return True
    stop_split_dns()
    script = _dns_script()
    if not os.path.exists(script):
        return False
    initialize_app()
    pidfile = _dns_pidfile()
    try:
        os.remove(pidfile)
    except Exception:
        pass
    argv = [sys.executable, script,
            "--port=%d" % port, "--domestic=" + domestic,
            "--foreign=" + foreign, "--pidfile=" + pidfile,
            "--active-iface-file=" + active_file]
    if cn_ip:
        argv.append("--cn-ip=" + cn_ip)
    try:
        subprocess.Popen(["sudo", "-n"] + argv,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        return False
    for _ in range(30):
        time.sleep(0.1)
        if split_dns_running():
            _dns_stamp_write()
            _dns_args_write(want)
            return True
    return False


def stop_split_dns():
    try:
        pid = int(open(_dns_pidfile()).read().strip())
        subprocess.run(["sudo", "-n", "/bin/kill", str(pid)], capture_output=True, timeout=10)
    except Exception:
        pass
    # pidfile 可能失真（多个实例互相覆盖），按脚本路径清掉残留实例，
    # 否则旧实例一直占着 53，新实例绑定失败，DNS 会被反复回退到 DHCP。
    try:
        subprocess.run(["sudo", "-n", "/usr/bin/pkill", "-f", _dns_script()],
                       capture_output=True, timeout=8)
    except Exception:
        pass
    try:
        os.remove(_dns_pidfile())
    except Exception:
        pass
    _dns_args_write({})


def flush_dns_cache(restart_relay=True):
    """清掉系统解析缓存与中继的进程内缓存。

    mDNSResponder 会记住旧的解析结果（例如被污染的 google 地址），只改配置
    不刷缓存的话浏览器还会连着旧 IP 报证书错误；中继自己的缓存 TTL 60 秒，
    重启最干净。浏览器自身的 host cache 需用户重启浏览器或清 host cache。
    """
    out = {"System": False, "Relay": False}
    if restart_relay:
        try:
            if split_dns_running():
                cn = cn_list_path()
                if not (os.path.exists(cn) and os.path.getsize(cn) > 1000):
                    cn = ""
                out["Relay"] = bool(start_split_dns(cn_ip=cn))
        except Exception:
            out["Relay"] = False
    try:
        r = subprocess.run(["sudo", "-n", "/usr/bin/killall", "-HUP", "mDNSResponder"],
                           capture_output=True, timeout=10)
        out["System"] = (r.returncode == 0)
    except Exception:
        out["System"] = False
    try:
        _clear_proxy_dns_cache()
    except Exception:
        pass
    return out


def gateway_rules(utun, subnet, split=False):
    """生成网关模式的 pf 规则；返回 (规则文本, 是否启用分流)。"""
    if split:
        cn = fetch_cn_list()
        lan_if = _lan_iface() or "en1"
        router = _lan_gateway() or "192.168.5.1"
        if cn:
            rules = ('table <cn> persist file "%s"\n'
                     "nat on %s inet from %s to !<cn> -> (%s)\n"
                     "pass in route-to (%s %s) inet from %s to <cn> keep state\n"
                     "pass inet from %s to any keep state\n"
                     "pass inet from any to %s keep state\n") % (
                cn, utun, subnet, utun, lan_if, router, subnet, subnet, subnet)
            return rules, True
    rules = ("nat on %s inet from %s to any -> (%s)\n"
             "pass inet from %s to any keep state\n"
             "pass inet from any to %s keep state\n") % (utun, subnet, utun, subnet, subnet)
    return rules, False


def enable_gateway(split=False):
    """网关模式：设备把网关指向本机，所有流量（含 UDP）经本机 VPN。"""
    vpn = get_vpn_status()
    if not vpn["AdapterUp"]:
        raise RuntimeError("请先连接 VPN")
    utun = _vpn_interface()
    if not utun:
        raise RuntimeError("找不到 VPN 隧道接口（utun）")
    subnet = _lan_subnet()
    if not subnet:
        raise RuntimeError("找不到局域网网段")
    if not has_tun_privileges() or not has_dns_privileges():
        ok, msg = setup_passwordless_sudo()
        if not ok:
            raise RuntimeError("需要一次管理员授权（写入 pfctl/sysctl/DNS 免密）：" + (msg or ""))
    initialize_app()
    orig_fwd = "0"
    try:
        r0 = subprocess.run(["sudo", "-n", "/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"],
                            capture_output=True, timeout=10)
        orig_fwd = (r0.stdout.decode("utf-8", "replace").strip() or "0")
    except Exception:
        pass
    rules, split = gateway_rules(utun, subnet, split)
    rp = os.path.join(CONFIG_DIR, "gateway-pf.conf")
    with open(rp, "w", encoding="utf-8") as f:
        f.write(rules)
    for cmd in (
        ["sudo", "-n", "/usr/sbin/sysctl", "-w", "net.inet.ip.forwarding=1"],
        ["sudo", "-n", "/sbin/pfctl", "-a", "com.apple/pvneasy", "-f", rp],
        ["sudo", "-n", "/sbin/pfctl", "-E"],
    ):
        r = subprocess.run(cmd, capture_output=True, timeout=20)
        if r.returncode != 0:
            raise RuntimeError("执行失败：%s %s" % (" ".join(cmd), r.stderr.decode("utf-8", "replace")[:200]))
    try:
        start_split_dns()
    except Exception:
        pass
    with open(_gw_state_file(), "w", encoding="utf-8") as f:
        json.dump({"Enabled": True, "Utun": utun, "Subnet": subnet,
                   "OrigForwarding": orig_fwd, "Split": split}, f)
    return {"Utun": utun, "Subnet": subnet, "Split": split}


def disable_gateway():
    try:
        stop_split_dns()
    except Exception:
        pass
    st = {}
    try:
        with open(_gw_state_file(), "r", encoding="utf-8") as f:
            st = json.load(f)
    except Exception:
        st = {}
    had = bool(st.get("Enabled"))
    try:
        subprocess.run(["sudo", "-n", "/sbin/pfctl", "-a", "com.apple/pvneasy", "-F", "all"],
                       capture_output=True, timeout=15)
    except Exception:
        pass
    if had:
        try:
            subprocess.run(["sudo", "-n", "/sbin/pfctl", "-X"], capture_output=True, timeout=15)
        except Exception:
            pass
    orig = st.get("OrigForwarding", "0") or "0"
    try:
        subprocess.run(["sudo", "-n", "/usr/sbin/sysctl", "-w", "net.inet.ip.forwarding=%s" % orig],
                       capture_output=True, timeout=15)
    except Exception:
        pass
    try:
        os.remove(_gw_state_file())
    except Exception:
        pass
    return True


def get_lan_share_status():
    lp = _proxy_mod()
    return {"Running": lp.is_running(), "Clients": lp.client_count()}


# ---------------------------------------------------------------- 登录前后台守护（LaunchDaemon）
# 说明：LaunchAgent 只在用户登录后运行；要在登录前建立隧道，必须是系统级
# LaunchDaemon（/Library/LaunchDaemons）+ 无界面的 boot_agent.py。
BOOT_LABEL = "com.protonvpneasy.bootagent"
BOOT_PLIST = "/Library/LaunchDaemons/%s.plist" % BOOT_LABEL
BOOT_STATE = os.path.join(CONFIG_DIR, "boot-agent.json")
BOOT_LOG = os.path.join(LOG_DIR, "boot-agent.log")
BOOT_OUT = os.path.join(LOG_DIR, "boot-agent.out")
BOOT_LOCK = os.path.join(CONFIG_DIR, "boot-agent.lock")
GUI_MARK = os.path.join(CONFIG_DIR, ".gui-active")
MANUAL_OFF = os.path.join(CONFIG_DIR, ".manual-off")


def _xml_escape(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def boot_python():
    """守护进程使用的解释器：优先系统 Python，路径稳定且开机即可用。"""
    for p in ("/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3",
              sys.executable):
        if not p or not os.path.isfile(p):
            continue
        try:
            r = subprocess.run([p, "-c", "import json,socket,subprocess,pwd,fcntl"],
                               capture_output=True, timeout=20)
            if r.returncode == 0:
                return p
        except Exception:
            continue
    return sys.executable


def _current_user():
    """可靠地取当前登录用户：LOGNAME 在某些环境里是 root，不能用 getpass。"""
    try:
        import pwd as _pwd
        return _pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return os.environ.get("USER") or getpass.getuser()


def boot_agent_plist():
    user = _current_user()
    home = os.path.expanduser("~")
    env = ["<key>HOME</key><string>%s</string>" % _xml_escape(home),
           "<key>USER</key><string>%s</string>" % _xml_escape(user),
           "<key>LOGNAME</key><string>%s</string>" % _xml_escape(user),
           "<key>PVNEASY_USER</key><string>%s</string>" % _xml_escape(user),
           "<key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin</string>"]
    if _BUNDLE_RES:
        env.append("<key>PVNEASY_BUNDLE</key><string>%s</string>" % _xml_escape(_BUNDLE_RES))
    app_bundle = os.environ.get("PVNEASY_APP", "")
    if app_bundle:
        env.append("<key>PVNEASY_APP</key><string>%s</string>" % _xml_escape(app_bundle))
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>\n'
            '  <key>Label</key><string>%s</string>\n'
            '  <key>ProgramArguments</key><array>'
            '<string>%s</string><string>%s</string></array>\n'
            '  <key>EnvironmentVariables</key><dict>%s</dict>\n'
            '  <key>RunAtLoad</key><true/>\n'
            '  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n'
            '  <key>ThrottleInterval</key><integer>20</integer>\n'
            '  <key>WorkingDirectory</key><string>/tmp</string>\n'
            '  <key>StandardOutPath</key><string>%s</string>\n'
            '  <key>StandardErrorPath</key><string>%s</string>\n'
            '</dict></plist>\n') % (BOOT_LABEL, _xml_escape(boot_python()),
                                    _xml_escape(os.path.join(APP_DIR, "boot_agent.py")),
                                    "".join(env), _xml_escape(BOOT_OUT), _xml_escape(BOOT_OUT))


def install_boot_agent():
    """写入并加载 LaunchDaemon（需要一次管理员授权）。"""
    initialize_app()
    b64 = base64.b64encode(boot_agent_plist().encode("utf-8")).decode("ascii")
    label, plist = BOOT_LABEL, BOOT_PLIST
    sh = ("mkdir -p /Library/LaunchDaemons; "
          "printf '%%s' '%s' | base64 -D > '%s'; "
          "chown root:wheel '%s'; chmod 644 '%s'; "
          "launchctl bootout system/%s >/dev/null 2>&1 || true; "
          "launchctl bootstrap system '%s' >/dev/null 2>&1 || launchctl load -w '%s' >/dev/null 2>&1 || true; "
          "sleep 1; launchctl print system/%s >/dev/null 2>&1 && echo PVNEASY_INSTALLED || echo PVNEASY_FAILED"
          ) % (b64, plist, plist, plist, label, plist, plist, label)
    if os.geteuid() == 0:
        try:
            r = subprocess.run(["/bin/sh", "-c", sh], capture_output=True, timeout=120)
            out = (r.stdout + r.stderr).decode("utf-8", "replace")
        except Exception as e:
            return False, str(e)
    else:
        ok, out = _run_admin(sh)
        if not ok and "PVNEASY_INSTALLED" not in out:
            return False, out.strip() or "管理员授权被取消"
    if "PVNEASY_INSTALLED" in out:
        return True, "已安装开机守护"
    return False, (out.strip()[-400:] or "launchctl 未能加载守护进程")


def uninstall_boot_agent():
    label, plist = BOOT_LABEL, BOOT_PLIST
    sh = ("launchctl bootout system/%s >/dev/null 2>&1 || true; "
          "rm -f '%s'; rm -f '%s'; rm -f '%s'; "
          "echo PVNEASY_REMOVED") % (label, plist,
                                     MANUAL_OFF.replace("'", ""), BOOT_STATE)
    if os.geteuid() == 0:
        try:
            subprocess.run(["/bin/sh", "-c", sh], capture_output=True, timeout=60)
        except Exception as e:
            return False, str(e)
        return True, "已移除开机守护"
    ok, out = _run_admin(sh)
    if ok or "PVNEASY_REMOVED" in out:
        return True, "已移除开机守护"
    return False, out.strip() or "管理员授权被取消"


def boot_agent_status():
    o = {}
    try:
        with open(BOOT_STATE, "r", encoding="utf-8") as f:
            o = json.load(f)
    except Exception:
        pass
    pid = int(o.get("Pid") or 0)
    alive = False
    if pid:
        try:
            os.kill(pid, 0)
            alive = True
        except PermissionError:
            # 守护以 root 运行，普通用户无权发信号，但进程确实存在（EPERM）
            alive = True
        except Exception:
            alive = False
    return {"Installed": os.path.exists(BOOT_PLIST), "Alive": alive,
            "State": o.get("State", ""), "Server": o.get("Server", ""),
            "Reason": o.get("Reason", ""), "Ts": o.get("Ts", 0),
            "StartTs": o.get("StartTs", 0),
            "Gui": bool(o.get("Gui")), "Manual": bool(o.get("Manual"))}


def touch_gui_marker(phase="managing"):
    """前台程序心跳：守护进程看到它就停止抢控制权。

    phase="waiting"   —— 界面刚启动，正在等守护把隧道建好，此时守护应继续连接；
    phase="managing"  —— 界面已经自己接管，守护只观察不动手。
    """
    try:
        initialize_app()
        tmp = GUI_MARK + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"Pid": os.getpid(), "Ts": time.time(), "Phase": phase}, f)
        os.replace(tmp, GUI_MARK)
    except Exception:
        pass


def clear_gui_marker():
    try:
        os.remove(GUI_MARK)
    except Exception:
        pass


def gui_marker_state():
    """返回 (是否有效, 阶段)。有效 = 心跳够新且进程还活着。"""
    try:
        with open(GUI_MARK, "r", encoding="utf-8") as f:
            o = json.load(f)
        if time.time() - float(o.get("Ts") or 0) > 90:
            return False, ""
        os.kill(int(o.get("Pid") or 0), 0)
        return True, (o.get("Phase") or "managing")
    except Exception:
        return False, ""


def gui_marker_active(max_age=90):
    ok, phase = gui_marker_state()
    return bool(ok and phase != "waiting")


def set_manual_off(flag=True):
    """用户在前台手动断开：告诉守护进程不要自动连回来。"""
    try:
        if flag:
            initialize_app()
            with open(MANUAL_OFF, "w", encoding="utf-8") as f:
                f.write(str(int(time.time())))
        else:
            os.remove(MANUAL_OFF)
    except Exception:
        pass


def get_stale_server_files(keep_names):
    keep = set(n.lower() for n in keep_names)
    stale = []
    if not os.path.isdir(SERVER_ROOT):
        return stale
    for name in os.listdir(SERVER_ROOT):
        if re.match(r"^\d\d-", name) or name == "已删除":
            continue
        d = os.path.join(SERVER_ROOT, name)
        if not os.path.isdir(d):
            continue
        for fn in os.listdir(d):
            if fn.endswith(".ovpn") and re.sub(r"\.protonvpn\.(udp|tcp)\.ovpn$", "", fn).lower() not in keep:
                stale.append(os.path.join(d, fn))
    return stale
