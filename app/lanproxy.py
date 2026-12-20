# -*- coding: utf-8 -*-
"""
lanproxy.py - ProtonVPNeasy (macOS) 局域网共享代理
SOCKS5(仅 CONNECT) + HTTP(绝对 URI / CONNECT) 代理；上游：直连 / 指定代理；
DNS：系统解析 + 内部 DoT(1.1.1.1:853)/UDP53 兜底（不改系统 DNS）；
按连接记录客户端（IP/端口/时间/目标/请求数），供界面展示。
（移植自 Windows 版 LanProxy.cs，纯标准库实现，每条连接独立线程。）
"""
from __future__ import annotations

import os
import queue
import socket
import ssl
import struct
import threading
import time
from datetime import datetime

_lock = threading.RLock()
_clients = {}          # id -> dict
_listener = None
_accept_thread = None
_stop = threading.Event()

upstream_proxy = ""    # "host:port" 或空=直连
dns_server = ""
fallback_dns = "1.1.1.1:853"
log_path = ""

# 双账号聚合：两条隧道（同一台服务器，两个账号），按连接轮询分摊。
# 空列表 = 只用系统默认路由（即单隧道/主隧道），行为与以前完全一致。
uplinks = []
_uplink_rr = [0]
_uplink_lock = threading.Lock()
IP_BOUND_IF = 25

# ---- 每路上游并发上限：0=不限；1=每个账号/隧道同时只跑一条连接（其余排队等空位）----
max_per_uplink = 0
_slot_cond = threading.Condition()
_slot_held = {}          # iface -> 当前占用名额的连接数
_tls_slots = threading.local()   # 当前处理线程占用的名额（连接结束时统一归还）
_SLOT_WAIT_SEC = 60.0

# ---- 双账号智能切换（主备模式）：同一时刻只让一条隧道承载新连接 ----
# failover_mode=True 时不再按连接分摊聚合：所有新连接走 active_uplink；
# 后台监测 active 隧道下载速率，持续掉到限速水平时自动把 active 切到另一条，
# 并通过 failover_callback(old, new) 通知 core/ui 去重连被限速的那条隧道。
failover_mode = False
active_uplink = ""
_uplink_off = set()        # 正在重连/暂不可用的隧道：保留在 uplinks 里的顺序（账号标签不乱跳），但不接新连接、不可被选为切号目标
active_iface_file = ""     # 运行时把当前活动接口写给分流 DNS 中继（主隧道重连时中继备用解析可绑定备用隧道）
main_tunnel_up = True      # 主隧道是否在线：重连期间 DNS 解析绕开依赖主隧道的系统分流中继
failover_callback = None
_fo_state_lock = threading.Lock()
_iface_bytes = {}          # iface -> 累计“下载方向”字节数（上游→客户端）
_iface_bytes_lock = threading.Lock()
_tls_conn = threading.local()     # 当前处理线程这条上游连接绑定的接口名
_fo_last_switch = [-1e9]          # 上次切换时间（monotonic；初值取负数，避免进程启动头 25 秒内被冷却挡住）
_iface_clients = {}                # iface -> set(客户端 socket)：切号时立即断开旧隧道上的连接
_iface_clients_lock = threading.Lock()
_FO_COOLDOWN = 25.0               # 切换后冷却，避免来回抖动
_FO_MIN_PEAK = 3.0                # 曾经达到过这个速度（MB/s）才认为“被限速了”
_FO_SLOW = 0.9                    # 近 10 秒平均低于该值（MB/s）视为变慢/被限速
_FO_SPAN = 60.0                   # 速率历史窗口（秒）


def set_failover(enabled):
    """True=主备智能切换（不聚合，一次只用一条隧道，被限速自动切号）；False=按连接聚合。"""
    global failover_mode, active_uplink
    failover_mode = bool(enabled)
    if failover_mode:
        with _uplink_lock:
            if active_uplink not in uplinks or active_uplink in _uplink_off:
                avail = [u for u in uplinks if u not in _uplink_off]
                active_uplink = avail[0] if avail else (uplinks[0] if uplinks else "")
    _sync_active_iface_file()
    _log("双账号模式：%s" % ("智能切换（当前只用一条隧道，被限速自动切到另一条并重连）"
                          if failover_mode else "聚合（按连接轮询分摊到两条隧道）"))
    _log_uplinks()


def set_failover_callback(fn):
    global failover_callback
    failover_callback = fn


def set_main_tunnel_up(ok):
    """记录主隧道是否在线（智能切换时供 DNS 解析决定是否绕开系统分流中继）。"""
    global main_tunnel_up
    main_tunnel_up = bool(ok)


def _sync_active_iface_file():
    """把当前活动隧道写给分流 DNS 中继：主隧道重连时其备用公共 DNS 走另一条活隧道，避免走直连被污染。"""
    path = active_iface_file
    if not path:
        return
    try:
        with _uplink_lock:
            name = active_uplink if (failover_mode and active_uplink in uplinks
                                     and active_uplink not in _uplink_off) else ""
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(name or "")
        try:
            os.chmod(tmp, 0o644)
        except Exception:
            pass
        os.replace(tmp, path)
    except Exception:
        pass


def set_uplink_unavailable(name):
    """标记某条隧道正在重连：新连接与自动切号都绕过它，但保留 uplinks 顺序让「账号1/账号2」标签不跳。"""
    if not name:
        return
    with _uplink_lock:
        if name not in uplinks:
            return
        _uplink_off.add(name)
        if active_uplink == name:
            avail = [u for u in uplinks if u not in _uplink_off]
            active_uplink = avail[0] if avail else ""
    _sync_active_iface_file()
    _log_uplinks()


def set_uplink_available(name):
    if not name:
        return
    with _uplink_lock:
        _uplink_off.discard(name)
    _sync_active_iface_file()


def _log_uplinks():
    if not uplinks:
        _log("代理上游：默认路由")
        return
    if failover_mode:
        alt = [u for u in uplinks if u != active_uplink and u not in _uplink_off]
        off = [u for u in uplinks if u in _uplink_off]
        extra = ("，备用 " + "、".join(alt)) if alt else ""
        if off:
            extra += "（重连中：" + "、".join(off) + "）"
        _log("代理上游：智能切换（当前 %s%s）" % (active_uplink or "默认路由", extra))
    else:
        _log("代理上游：%s" % "、".join(uplinks))


def _set_cur_iface(name):
    _tls_conn.iface = name or ""


def _add_down_bytes(iface, n):
    if not iface or n <= 0:
        return
    with _iface_bytes_lock:
        _iface_bytes[iface] = _iface_bytes.get(iface, 0) + n


def _read_down_bytes(iface):
    if not iface:
        return 0
    with _iface_bytes_lock:
        return _iface_bytes.get(iface, 0)


def force_failover(rate=0.25):
    """手动触发一次切号（排查/测试用，等价于检测到限速）。"""
    act = active_uplink
    if not failover_mode or not act or act not in uplinks or act in _uplink_off:
        return False
    _failover_trigger(rate, act)
    return True


def get_failover_state():
    return {"Mode": "failover" if failover_mode else "aggregate",
            "Active": active_uplink, "Uplinks": list(uplinks),
            "Unavailable": sorted(_uplink_off),
            "PerUplink": max_per_uplink}


def _register_iface_client(iface, client, upstream=None):
    if not iface or client is None:
        return
    with _iface_clients_lock:
        _iface_clients.setdefault(iface, set()).add((client, upstream))


def _unregister_iface_client(iface, client, upstream=None):
    if not iface or client is None:
        return
    with _iface_clients_lock:
        st = _iface_clients.get(iface)
        if st:
            st.discard((client, upstream))
            if not st:
                _iface_clients.pop(iface, None)


def _cut_iface_clients(iface):
    """切换后立即断开仍挂在旧隧道上的连接：让下载器/浏览器马上改用新隧道（支持断点续传的会自动续上），
    而不是在 0.2MB/s 的旧连接上一直耗着。"""
    if not iface:
        return 0
    with _iface_clients_lock:
        pairs = list(_iface_clients.get(iface) or ())
    n = 0
    for client, upstream in pairs:
        ok = False
        for sk in (client, upstream):
            if sk is None:
                continue
            try:
                sk.shutdown(socket.SHUT_RDWR)
                ok = True
            except Exception:
                pass
            try:
                sk.close()
            except Exception:
                pass
        if ok:
            n += 1
    if n:
        _log("已断开旧隧道 %s 上的 %d 条连接（客户端会自动重连到新隧道）" % (iface, n))
    return n


def _failover_trigger(rate, active):
    """把 active 隧道标记为限速并切到另一条；通知回调重连旧账号。"""
    global active_uplink
    old = active
    with _fo_state_lock:
        with _uplink_lock:
            if not failover_mode or active_uplink != old:
                return
            # 正在重连的隧道不能当切号目标：宁可留在当前隧道，也不切到未就绪的接口
            others = [u for u in uplinks if u != old and u not in _uplink_off]
            if not others:
                _log("检测到 %s 速度下降（%.2f MB/s），但没有可用的备用隧道" % (old, rate))
                return
            new = others[0]
            active_uplink = new
            _fo_last_switch[0] = time.monotonic()
            cur = _read_down_bytes(old)
            _iface_bytes[old] = cur  # 保持累计不断
    _sync_active_iface_file()
    _log("检测到账号隧道 %s 被限速（近 10 秒 %.2f MB/s），新连接已切换到 %s；准备重连 %s"
         % (old, rate, new, old))
    try:
        _cut_iface_clients(old)
    except Exception:
        pass
    cb = failover_callback
    if cb:
        threading.Thread(target=cb, args=(old, new), daemon=True).start()


def _failover_monitor():
    """每秒采样 active 隧道的下载字节数；当前这波流量持续 10 秒仍低速且此前很快 → 切号。

    按“连续活跃突发”统计：连续 2 秒几乎无流量就清零，下载开始前的空闲秒不会摊进
    平均速率，避免刚起一个新下载、前几秒还没跑满就被误判为限速（把连接切走、下载器报错）。
    """
    hist = []          # [(monotonic, bytes)] 本次活跃突发内的每秒采样
    last_b = _read_down_bytes(active_uplink)
    seen_active = active_uplink
    idle = 0
    MB = 1024.0 * 1024.0
    while not _stop.is_set():
        time.sleep(1.0)
        try:
            act = active_uplink
            if (not failover_mode or not act or act not in uplinks
                    or act in _uplink_off):
                hist = []
                idle = 0
                last_b = _read_down_bytes(act)
                seen_active = act
                continue
            now = time.monotonic()
            b = _read_down_bytes(act)
            if act != seen_active or b < last_b:
                hist = []
                idle = 0
                last_b = b
                seen_active = act
            delta = b - last_b
            last_b = b
            # 连续 2 秒几乎无流量 → 视为空闲，结束当前突发
            if delta < 16 * 1024:
                idle += 1
                if idle >= 2:
                    hist = []
                    continue
            else:
                idle = 0
            hist.append((now, delta))
            hist = [(t, d) for t, d in hist if now - t <= _FO_SPAN]
            if now - _fo_last_switch[0] < _FO_COOLDOWN:
                continue
            if len(hist) < 10:
                continue

            def _sum(span):
                lo = now - span
                tot = 0
                for t, d in hist:
                    if t > lo:
                        tot += d
                return tot

            bytes10 = _sum(10.0)
            rate10 = bytes10 / 10.0 / MB
            # 此前最快的连续 5 秒均值（判断“原本很快、突然被压”）
            peak5 = 0.0
            for i in range(0, len(hist) - 4):
                tot = 0
                for j in range(i, i + 5):
                    tot += hist[j][1]
                r = tot / 5.0 / MB
                if r > peak5:
                    peak5 = r
            slow_thr = _FO_SLOW
            try:
                lim = float(_rate_mbps or 0)
            except Exception:
                lim = 0.0
            if 0 < lim < 1.5:
                slow_thr = max(0.15, lim * 0.5)
            trig = False
            if bytes10 >= int(1.8 * MB) and rate10 < slow_thr and peak5 >= _FO_MIN_PEAK:
                trig = True
            elif (lim == 0 or lim >= 2.0) and len(hist) >= 20:
                b20 = _sum(20.0)
                if b20 >= int(3.0 * MB) and b20 / 20.0 / MB < 0.35:
                    trig = True
            if trig:
                _failover_trigger(rate10, act)
                hist = []
                idle = 0
        except Exception as e:
            try:
                _log("限速监控异常：%r" % (e,))
            except Exception:
                pass


def set_per_uplink_conns(n):
    """设置每条上游隧道允许同时并发的连接数（0=不限）。1 即「一个账号一并发」。"""
    global max_per_uplink
    try:
        v = int(n or 0)
    except Exception:
        v = 0
    if v < 0:
        v = 0
    max_per_uplink = v
    with _slot_cond:
        _slot_cond.notify_all()
    _log("每账号并发上限：%s" % (("%d（每条隧道同时最多 %d 条连接）" % (v, v)) if v > 0 else "不限"))


def _try_take_slot(skip=()):
    """轮询找一条未满的上游并占一个名额；返回接口名或 None。"""
    with _slot_cond:
        n = len(uplinks)
        if n == 0:
            return None
        start = _uplink_rr[0] % n
        for k in range(n):
            cand = uplinks[(start + k) % n]
            if cand in skip:
                continue
            if _slot_held.get(cand, 0) < max_per_uplink:
                _slot_held[cand] = _slot_held.get(cand, 0) + 1
                _uplink_rr[0] = (start + k + 1) % n
                return cand
    return None


def _wait_take_slot(skip=()):
    """占一个上游名额；全部满时排队等待，长时间等不到返回 None（调用方放行）。"""
    deadline = time.monotonic() + _SLOT_WAIT_SEC
    logged = False
    while True:
        cand = _try_take_slot(skip=skip)
        if cand:
            return cand
        if time.monotonic() >= deadline:
            return None
        if not logged:
            _log("所有账号并发已满，新连接排队等待空位…")
            logged = True
        with _slot_cond:
            _slot_cond.wait(0.25)


def _free_slot(iface):
    if not iface:
        return
    with _slot_cond:
        c = _slot_held.get(iface, 0) - 1
        if c <= 0:
            _slot_held.pop(iface, None)
        else:
            _slot_held[iface] = c
        _slot_cond.notify_all()


def _tls_hold(iface):
    lst = getattr(_tls_slots, "items", None)
    if lst is None:
        lst = []
        _tls_slots.items = lst
    lst.append(iface)


def _release_thread_slots():
    """连接（或处理线程）结束时归还该连接占用的上游名额。"""
    lst = getattr(_tls_slots, "items", None)
    if not lst:
        return
    _tls_slots.items = []
    for iface in lst:
        _free_slot(iface)

# ---- 全局限速：所有经代理的连接（单连接/并发、上行/下行）共享同一个速率上限 ----
_rate_mbps = 0.0
_rate_bps = 0.0
_rate_next = [0.0]
_rate_lock = threading.Lock()


def set_rate_limit(mbps):
    """设置代理总速率上限（MB/s，1 MB = 1024*1024 字节；0 或 None = 不限）。
    单连接与并发连接合计不超过该值，对已建立和新建立的连接都生效。"""
    global _rate_mbps, _rate_bps
    try:
        v = float(mbps or 0)
    except Exception:
        v = 0.0
    if v < 0:
        v = 0.0
    with _rate_lock:
        _rate_mbps = v
        _rate_bps = v * 1024.0 * 1024.0
        _rate_next[0] = 0.0
    _log("代理限速：%s" % (("%.1f MB/s（所有连接合计）" % v) if v > 0 else "不限"))


def _throttle(n):
    """申请 n 字节的发送额度；按全局虚拟时钟排队，保证所有连接合计 ≤ 上限。"""
    if _rate_bps <= 0 or n <= 0:
        return
    with _rate_lock:
        now = time.monotonic()
        start = _rate_next[0] if _rate_next[0] > now else now
        _rate_next[0] = start + n / _rate_bps
        wait = start - now
    if wait > 0.0:
        time.sleep(wait)


def set_uplinks(names):
    """由 core 在副隧道就绪/断开时调用。"""
    global uplinks, active_uplink
    with _uplink_lock:
        uplinks = [n for n in (names or []) if n]
        _uplink_off.clear()
        if not uplinks:
            active_uplink = ""
        elif failover_mode and active_uplink not in uplinks:
            active_uplink = uplinks[0]
    _sync_active_iface_file()
    _log_uplinks()


def remove_uplink(name):
    """某条隧道正在停止/重连：把它从上游里摘掉；若它正是当前活动隧道则切到另一条。"""
    global uplinks, active_uplink
    if not name:
        return
    changed = False
    with _uplink_lock:
        _uplink_off.discard(name)
        if name in uplinks:
            uplinks = [u for u in uplinks if u != name]
            if active_uplink == name:
                avail = [u for u in uplinks if u not in _uplink_off]
                active_uplink = avail[0] if avail else (uplinks[0] if uplinks else "")
            changed = True
    # 注意：_uplink_lock 是不可重入的 Lock，_sync_active_iface_file() 自己也会拿它，
    # 必须放在释放锁之后调用；否则单账号模式清理残留副隧道（uplinks 已为空）时会自锁，
    # 导致之后所有新连接的解析都卡在 _uplink_lock 上。
    _sync_active_iface_file()
    if changed:
        _log_uplinks()


def _pick_uplink(advance=True, skip=()):
    """取一条上游。必须持锁：并发建连时多个线程同读一个下标，
    会让整批连接全挤在同一条隧道上（实测 8 路下载全走 utun4）。
    智能切换模式下只返回当前活动隧道。"""
    with _uplink_lock:
        if not uplinks:
            return ""
        if failover_mode:
            avail = [u for u in uplinks if u not in _uplink_off and u not in skip]
            if active_uplink in avail:
                return active_uplink
            return avail[0] if avail else ""
        n = len(uplinks)
        start = _uplink_rr[0] % n
        for k in range(n):
            cand = uplinks[(start + k) % n]
            if cand in skip:
                continue
            if advance:
                _uplink_rr[0] = (start + k + 1) % n
            return cand
        return ""

# DNS 缓存 / 熔断
_dns_cache = {}
_dns_expire = {}
_dns_down = {}


# 日志：每条连接要打好几行，以前每行都开文件 + 抢全局锁，高并发时所有线程
# 排队等磁盘 IO（日志已涨到 100MB+），连接建立被拖慢。改成入队 → 后台线程
# 批量写，文件超过 20MB 自动轮转；队列满了丢最旧的，绝不阻塞转发线程。
_LOG_QUEUE_MAX = 20000
_LOG_MAX_BYTES = 20 * 1024 * 1024
_log_q = queue.Queue(maxsize=_LOG_QUEUE_MAX)
_log_writer_started = False


def _log_writer():
    last_check = 0.0
    while True:
        try:
            first = _log_q.get(timeout=0.5)
        except queue.Empty:
            continue
        batch = [first]
        deadline = time.time() + 0.3
        while len(batch) < 1000 and time.time() < deadline:
            try:
                batch.append(_log_q.get_nowait())
            except queue.Empty:
                break
        path = log_path
        if not path:
            continue
        try:
            now = time.time()
            if now - last_check > 5.0:
                last_check = now
                try:
                    if os.path.getsize(path) > _LOG_MAX_BYTES:
                        os.replace(path, path + ".1")
                except Exception:
                    pass
            with open(path, "a", encoding="utf-8", errors="replace") as f:
                f.write("".join(batch))
        except Exception:
            pass


def _log(msg: str):
    if not log_path:
        return
    global _log_writer_started
    try:
        line = "%s  %s\n" % (datetime.now().strftime("%H:%M:%S"), msg)
        if not _log_writer_started:
            with _lock:
                if not _log_writer_started:
                    threading.Thread(target=_log_writer, daemon=True).start()
                    _log_writer_started = True
        try:
            _log_q.put_nowait(line)
        except queue.Full:
            try:
                _log_q.get_nowait()
            except Exception:
                pass
            try:
                _log_q.put_nowait(line)
            except Exception:
                pass
    except Exception:
        pass


def clear_dns_cache():
    with _lock:
        _dns_cache.clear()
        _dns_expire.clear()


def is_running() -> bool:
    return _listener is not None


def start(port: int):
    global _listener, _accept_thread, _stop
    if _listener is not None:
        # 只有真的在监听才算已启动：以前这里直接 return，
        # 一旦上回 bind 失败留下的空壳对象还在，后续重试全部静默变成
        # 「日志说已开启、其实没人监听」，局域网设备就再也连不上。
        try:
            if _listener.getsockname()[1] == port and _listener.fileno() != -1:
                return
        except Exception:
            pass
        try:
            _listener.close()
        except Exception:
            pass
        _listener = None
    _stop.clear()
    with _lock:
        _clients.clear()
        _dns_cache.clear()
        _dns_expire.clear()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
        s.listen(512)
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        raise
    s.settimeout(0.5)
    _listener = s
    _accept_thread = threading.Thread(target=_accept_loop, daemon=True)
    _accept_thread.start()
    threading.Thread(target=_failover_monitor, daemon=True).start()
    _log("代理已启动 端口=%d 上游=%s DNS=%s" % (port, upstream_proxy or "直连", dns_server or "系统"))


def stop():
    global _listener
    _stop.set()
    try:
        if _listener is not None:
            _listener.close()
    except Exception:
        pass
    _listener = None
    with _lock:
        _clients.clear()
    # 代理停了：中继的备用 DNS 改回默认路由（不要再绑到可能已不在的隧道接口）
    path = active_iface_file
    if path:
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("")
        except Exception:
            pass


def client_list():
    with _lock:
        return [dict(v) for v in _clients.values()]


def client_count():
    with _lock:
        return len(_clients)


def _accept_loop():
    while not _stop.is_set():
        try:
            c, addr = _listener.accept()
        except socket.timeout:
            continue
        except Exception:
            if _stop.is_set():
                break
            continue
        ip, port = addr[0], addr[1]
        entry = {
            "Id": "%s:%d" % (ip, port), "Ip": ip, "Port": port,
            "Since": datetime.now().strftime("%H:%M:%S"), "LastAt": datetime.now().strftime("%H:%M:%S"),
            "Target": "", "Requests": 0,
        }
        with _lock:
            _clients[entry["Id"]] = entry
        _log("客户端接入 %s 当前连接数=%d" % (entry["Id"], len(_clients)))
        t = threading.Thread(target=_handler_wrap, args=(c, entry), daemon=True)
        t.start()


def _handler_wrap(c, entry):
    try:
        c.settimeout(30)
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        _handle(c, entry)
    except Exception as e:
        _log("处理异常 %s：%s" % (entry.get("Id", "?"), e))
    finally:
        _release_thread_slots()
        try:
            c.close()
        except Exception:
            pass
        with _lock:
            _clients.pop(entry.get("Id", ""), None)
        _log("客户端断开 %s 当前连接数=%d" % (entry.get("Id", "?"), len(_clients)))


def _note_target(entry, host, port):
    with _lock:
        entry["Target"] = "%s:%d" % (host, port)
        entry["LastAt"] = datetime.now().strftime("%H:%M:%S")
        entry["Requests"] = int(entry.get("Requests", 0)) + 1


# ---------------------------------------------------------------- DNS
def _build_dns_query(name: str) -> bytes:
    b = bytearray()
    b += struct.pack(">HHHHHH", 0x5A31, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        b.append(len(part))
        b += part.encode("ascii")
    b.append(0)
    b += struct.pack(">HH", 1, 1)
    return bytes(b)


def _parse_dns_answers(resp: bytes):
    ips = []
    if len(resp) < 12:
        return ips
    an = (resp[6] << 8) | resp[7]
    pos = 12
    while pos < len(resp) and resp[pos] != 0:
        if resp[pos] & 0xC0 == 0xC0:
            pos += 2
            break
        pos += resp[pos] + 1
    if pos < len(resp) and resp[pos] == 0:
        pos += 1
    pos += 4
    for _ in range(an):
        if pos + 10 > len(resp):
            break
        if resp[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while pos < len(resp) and resp[pos] != 0:
                pos += resp[pos] + 1
            pos += 1
        if pos + 10 > len(resp):
            break
        rtype = (resp[pos] << 8) | resp[pos + 1]
        pos += 2
        pos += 2  # class
        pos += 4  # ttl
        rdlen = (resp[pos] << 8) | resp[pos + 1]
        pos += 2
        if rtype == 1 and rdlen == 4 and pos + 4 <= len(resp):
            ips.append("%d.%d.%d.%d" % (resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]))
        pos += rdlen
    return ips


def _dns_system(host: str):
    ips = []
    try:
        for info in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM):
            a = info[4][0]
            if a not in ips:
                ips.append(a)
    except Exception:
        pass
    return ips


def _dns_over_udp(host: str, server: str = ""):
    ips = []
    srv = (server or fallback_dns or "").strip()
    if not srv:
        return ips
    sh, sp = srv, 53
    if ":" in srv:
        sh, sp = srv.rsplit(":", 1)
        sp = int(sp) if sp.isdigit() else 53
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(4)
            u.sendto(_build_dns_query(host), (sh, sp))
            data, _ = u.recvfrom(4096)
            ips = _parse_dns_answers(data)
    except Exception as e:
        _log("UDP DNS 解析失败 %s：%s" % (host, e))
    return ips


def _dns_over_tls(host: str):
    ips = []
    srv = (fallback_dns or "").strip()
    if not srv:
        return ips
    sh, sp = srv, 853
    if ":" in srv:
        sh, sp = srv.rsplit(":", 1)
        sp = int(sp) if sp.isdigit() else 853
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((sh, sp), timeout=8) as raw:
            raw.settimeout(8)
            with ctx.wrap_socket(raw, server_hostname="cloudflare-dns.com") as tls:
                q = _build_dns_query(host)
                tls.sendall(struct.pack(">H", len(q)) + q)
                hdr = tls.recv(2)
                if len(hdr) < 2:
                    return ips
                ln = (hdr[0] << 8) | hdr[1]
                buf = b""
                while len(buf) < ln:
                    chunk = tls.recv(ln - len(buf))
                    if not chunk:
                        break
                    buf += chunk
                ips = _parse_dns_answers(buf)
    except Exception as e:
        _log("DoT 解析失败 %s：%s" % (host, e))
    return ips


def _dns_via_iface(host: str, iface: str, timeout: float = 1.5):
    """直接用当前活动隧道解析域名（绑定 utun 接口问公共 DNS），不依赖系统 DNS / 分流中继。

    主账号重连时 10.96.0.1 不可达、分流中继的公共 DNS 回落会走物理默认路由（可能被污染），
    这里绑定活着的备用隧道查询，保证另一账号的下载/新连接解析完全不受主账号重连影响。
    """
    ips = []
    if not iface or not host:
        return ips
    try:
        idx = socket.if_nametoindex(iface)
    except Exception:
        return ips
    for srv in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(timeout)
                u.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, struct.pack("I", idx))
                u.sendto(_build_dns_query(host), (srv, 53))
                data, _ = u.recvfrom(4096)
                ips = _parse_dns_answers(data)
            if ips:
                return ips
        except Exception:
            continue
    return ips


def _is_cn_domain(host: str) -> bool:
    try:
        import dns_split
        return bool(dns_split.is_domestic(host))
    except Exception:
        return (host or "").lower().rstrip(".").endswith(".cn")


def _resolve_candidates(host: str):
    """解析顺序：本机分流中继 → 系统解析。

    系统解析在分流 DNS 还没生效/隧道刚断时会拿到污染结果
    （google → 31.13.92.37 这种），一旦连上还会被缓存成「好地址」，
    之后一直往错的 IP 上撞。中继是我们自己的，国内外分流正确，先用它。
    智能切换模式下：主隧道重连期间，非国内域名直接绑定活动隧道解析（中继的海外解析依赖主隧道，
    此时可能超时或回落到被污染的直连结果）；本地解析失败时也用它兜底。
    """
    try:
        socket.inet_aton(host)
        return [host]
    except Exception:
        pass
    with _lock:
        if host in _dns_cache and _dns_expire.get(host, 0) > time.time():
            return list(_dns_cache[host])
    act_iface = ""
    if failover_mode:
        try:
            with _uplink_lock:
                act = active_uplink
                if act and act in uplinks and act not in _uplink_off:
                    act_iface = act
        except Exception:
            act_iface = ""
    # 主隧道重连中：海外域名别再走依赖主隧道的分流中继，直接绑定活着的活动隧道解析
    if act_iface and not main_tunnel_up and not _is_cn_domain(host):
        ips = _dns_via_iface(host, act_iface)
        if ips:
            _log("解析 %s -> %s 来源=活动隧道 %s（主隧道重连中）"
                 % (host, ",".join(ips), act_iface))
            return ips
    local = _dns_over_udp(host, "127.0.0.1:53")
    if local:
        _log("解析 %s -> %s 来源=分流中继" % (host, ",".join(local)))
        return local
    if act_iface:
        ips = _dns_via_iface(host, act_iface)
        if ips:
            _log("解析 %s -> %s 来源=活动隧道 %s" % (host, ",".join(ips), act_iface))
            return ips
    sys = _dns_system(host)
    _log("解析 %s -> %s 来源=系统" % (host, ",".join(sys) if sys else "(无)"))
    return sys


def _clean_resolve(host: str):
    """内部备用解析（活动隧道 → DoT → UDP53），仅在系统地址全失败时用。"""
    ips = []
    if failover_mode:
        try:
            with _uplink_lock:
                act = active_uplink
                ok = act if (act and act in uplinks and act not in _uplink_off) else ""
            if ok:
                ips = _dns_via_iface(host, ok)
                if ips:
                    _log("备用解析 %s -> %s 来源=活动隧道 %s" % (host, ",".join(ips), ok))
                    return ips
        except Exception:
            pass
    if not (fallback_dns or "").strip():
        return ips
    if not _dns_down.get("DoT") or _dns_down["DoT"] < time.time():
        a1 = _dns_over_tls(host)
        if a1:
            ips += a1
        else:
            _dns_down["DoT"] = time.time() + 30
    if not ips and (not _dns_down.get("UDP53") or _dns_down["UDP53"] < time.time()):
        a2 = _dns_over_udp(host)
        if a2:
            ips += a2
        else:
            _dns_down["UDP53"] = time.time() + 30
    if ips:
        _log("备用解析 %s -> %s" % (host, ",".join(ips)))
    return ips


def _cache_good(host, ip, trusted):
    with _lock:
        _dns_cache[host] = [ip]
        _dns_expire[host] = time.time() + (30 * 60 if trusted else 3 * 60)


def _drop_cache(host):
    with _lock:
        _dns_cache.pop(host, None)
        _dns_expire.pop(host, None)


def _connect_one(ip: str, port: int, timeout_ms: int, iface: str = "") -> socket.socket:
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.settimeout(timeout_ms / 1000.0)
    if iface:
        try:
            c.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF,
                         struct.pack("I", socket.if_nametoindex(iface)))
        except Exception:
            try:
                c.close()
            except Exception:
                pass
            raise OSError("绑定接口 %s 失败" % iface)
    try:
        c.connect((ip, port))
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        return c
    except Exception:
        try:
            c.close()
        except Exception:
            pass
        raise


def _is_domestic(ip: str) -> bool:
    """国内目的地不绑隧道：让它命中系统里的国内直连路由，别绕道海外。"""
    try:
        import core
        return bool(core.is_cn_ip(ip))
    except Exception:
        return False


def _connect_via(ip: str, port: int, timeout_ms: int) -> socket.socket:
    """双账号：聚合时按连接轮询；智能切换时只用当前活动隧道（失败才临时换另一条）。
    开启「每账号并发上限」后（仅聚合模式），一个账号的空位被占满时新连接排队等待空闲账号。"""
    if not uplinks or _is_domestic(ip):
        _set_cur_iface("")
        return _connect_one(ip, port, timeout_ms)
    if failover_mode:
        with _uplink_lock:
            avail = [u for u in uplinks if u not in _uplink_off]
            first = active_uplink if active_uplink in avail else (avail[0] if avail else "")
            order = ([first] + [u for u in avail if u != first]) if first else []
        for cand in order:
            if not cand:
                continue
            try:
                sock = _connect_one(ip, port, timeout_ms, cand)
                _set_cur_iface(cand)
                return sock
            except Exception as e:
                _log("隧道 %s 连不上 %s:%d（%s）%s" % (cand, ip, port, e,
                     "，临时换另一条" if cand == first else ""))
        _set_cur_iface("")
        return _connect_one(ip, port, timeout_ms)
    if max_per_uplink <= 0:
        first = _pick_uplink()
        if not first:
            return _connect_one(ip, port, timeout_ms)
        tried = [first]
        try:
            sock = _connect_one(ip, port, timeout_ms, first)
            _set_cur_iface(first)
            return sock
        except Exception as e:
            _log("隧道 %s 连不上 %s:%d（%s），换另一条" % (first, ip, port, e))
        for _ in range(len(uplinks) - 1):
            cand = _pick_uplink(advance=False, skip=tuple(tried))
            if not cand:
                break
            tried.append(cand)
            try:
                sock = _connect_one(ip, port, timeout_ms, cand)
                _set_cur_iface(cand)
                return sock
            except Exception as e:
                _log("隧道 %s 连不上 %s:%d（%s），换另一条" % (cand, ip, port, e))
        _set_cur_iface("")
        return _connect_one(ip, port, timeout_ms)
    # 限并发：排队拿空位；失败换另一条（同样要排队等空位）
    tried = []
    while len(tried) < len(uplinks):
        cand = _wait_take_slot(skip=tuple(tried))
        if not cand:
            break
        try:
            sock = _connect_one(ip, port, timeout_ms, cand)
            _tls_hold(cand)
            _set_cur_iface(cand)
            _log("按并发上限分配 %s:%d 给隧道 %s（%s）" % (ip, port, cand,
                 "、".join("%s=%d" % (k, v) for k, v in sorted(_slot_held.items())) or "无"))
            return sock
        except Exception as e:
            _free_slot(cand)
            tried.append(cand)
            _log("隧道 %s 连不上 %s:%d（%s），换另一条" % (cand, ip, port, e))
    # 所有隧道都连不上或等待超时：退回默认路由（兜底，避免连接一直挂着）
    _set_cur_iface("")
    return _connect_one(ip, port, timeout_ms)


def _connect_target(host: str, port: int):
    per_try_ms = 10000
    max_per_round = 3
    last = None
    for rnd in range(2):
        addrs = _resolve_candidates(host)
        if not addrs and rnd == 1:
            break
        tried = 0
        for a in addrs:
            if tried >= max_per_round:
                break
            tried += 1
            try:
                c = _connect_via(a, port, per_try_ms)
                _log("连接成功 %s:%d 使用 %s" % (host, port, a))
                _cache_good(host, a, False)
                return c
            except Exception as e:
                last = e
                _log("连接失败 %s:%d：%s" % (a, port, e))
        _drop_cache(host)
        if rnd == 0:
            clean = _clean_resolve(host)
            if clean:
                t2 = 0
                for a in clean:
                    if t2 >= max_per_round:
                        break
                    t2 += 1
                    try:
                        c2 = _connect_via(a, port, per_try_ms)
                        _log("连接成功 %s:%d 使用 %s（备用解析）" % (host, port, a))
                        _cache_good(host, a, True)
                        return c2
                    except Exception as e2:
                        last = e2
                        _log("连接失败(备用解析) %s:%d：%s" % (a, port, e2))
            else:
                _log("系统解析失败且备用解析不可用：%s" % host)
            _log("第 1 轮全部失败，重新解析后重试：%s" % host)
    _log("全部地址失败 %s:%d 最后错误 %s" % (host, port, last or "?"))
    raise (last if last else OSError("connect failed"))


def _read_http_head(sock: socket.socket) -> str:
    """读上游对 CONNECT 的响应头。整块读，不再逐字节 recv(1)（每条连接省几十次系统调用）。"""
    buf = b""
    while len(buf) < 32768:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        i = buf.find(b"\r\n\r\n")
        if i >= 0:
            return buf[:i].decode("ascii", "replace")
    return buf.decode("ascii", "replace")


def _read_head_buf(sock: socket.socket, first: bytes = b"", limit: int = 65536):
    """读到空行为止，返回 (头部字节, 头部之后已多读到的字节)。

    多读的部分必须还给上游（POST 请求体可能紧跟在头后到达）。
    """
    buf = bytearray(first)
    while True:
        i = buf.find(b"\r\n\r\n")
        if i >= 0:
            return bytes(buf[:i + 4]), bytes(buf[i + 4:])
        if len(buf) >= limit:
            return bytes(buf), b""
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            return bytes(buf), b""
        if not chunk:
            return bytes(buf), b""
        buf += chunk


def _connect_upstream(host: str, port: int):
    up = (upstream_proxy or "").strip()
    if not up:
        return _connect_target(host, port)
    ph, pp = up, 7890
    if ":" in up:
        ph, pp = up.rsplit(":", 1)
        pp = int(pp) if pp.isdigit() else 7890
    pc = None
    try:
        pc = _connect_target(ph, pp)
        target = "%s:%d" % (host, port)
        req = "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n\r\n" % (target, target)
        pc.sendall(req.encode("ascii"))
        head = _read_http_head(pc)
        if " 200" not in head:
            raise OSError("上游代理拒绝：" + (head.split("\r")[0] if head else "无响应"))
        _log("经上游 %s 建立隧道成功 %s" % (up, target))
        return pc
    except Exception as e:
        try:
            if pc:
                pc.close()
        except Exception:
            pass
        _log("上游 %s 到 %s:%d 失败：%s，改直连重试" % (up, host, port, e))
        return _connect_target(host, port)


def _handle(client, entry):
    first = client.recv(1)
    if not first:
        return
    if first[0] == 5:
        _socks5(client, entry)
    else:
        _http(client, first, entry)


def _read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("eof")
        buf += chunk
    return buf


def _socks5(ns, entry):
    nm = ns.recv(1)
    if not nm or nm[0] <= 0:
        return
    methods = _read_exact(ns, nm[0])
    # 支持“无认证”和“用户名/密码”两种方式（Telegram 等 App 可能配置了账号密码）
    if b"\x00" in methods:
        ns.sendall(b"\x05\x00")
    elif b"\x02" in methods:
        ns.sendall(b"\x05\x02")
        _read_exact(ns, 1)                 # auth version
        ul = _read_exact(ns, 1)
        _read_exact(ns, ul[0] if ul else 0)  # username
        pl = _read_exact(ns, 1)
        _read_exact(ns, pl[0] if pl else 0)  # password
        ns.sendall(b"\x01\x00")          # auth success
    else:
        ns.sendall(b"\x05\xff")
        return
    hdr = _read_exact(ns, 4)
    if hdr[0] != 5:
        return
    cmd = hdr[1]
    atyp = hdr[3]
    if atyp == 1:
        host = socket.inet_ntoa(_read_exact(ns, 4))
    elif atyp == 3:
        ln = ns.recv(1)
        if not ln:
            return
        host = _read_exact(ns, ln[0]).decode("ascii", "replace")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, _read_exact(ns, 16))
    else:
        return
    port = (ns.recv(1)[0] << 8) | ns.recv(1)[0]
    if cmd == 3:
        _socks5_udp(ns, entry)
        return
    _note_target(entry, host, port)
    _log("SOCKS5 请求 %s:%d" % (host, port))
    if cmd != 1:
        ns.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        _log("不支持的 SOCKS 命令 %d" % cmd)
        return
    try:
        up = _connect_upstream(host, port)
    except Exception as e:
        ns.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        _log("SOCKS5 失败 %s:%d：%s" % (host, port, e))
        return
    ns.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    _pump(ns, up)


def _is_ip(s):
    try:
        socket.inet_aton(s)
        return True
    except Exception:
        return False


def _socks5_udp(ns, entry):
    """SOCKS5 UDP ASSOCIATE：给设备提供 UDP 中继（QUIC/游戏/DNS 等）。"""
    try:
        cudp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cudp.bind(("0.0.0.0", 0))
        cudp.settimeout(0.5)
        uudp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        uudp.bind(("0.0.0.0", 0))
        uudp.settimeout(0.5)
    except Exception:
        ns.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
        return
    relay_ip = ns.getsockname()[0]
    relay_port = cudp.getsockname()[1]
    ns.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(relay_ip) + struct.pack(">H", relay_port))
    _log("SOCKS5 UDP ASSOCIATE 中继 %s:%d" % (relay_ip, relay_port))
    stop = threading.Event()
    client_addr = [None]
    dns_cache = {}
    lock = threading.Lock()

    def watch():
        try:
            ns.settimeout(1.0)
            while not stop.is_set():
                d = ns.recv(1024)
                if not d:
                    break
        except Exception:
            pass
        stop.set()

    def client_to_up():
        while not stop.is_set():
            try:
                data, addr = cudp.recvfrom(65535)
            except socket.timeout:
                continue
            except Exception:
                break
            if len(data) < 10 or data[0] != 0 or data[1] != 0:
                continue
            fet = data[2]
            if fet != 0:
                continue
            atyp = data[3]
            pos = 4
            try:
                if atyp == 1:
                    dst_ip = socket.inet_ntoa(data[pos:pos + 4]); pos += 4
                elif atyp == 3:
                    ln = data[pos]; pos += 1
                    host = data[pos:pos + ln].decode("ascii", "replace"); pos += ln
                    dst_ip = host
                elif atyp == 4:
                    dst_ip = socket.inet_ntop(socket.AF_INET6, data[pos:pos + 16]); pos += 16
                else:
                    continue
                dst_port = struct.unpack(">H", data[pos:pos + 2])[0]; pos += 2
            except Exception:
                continue
            payload = data[pos:]
            client_addr[0] = addr
            if not _is_ip(dst_ip):
                with lock:
                    cached = dns_cache.get(dst_ip)
                if cached:
                    dst_ip = cached
                else:
                    try:
                        resolved = socket.getaddrinfo(dst_ip, dst_port, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
                        with lock:
                            dns_cache[dst_ip] = resolved
                        dst_ip = resolved
                    except Exception:
                        continue
            try:
                _throttle(len(payload))
                uudp.sendto(payload, (dst_ip, dst_port))
                _note_target(entry, dst_ip, dst_port)
            except Exception:
                pass

    def up_to_client():
        while not stop.is_set():
            try:
                data, addr = uudp.recvfrom(65535)
            except socket.timeout:
                continue
            except Exception:
                break
            ca = client_addr[0]
            if not ca:
                continue
            try:
                _throttle(len(data) + 10)
                hdr = b"\x00\x00\x00\x01" + socket.inet_aton(addr[0]) + struct.pack(">H", addr[1])
                cudp.sendto(hdr + data, ca)
            except Exception:
                pass

    threading.Thread(target=watch, daemon=True).start()
    threading.Thread(target=client_to_up, daemon=True).start()
    threading.Thread(target=up_to_client, daemon=True).start()
    while not stop.is_set():
        time.sleep(0.5)
    try:
        cudp.close()
    except Exception:
        pass
    try:
        uudp.close()
    except Exception:
        pass


def _http(ns, first, entry):
    header_bytes, rest = _read_head_buf(ns, first)
    header = header_bytes.decode("ascii", "replace")
    lines = header.split("\r\n")
    if not lines:
        return
    parts = lines[0].split(" ")
    if len(parts) < 3:
        return
    method, target = parts[0], parts[1]
    _log("HTTP %s %s" % (method, target))

    if method.upper() == "CONNECT":
        h, p = target, 443
        if ":" in target:
            h, ps = target.rsplit(":", 1)
            p = int(ps) if ps.isdigit() else 443
        _note_target(entry, h, p)
        try:
            up = _connect_upstream(h, p)
        except Exception as e:
            ns.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            _log("HTTP CONNECT 失败 %s:%d：%s" % (h, p, e))
            return
        ns.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if rest:
            try:
                up.sendall(rest)
            except Exception:
                pass
        _pump(ns, up)
        return

    # 绝对 URI 转发：只改写请求行，其余头部原样转发（保留 Host / Upgrade / keep-alive 等）
    from urllib.parse import urlsplit
    if target.startswith("http://") or target.startswith("https://"):
        u = urlsplit(target)
        host2 = u.hostname or ""
        port2 = u.port or (443 if u.scheme == "https" else 80)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
    else:
        ns.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        return
    _note_target(entry, host2, port2)
    try:
        upstream = _connect_upstream(host2, port2)
    except Exception as e:
        ns.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        _log("HTTP 转发失败 %s:%d：%s" % (host2, port2, e))
        return
    new_lines = [method + " " + path + " " + parts[2]]
    for line in lines[1:]:
        if line == "":
            continue
        if line.lower().startswith("proxy-connection:"):
            continue
        new_lines.append(line)
    try:
        upstream.sendall(("\r\n".join(new_lines) + "\r\n\r\n").encode("ascii", "replace"))
        if rest:
            upstream.sendall(rest)
        _pump(ns, upstream)
    except Exception as e:
        _log("HTTP 转发异常：%s" % e)


def _pump(client, upstream):
    # 关 Nagle：TLS 握手 / 交互式小包不用等合包，页面首字节更快
    for sk in (client, upstream):
        try:
            sk.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
    conn_iface = getattr(_tls_conn, "iface", "") or ""
    _register_iface_client(conn_iface, client, upstream)

    def copy(src, dst, down=False):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if down:
                    _add_down_bytes(conn_iface, len(data))
                _throttle(len(data))
                dst.sendall(data)
        except Exception:
            pass

    t1 = threading.Thread(target=copy, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=copy, args=(upstream, client, True), daemon=True)
    t1.start()
    t2.start()
    # 等上游→客户端方向结束（响应已送达），随后关闭两端以解开 client→upstream 方向的阻塞
    t2.join(600)
    try:
        client.close()
    except Exception:
        pass
    try:
        upstream.close()
    except Exception:
        pass
    t1.join(5)
    _unregister_iface_client(conn_iface, client, upstream)
