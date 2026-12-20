#!/usr/bin/env python3
"""DNS 分流：国内域名 -> 路由器 DNS；其它 -> VPN DNS。"""
import os
import socket
import struct
import sys
import threading
import time

DOMESTIC = [
    ".cn", "baidu.com", "bdstatic.com", "baidupcs.com", "bcebos.com",
    "qq.com", "qpic.cn", "qlogo.cn", "gtimg.com", "tencent.com", "weixin.qq.com",
    "taobao.com", "tmall.com", "alicdn.com", "aliyun.com", "alipay.com", "aliimg.com",
    "jd.com", "360buyimg.com", "bilibili.com", "bilivideo.com", "hdslb.com",
    "weibo.com", "sina.com.cn", "sinaimg.cn", "163.com", "126.net", "netease.com",
    "youku.com", "iqiyi.com", "mgtv.com", "douyin.com", "bytedance.com",
    "toutiao.com", "ixigua.com", "pstatp.com", "kuaishou.com", "xiaomi.com",
    "mi.com", "huawei.com", "honor.com", "meituan.com", "dianping.com",
    "pinduoduo.com", "yangkeduo.com", "zhihu.com", "zhimg.com", "douban.com",
    "csdn.net", "gitee.com", "cnblogs.com", "51cto.com", "autonavi.com",
    "amap.com", "gaode.com", "qqmail.com", "vivo.com", "vivo.com.cn",
    "oppo.com", "realme.com", "oneplus.com", "apple.com.cn", "icloud.com.cn",
    "aliyuncs.com", "myqcloud.com", "wechat.com", "weixin.com", "wx.qq.com",
]


def is_domestic(name):
    n = (name or "").lower().rstrip(".")
    for d in DOMESTIC:
        if d.startswith("."):
            if n.endswith(d):
                return True
        elif n == d or n.endswith("." + d):
            return True
    return False


def qname(data):
    if len(data) < 13:
        return ""
    pos = 12
    labels = []
    while pos < len(data):
        ln = data[pos]
        if ln == 0 or (ln & 0xC0):
            break
        pos += 1
        labels.append(data[pos:pos + ln].decode("ascii", "replace"))
        pos += ln
    return ".".join(labels)


def _ifindex(path):
    """读当前活动隧道接口（由代理写入），解析失败返回 0 表示不绑定。"""
    if not path:
        return 0
    try:
        name = open(path, "r", encoding="utf-8").read().strip()
        if not name:
            return 0
        return socket.if_nametoindex(name)
    except Exception:
        return 0


def forward(query, server, tcp=False, ifindex=0):
    """转发 DNS 查询。ifindex>0 时把 socket 绑定到该 utun：
    主账号重连时默认路由会短暂没有隧道，公共 DNS 绑定到活着的备用隧道才不会走直连被污染。
    绑定查询失败则退回不绑定再试一次，避免接口失效时整条解析断掉。"""
    try:
        if not tcp:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if ifindex:
                try:
                    s.setsockopt(socket.IPPROTO_IP, 25, struct.pack("I", ifindex))
                except Exception:
                    pass
            s.settimeout(1.5)
            s.sendto(query, (server, 53))
            data, _ = s.recvfrom(8192)
            s.close()
            return data
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if ifindex:
            try:
                s.setsockopt(socket.IPPROTO_IP, 25, struct.pack("I", ifindex))
            except Exception:
                pass
        s.settimeout(1.5)
        s.connect((server, 53))
        s.sendall(struct.pack(">H", len(query)) + query)
        ln = s.recv(2)
        if len(ln) < 2:
            s.close()
            return None
        n = struct.unpack(">H", ln)[0]
        buf = b""
        while len(buf) < n:
            d = s.recv(n - len(buf))
            if not d:
                break
            buf += d
        s.close()
        return buf
    except Exception:
        if ifindex:
            return forward(query, server, tcp=tcp, ifindex=0)
        return None


DOMESTIC_FALLBACK = "223.5.5.5"

# 按「解析结果是不是国内 IP」来分流的匹配器（--cn-ip= 传入 CIDR 文件时启用）。
# 比按域名后缀判断准得多：baidu.com 被 CNAME 到海外节点时也能识别出来。
_CN = None


class CnMatcher(object):
    def __init__(self, path):
        self.pairs = []
        try:
            import ipaddress
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if "/" not in line or line.startswith("#"):
                        continue
                    try:
                        n = ipaddress.ip_network(line, strict=False)
                    except Exception:
                        continue
                    if n.version != 4:
                        continue
                    self.pairs.append((int(n.network_address), int(n.netmask)))
        except Exception:
            self.pairs = []

    def contains(self, ip):
        try:
            v = int.from_bytes(socket.inet_aton(ip), "big")
        except Exception:
            return False
        for net, mask in self.pairs:
            if (v & mask) == net:
                return True
        return False


def _answer_ips(data):
    """从 DNS 响应里取出所有 A 记录的 IPv4（只要能跳过 name 字段即可）。"""
    try:
        if len(data) < 12:
            return []
        qd = struct.unpack(">H", data[4:6])[0]
        an = struct.unpack(">H", data[6:8])[0]
        pos = 12
        for _ in range(qd):
            while pos < len(data) and data[pos] != 0:
                if data[pos] & 0xC0:
                    pos += 1
                    break
                pos += data[pos] + 1
            pos += 1 + 4
        ips = []
        for _ in range(an):
            while pos < len(data):
                ln = data[pos]
                if ln == 0:
                    pos += 1
                    break
                if ln & 0xC0:
                    pos += 2
                    break
                pos += ln + 1
            if pos + 10 > len(data):
                break
            typ, cls, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            if typ == 1 and cls == 1 and rdlen == 4:
                ips.append(".".join(str(b) for b in data[pos:pos + 4]))
            pos += rdlen
        return ips
    except Exception:
        return []


FOREIGN_ALT = ("1.1.1.1", "8.8.8.8")
_FOREIGN_STATE = {"primary_dead_until": 0.0}
ACTIVE_IFACE_FILE = ""


def forward_foreign(data, foreign, tcp=False):
    """先问 VPN 下发的 DNS；它挂了（有些节点 10.96.0.1 的 53 端口不通）
    就换公共 DNS —— 这些查询本身走隧道出去，拿到的是干净结果。
    绝不直接回落到路由器 DNS：那会给回污染地址（google → Facebook 的 IP）。
    公共 DNS 绑定当前活动隧道（ACTIVE_IFACE_FILE）：主账号重连时默认路由短暂失去隧道，
    这样解析会走另一条活着的账号，不会落到直连物理网卡被污染。"""
    now = time.time()
    order = []
    if now >= _FOREIGN_STATE["primary_dead_until"]:
        order.append(foreign)
    order += [s for s in FOREIGN_ALT if s != foreign]
    idx = 0
    for s in order:
        if s in FOREIGN_ALT:
            if not idx:
                idx = _ifindex(ACTIVE_IFACE_FILE)
            r = forward(data, s, tcp=tcp, ifindex=idx)
        else:
            r = forward(data, s, tcp=tcp)
        if r is not None:
            return r
    if foreign in order:
        _FOREIGN_STATE["primary_dead_until"] = now + 300
    return None


_CN_NAME_TTL = 600
_cn_names = {}          # 域名 -> 过期时间：A 记录全是国内 IP 的域名，后续 AAAA/HTTPS 查询也走国内 DNS


def _is_cn_name(name):
    try:
        return _cn_names.get((name or "").lower().rstrip("."), 0) > time.time()
    except Exception:
        return False


def _mark_cn_name(name):
    try:
        _cn_names[(name or "").lower().rstrip(".")] = time.time() + _CN_NAME_TTL
    except Exception:
        pass


def _resolve(data, name, domestic, foreign, tcp=False):
    """国内域名走路由器 DNS（就近 CDN）；其它域名只信国外 DNS。

    绝不把路由器 DNS 的结果用于国外域名：本机实测它对 google 返回
    185.45.5.35、对 youtube 返回 31.13.92.37（Facebook 的地址），浏览器
    拿去连就会看到「您的连接不是专用连接」（证书名不匹配）。这种污染对
    AAAA 查询同样存在，而浏览器优先用 IPv6，所以「按 IPv4 归属判断」
    那条路根本挡不住 AAAA。

    国外 DNS 全挂时返回 None，由上层回 SERVFAIL：让浏览器明确知道解析失败，
    好过给它一个假地址却让用户以为是证书问题。

    另外还有一类域名：后缀不在国内名单里，但服务器本身就在国内（itab.link、
    文件 CDN 这类国产服务）。以前这类也被丢给 VPN DNS，拿到的 CDN 节点是
    「按 VPN 出口地区」分配的，本机根本连不上（实测 files.itab.link 拿到
    183.201.232.46:443 超时，而路由器 DNS 给的 42.231.141.83 只要 20ms）。
    所以先用路由器 DNS 解析 A，**全部/任一 A 记录属于国内网段才采信**——
    DNS 污染通常返回的是海外 IP，会被这一步挡住，仍走国外 DNS。
    """
    if is_domestic(name):
        r = forward(data, domestic, tcp=tcp)
        if r is None:
            r = forward(data, DOMESTIC_FALLBACK, tcp=tcp)
        return r
    if _CN is not None:
        t, _cls = qtype(data)
        if t == 1:
            r = forward(data, domestic, tcp=tcp)
            ips = _answer_ips(r) if r else []
            if ips and any(_CN.contains(ip) for ip in ips):
                _mark_cn_name(name)
                return r
        elif _is_cn_name(name):
            r = forward(data, domestic, tcp=tcp)
            if r and len(r) >= 12 and (((r[6] << 8) | r[7]) > 0):
                return r
    return forward_foreign(data, foreign, tcp=tcp)


def _servfail(data):
    """按原查询构造 SERVFAIL 应答（保留 question，客户端才能正确匹配）。"""
    try:
        if len(data) < 12:
            return b""
        qid = data[:2]
        pos, qd = 12, struct.unpack(">H", data[4:6])[0]
        end = pos
        for _ in range(max(1, qd)):
            while end < len(data) and data[end] != 0:
                end += 1 if data[end] & 0xC0 else data[end] + 1
            end += 1
        end += 4
        if end > len(data):
            end = len(data)
        flags = 0x8182          # QR + RD/RA，RCODE=2 (SERVFAIL)
        return qid + struct.pack(">HHHHH", flags, 1, 0, 0, 0) + data[12:end]
    except Exception:
        return b""


# ---------------------------------------------------------------- 缓存
# 每次解析都要等国内 DNS 超时 + 隧道往返，同一域名在几秒内会被反复问很多次
# （一个网页几十个域名，加上 mDNSResponder 的重试）。缓存 60 秒能把这部分耗时降到 0。
_CACHE = {}
_CACHE_LOCK = threading.Lock()
_CACHE_TTL = 60


def qtype(data):
    """取 question 里的 (qtype, qclass)。

    不能拿报文最后 4 个字节当标识：带 EDNS 的查询（浏览器都会带）尾部是
    OPT 记录，A 和 AAAA 的尾部完全一样，缓存就会把 AAAA 的应答回给 A 查询，
    客户端看到 question 不匹配只能丢掉 —— 表现就是浏览器解析不出 IPv4，
    只剩 IPv6 记录（本机 IPv6 又不通），最后落到被污染的结果上。
    """
    try:
        if len(data) < 12:
            return (0, 0)
        pos = 12
        while pos < len(data):
            ln = data[pos]
            if ln == 0:
                pos += 1
                break
            if ln & 0xC0:
                pos += 2
                break
            pos += ln + 1
        if pos + 4 > len(data):
            return (0, 0)
        return struct.unpack(">HH", data[pos:pos + 4])
    except Exception:
        return (0, 0)


def _cache_key(data):
    try:
        t, c = qtype(data)
        return (qname(data).lower(), t, c)
    except Exception:
        return None


def _cache_get(key, qid):
    if not key:
        return None
    with _CACHE_LOCK:
        item = _CACHE.get(key)
    if not item:
        return None
    body, exp = item
    if time.time() > exp:
        with _CACHE_LOCK:
            _CACHE.pop(key, None)
        return None
    return qid + body[2:]  # 换成客户端自己的事务 ID


def _cache_put(key, resp):
    if not key or not resp or len(resp) < 12:
        return
    with _CACHE_LOCK:
        if len(_CACHE) > 3000:
            now = time.time()
            for k in [k for k, (b, e) in _CACHE.items() if e < now]:
                _CACHE.pop(k, None)
        _CACHE[key] = (resp, time.time() + _CACHE_TTL)


def resolve_cached(data, name, domestic, foreign, tcp=False):
    key = _cache_key(data)
    hit = _cache_get(key, data[:2])
    if hit:
        return hit
    resp = _resolve(data, name, domestic, foreign, tcp=tcp)
    if resp:
        _cache_put(key, resp)
    return resp


def _allowed(ip):
    return ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("127.")


def serve_udp(sock, domestic, foreign):
    # 并发处理：串行时一个慢查询（3 秒）会把后面所有查询都堵住，
    # 浏览器一个页面并发几十个域名，串行会让整页卡住。
    def handle(data, addr):
        try:
            name = qname(data)
            resp = resolve_cached(data, name, domestic, foreign)
            if not resp:
                resp = _servfail(data)     # 解析失败也要明确回一个应答，别让客户端干等
            if resp:
                sock.sendto(resp, addr)
        except Exception:
            pass

    while True:
        try:
            data, addr = sock.recvfrom(8192)
        except Exception:
            break
        if not _allowed(addr[0]):
            continue
        threading.Thread(target=handle, args=(data, addr), daemon=True).start()


def _tcp_conn(conn, addr, domestic, foreign):
    try:
        conn.settimeout(5)
        ln = conn.recv(2)
        if len(ln) < 2:
            return
        n = struct.unpack(">H", ln)[0]
        buf = b""
        while len(buf) < n:
            d = conn.recv(n - len(buf))
            if not d:
                break
            buf += d
        name = qname(buf)
        resp = resolve_cached(buf, name, domestic, foreign, tcp=True)
        if not resp:
            resp = _servfail(buf)
        if resp:
            conn.sendall(struct.pack(">H", len(resp)) + resp)
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def serve_tcp(sock, domestic, foreign):
    while True:
        try:
            conn, addr = sock.accept()
        except Exception:
            break
        threading.Thread(target=_tcp_conn, args=(conn, addr, domestic, foreign), daemon=True).start()


def main():
    port = 53
    domestic = "192.168.5.1"
    foreign = "10.96.0.1"
    pidfile = ""
    cn_ip = ""
    check = False
    for a in sys.argv[1:]:
        if a == "--check":
            check = True
        elif a.startswith("--port="):
            port = int(a.split("=", 1)[1])
        elif a.startswith("--domestic="):
            domestic = a.split("=", 1)[1]
        elif a.startswith("--foreign="):
            foreign = a.split("=", 1)[1]
        elif a.startswith("--cn-ip="):
            cn_ip = a.split("=", 1)[1]
        elif a.startswith("--pidfile="):
            pidfile = a.split("=", 1)[1]
    if check:
        print("ok")
        return 0
    global _CN, ACTIVE_IFACE_FILE
    for a in sys.argv[1:]:
        if a.startswith("--active-iface-file="):
            ACTIVE_IFACE_FILE = a.split("=", 1)[1]
    if cn_ip:
        m = CnMatcher(cn_ip)
        if m.pairs:
            _CN = m
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind(("0.0.0.0", port))
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind(("0.0.0.0", port))
    t.listen(64)
    # pidfile 必须等绑定成功后再写：端口被占用时进程会退出，
    # 若先写就留下死 pid，界面据此判断「中继没起来」→ 反复重启、DNS 反复回退。
    if pidfile:
        try:
            with open(pidfile, "w") as f:
                f.write(str(os.getpid()))
        except Exception:
            pass
    print("dns_split pid=%d port=%d domestic=%s foreign=%s mode=%s"
          % (os.getpid(), port, domestic, foreign, "ip" if _CN else "domain"), flush=True)
    threading.Thread(target=serve_tcp, args=(t, domestic, foreign), daemon=True).start()
    serve_udp(u, domestic, foreign)
    return 0


if __name__ == "__main__":
    sys.exit(main())
