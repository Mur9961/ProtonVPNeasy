# -*- coding: utf-8 -*-
"""
ui.py - ProtonVPNeasy (macOS) 界面（ttk 原生控件，简洁功能优先）
功能：服务器清单 / 测速 / 自动选优 / 连接(免密码) / 断开 / 局域网共享 / 一键提取 / 归档清理 / 日志
"""
from __future__ import annotations

import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import fcntl
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import core

APP_NAME = "ProtonVPNeasy"
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")


_LOCK_FILE = None


def _single_instance():
    """用文件锁保证只有一个实例；重复双击直接退出。"""
    global _LOCK_FILE
    try:
        core.initialize_app()
        path = os.path.join(core.CONFIG_DIR, "app.lock")
        _LOCK_FILE = open(path, "w")
        fcntl.flock(_LOCK_FILE, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False
    except Exception:
        return True


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.settings = core.get_settings()
        self.servers = []
        self.worker_busy = False
        self.login_proc = None
        self.desired_connected = False
        self.desired_server = None
        self.last_reconnect = 0.0
        self.share_on = False
        self.sync_tick = 0
        self._progress = 0
        self._bar = None
        self._bar_proc = None
        self._bar_signal = ""
        self.want_connected = False
        self.reconnect_attempts = 0
        self._was_connected = False
        self._dns_ok = False
        self.connecting = False
        self.down_since = 0.0
        self.failed_server = None
        self.last_attempt_server = None
        self._autoshare_done = False
        self._sharing_starting = False
        self._split_busy = False
        self._split_try_at = 0.0
        # 时段选优规则（near/far）：启动时记下，只有跨过 20:00 / 08:00 才算切换
        self._tz_rule_tag = core.tz_rule_tag()
        self._tz_switch_at = 0.0
        # 跨线程更新界面一律排进队列，由主线程执行（见 _post）
        self._ui_q = queue.Queue()
        self._ui_main = threading.current_thread()

        root.title(APP_NAME)
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        # 小屏上固定 1280 会超出屏幕，右侧凭据区（账号 2）会被挤到屏幕外点不到
        w, h = min(1280, max(1000, sw - 40)), min(860, max(680, sh - 100))
        root.geometry("%dx%d+%d+%d" % (w, h, max(0, (sw - w) // 2), max(0, (sh - h) // 2)))
        root.minsize(1000, 680)
        try:
            style = ttk.Style()
            style.theme_use("aqua")
        except Exception:
            pass

        self._build()
        self.load_servers()
        self._init_log()
        core.remove_expired_deleted(24)
        self._update_deleted()
        self._update_share_ui()
        # 刚启动时先把心跳标成 "waiting"：如果登录前守护比我们先起来并被 launchd 拉起，
        # 它就能继续连接，由界面等它完成后再接管（否则一上来就让它让位，永远白干）。
        self.marker_phase = "waiting"
        self._tick()
        self._drain_ui()
        root.after(600, self._startup_setup)

    # ------------------------------------------------------------ 构建界面
    def _build(self):
        root = self.root
        # 顶部标题
        head = ttk.Frame(root, padding=(14, 10, 14, 6))
        head.pack(fill="x")
        self.logo_img = None
        try:
            from PIL import Image, ImageTk
            p = os.path.join(ASSETS, "ProtonVPNeasy.png")
            if os.path.exists(p):
                im = Image.open(p)
                # 窗口/Dock 图标
                try:
                    self._icon_img = ImageTk.PhotoImage(im.resize((128, 128), Image.LANCZOS))
                    root.iconphoto(True, self._icon_img)
                except Exception:
                    pass
                # 头部 logo
                self.logo_img = ImageTk.PhotoImage(im.resize((48, 48), Image.LANCZOS))
                ttk.Label(head, image=self.logo_img).pack(side="left", padx=(0, 12))
        except Exception:
            pass
        t = ttk.Frame(head)
        t.pack(side="left")
        ttk.Label(t, text=APP_NAME, font=("PingFang SC", 18, "bold")).pack(anchor="w")
        ttk.Label(t, text="Proton VPN 免费服务器管理器 · 一键选优 · 局域网共享",
                  foreground="#7B7691").pack(anchor="w")
        head_right = ttk.Frame(head)
        head_right.pack(side="right")
        self.status_lbl = ttk.Label(head_right, text="● 未连接", font=("PingFang SC", 12, "bold"),
                                    foreground="#7B7691")
        self.status_lbl.pack(anchor="e")
        self.mode_lbl = ttk.Label(head_right, text="", font=("PingFang SC", 9),
                                  foreground="#7B7691")
        self.mode_lbl.pack(anchor="e")

        # 工具栏
        bar = ttk.Frame(root, padding=(14, 4, 14, 4))
        bar.pack(fill="x")
        self.btn_best = ttk.Button(bar, text="⚡ 自动最优连接", command=self.on_auto_best)
        self.btn_best.pack(side="left", padx=3)
        self.btn_conn = ttk.Button(bar, text="连接所选", command=self.on_connect)
        self.btn_conn.pack(side="left", padx=3)
        self.btn_disc = ttk.Button(bar, text="断开", command=self.on_disconnect)
        self.btn_disc.pack(side="left", padx=3)
        self.btn_scan = ttk.Button(bar, text="扫描延迟", command=self.on_scan)
        self.btn_scan.pack(side="left", padx=3)
        self.btn_deep = ttk.Button(bar, text="检测所选", command=self.on_deep)
        self.btn_deep.pack(side="left", padx=3)
        ttk.Button(bar, text="导出 .ovpn", command=self.on_export_ovpn).pack(side="left", padx=3)
        ttk.Button(bar, text="导出路由器版", command=self.on_export_router).pack(side="left", padx=3)
        self.btn_cancel = ttk.Button(bar, text="中断获取", command=self.on_cancel, state="disabled")
        self.btn_cancel.pack(side="left", padx=3)
        self.btn_purge = ttk.Button(bar, text="清理不可用", command=self.on_purge)
        self.btn_purge.pack(side="left", padx=3)

        bar2 = ttk.Frame(root, padding=(14, 2, 14, 6))
        bar2.pack(fill="x")
        ttk.Label(bar2, text="协议").pack(side="left", padx=(0, 6))
        self.var_proto = tk.StringVar(value=self.settings.get("Protocol", "udp").upper())
        cb = ttk.Combobox(bar2, textvariable=self.var_proto, values=["UDP", "TCP"], width=6,
                          state="readonly")
        cb.pack(side="left")
        cb.bind("<<ComboboxSelected>>", lambda e: self._on_proto())
        ttk.Button(bar2, text="全选并测延迟", command=self.on_alltest).pack(side="left", padx=(12, 3))
        ttk.Button(bar2, text="清空已删除", command=self.on_cleardel).pack(side="left", padx=3)
        self.lbl_del = ttk.Label(bar2, text="已删除区：--", foreground="#7B7691")
        self.lbl_del.pack(side="left", padx=12)

        # 主区域：表格 + 右侧卡片
        main = ttk.Frame(root, padding=(14, 4, 14, 4))
        main.pack(fill="both", expand=True)

        left = ttk.Frame(main)
        left.pack(side="left", fill="both", expand=True)

        # 选项：放进左列顶部（不再横跨全宽），右侧空出让右侧卡片整体上移
        opt = ttk.LabelFrame(left, text="选项", padding=8)
        opt.pack(fill="x", pady=(0, 6))
        self.chk = {}
        specs = [
            ("AutoReconnect", "断线自动重连", True), ("AutoBest", "重连时自动选最优", True),
            ("AutoConnectBest", "启动后自动连接最优服务器", True), ("AutoShareOnConnect", "连接前自动开启局域网共享", False),
            ("DisconnectOnExit", "彻底退出时断开 VPN", True), ("StartMinimized", "启动后最小化到托盘", False),
            ("AutoStartBoot", "开机自动启动（登录后）", False), ("CloseToTray", "点关闭时最小化到托盘", False),
            ("BootBeforeLogin", "开机即连（登录前，后台）", False),
            ("LocalSplitCN", "本机国内直连（仅国外走 VPN）", False),
            ("TzAutoSwitch", "20点/8点自动切换最优", True),
        ]
        for i, (key, text, default) in enumerate(specs):
            val = self.settings.get("CloseBehavior") != "exit" if key == "CloseToTray" else \
                bool(self.settings.get(key, default))
            var = tk.BooleanVar(value=val)
            cbx = ttk.Checkbutton(opt, text=text, variable=var,
                                  command=lambda k=key, v=var: self._on_opt(k, v))
            cbx.grid(row=i % 6, column=i // 6, sticky="w", padx=6, pady=2)
            self.chk[key] = var
        cols = ("country", "name", "ip", "lat", "udp", "tcp", "status")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="extended")
        heads = {"country": "国家", "name": "服务器", "ip": "IP", "lat": "延迟(ms)",
                 "udp": "UDP 端口", "tcp": "TCP 端口", "status": "状态"}
        widths = {"country": 110, "name": 130, "ip": 130, "lat": 80, "udp": 170, "tcp": 150, "status": 100}
        for c in cols:
            self.tree.heading(c, text=heads[c])
            self.tree.column(c, width=widths[c], anchor="w")
        vsb = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        right_outer = ttk.Frame(main, width=310)
        right_outer.pack(side="right", fill="y", padx=(10, 0))
        right_outer.pack_propagate(False)
        right_canvas = tk.Canvas(right_outer, width=300, highlightthickness=0, bd=0)
        right_vsb = ttk.Scrollbar(right_outer, orient="vertical", command=right_canvas.yview)
        right_canvas.configure(yscrollcommand=right_vsb.set)
        right_canvas.pack(side="left", fill="both", expand=True)
        right_vsb.pack(side="right", fill="y")
        right = ttk.Frame(right_canvas)
        right_canvas.create_window((0, 0), window=right, anchor="nw", width=292)
        right.bind("<Configure>", lambda e: right_canvas.configure(scrollregion=right_canvas.bbox("all")))

        # 凭据：两组账号分页放，竖直空间只多一个标签栏，不会把输入框挤出窗口
        cr = ttk.LabelFrame(right, text="OpenVPN 凭据", padding=4)
        cr.pack(fill="x", pady=(0, 4))
        nb = ttk.Notebook(cr)
        nb.pack(fill="x")
        t1 = ttk.Frame(nb, padding=4)
        t2 = ttk.Frame(nb, padding=4)
        nb.add(t1, text="账号 1")
        nb.add(t2, text="账号 2")
        self.nb_cred = nb

        r1 = ttk.Frame(t1); r1.pack(fill="x", pady=(0, 3))
        ttk.Label(r1, text="用户", width=5).pack(side="left")
        self.tb_user = ttk.Entry(r1)
        self.tb_user.insert(0, self.settings.get("OvpnUser", ""))
        self.tb_user.pack(side="left", fill="x", expand=True)
        r2 = ttk.Frame(t1); r2.pack(fill="x", pady=(0, 3))
        ttk.Label(r2, text="密码", width=5).pack(side="left")
        self.tb_pass = ttk.Entry(r2, show="•")
        self.tb_pass.insert(0, self.settings.get("OvpnPass", ""))
        self.tb_pass.pack(side="left", fill="x", expand=True)
        self.btn_save_restart = ttk.Button(t1, text="保存并重启",
                                           command=self.on_save_restart)
        self.btn_save_restart.pack(fill="x")

        # 第二组账号：用于「同一台服务器开两条隧道」的聚合
        r3 = ttk.Frame(t2); r3.pack(fill="x", pady=(0, 3))
        ttk.Label(r3, text="用户", width=5).pack(side="left")
        self.tb_user2 = ttk.Entry(r3)
        self.tb_user2.insert(0, self.settings.get("OvpnUser2", ""))
        self.tb_user2.pack(side="left", fill="x", expand=True)
        r4 = ttk.Frame(t2); r4.pack(fill="x", pady=(0, 3))
        ttk.Label(r4, text="密码", width=5).pack(side="left")
        self.tb_pass2 = ttk.Entry(r4, show="•")
        self.tb_pass2.insert(0, self.settings.get("OvpnPass2", ""))
        self.tb_pass2.pack(side="left", fill="x", expand=True)
        self.var_dual = tk.BooleanVar(value=bool(self.settings.get("DualAccount", True)))
        ttk.Checkbutton(t2, text="双账号（两路隧道同时在线）", variable=self.var_dual,
                        command=self._on_dual_toggle).pack(anchor="w")
        self.var_failover = tk.BooleanVar(value=bool(self.settings.get("DualFailover", True)))
        ttk.Checkbutton(t2, text="限速自动切号（主备切换、不聚合；取消则按连接聚合）",
                        variable=self.var_failover,
                        command=self._on_failover_toggle).pack(anchor="w")

        # 局域网共享
        sh = ttk.LabelFrame(right, text="局域网共享", padding=4)
        sh.pack(fill="x", pady=(0, 4))
        btnrow = ttk.Frame(sh); btnrow.pack(fill="x")
        self.btn_share = ttk.Button(btnrow, text="启用共享", command=self.on_share_toggle)
        self.btn_share.pack(side="left", fill="x", expand=True)
        ttk.Button(btnrow, text="连接设备", command=self.on_show_clients).pack(side="left", fill="x", expand=True, padx=(4, 0))
        self.var_gateway = tk.BooleanVar(value=False)
        ttk.Checkbutton(sh, text="网关模式（设备只改网关）",
                        variable=self.var_gateway, command=self.on_gateway_toggle).pack(anchor="w")
        self.var_split = tk.BooleanVar(value=True)
        ttk.Checkbutton(sh, text="国内直连分流（国内走路由器）",
                        variable=self.var_split, command=self.on_split_toggle).pack(anchor="w")
        row = ttk.Frame(sh)
        row.pack(fill="x")
        ttk.Label(row, text="端口").pack(side="left")
        self.var_port = tk.StringVar(value=str(self.settings.get("LanPort", 7891)))
        ttk.Entry(row, textvariable=self.var_port, width=6).pack(side="left", padx=(6, 12))
        ttk.Label(row, text="固定地址").pack(side="left")
        self.var_alias = tk.StringVar(value=core.normalize_alias(self.settings.get("LanAlias", "pr.vpn")))
        ent_alias = ttk.Entry(row, textvariable=self.var_alias, width=10)
        ent_alias.pack(side="left", padx=6)
        ttk.Label(row, text=".local", foreground="#7B7691").pack(side="left")
        ent_alias.bind("<Return>", lambda e: self._apply_alias())
        ent_alias.bind("<FocusOut>", lambda e: self._apply_alias())

        row_rate = ttk.Frame(sh)
        row_rate.pack(fill="x")
        ttk.Label(row_rate, text="总限速").pack(side="left")
        self.var_rate = tk.StringVar(value=("%g" % float(self.settings.get("ProxyRateLimitMBps", 6) or 0)))
        ent_rate = ttk.Entry(row_rate, textvariable=self.var_rate, width=5)
        ent_rate.pack(side="left", padx=6)
        ttk.Label(row_rate, text="MB/s").pack(side="left")
        ttk.Button(row_rate, text="确定", width=4,
                   command=lambda: self._apply_rate_limit(feedback=True)).pack(side="left", padx=(6, 6))
        self.lbl_rate = ttk.Label(row_rate, text="", foreground="#7B7691")
        self.lbl_rate.pack(side="left")
        ent_rate.bind("<Return>", lambda e: self._apply_rate_limit(feedback=True))
        self._refresh_rate_label()

        row_pc = ttk.Frame(sh)
        row_pc.pack(fill="x")
        ttk.Label(row_pc, text="每账号并发").pack(side="left")
        self.var_perconn = tk.StringVar(value=("%d" % int(self.settings.get("ProxyPerUplinkConcurrency", 1) or 0)))
        ent_pc = ttk.Entry(row_pc, textvariable=self.var_perconn, width=5)
        ent_pc.pack(side="left", padx=6)
        ttk.Label(row_pc, text="条").pack(side="left")
        ttk.Button(row_pc, text="确定", width=4,
                   command=lambda: self._apply_per_uplink(feedback=True)).pack(side="left", padx=(6, 6))
        self.lbl_perconn = ttk.Label(row_pc, text="", foreground="#7B7691")
        self.lbl_perconn.pack(side="left")
        ent_pc.bind("<Return>", lambda e: self._apply_per_uplink(feedback=True))
        self._refresh_perconn_label()

        # 本机系统代理：让本机浏览器等跟随系统代理的应用也走共享端口 7891，
        # 这样总限速、双账号切换同样作用于本机流量（NeatDownloadManager 等独立代理设置的下载器需单独设）。
        try:
            _sp = core.system_proxy_status()
            _myport = int(self.settings.get("LanPort", 7891))
            _sp_on = bool(_sp["Enabled"] and _sp["Host"] in ("127.0.0.1", "localhost")
                          and _sp["Port"] == _myport)
        except Exception:
            _sp_on = False
        self.var_sysproxy = tk.BooleanVar(value=_sp_on)
        ttk.Checkbutton(sh, text="本机系统代理（本机应用也走共享端口）",
                        variable=self.var_sysproxy,
                        command=self._on_sysproxy_toggle).pack(anchor="w")

        self.lbl_share = ttk.Label(sh, text="○ 未启用", foreground="#7B7691")
        self.lbl_share.pack(fill="x")

        # Proton 账号
        ac = ttk.LabelFrame(right, text="Proton 账号", padding=4)
        ac.pack(fill="x")
        self.btn_fetch = ttk.Button(ac, text="一键提取免费服务器", command=self.on_fetch)
        self.btn_fetch.pack(fill="x")
        row2 = ttk.Frame(ac)
        row2.pack(fill="x", pady=(4, 0))
        ttk.Label(row2, text="平台").pack(side="left")
        plat = {"windows": "仅 Windows", "macos": "仅 macOS", "both": "Windows + macOS"}.get(
            self.settings.get("ExtractPlatform", "both"), "Windows + macOS")
        self.var_plat = tk.StringVar(value=plat)
        ttk.Combobox(row2, textvariable=self.var_plat, values=["仅 Windows", "仅 macOS", "Windows + macOS"],
                     state="readonly", width=18).pack(side="left", padx=6)


        # 日志
        logf = ttk.LabelFrame(root, text="运行日志", padding=6)
        logf.pack(fill="both", expand=False, padx=14, pady=(4, 4))
        self.log_text = tk.Text(logf, height=5, bg="#1F1B3C", fg="#E9E6FA",
                                font=("Menlo", 10), bd=0, highlightthickness=0)
        lsb = ttk.Scrollbar(logf, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=lsb.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")

        # 状态栏
        sb = ttk.Frame(root, padding=(14, 4, 14, 6))
        sb.pack(fill="x")
        self.lbl_status = ttk.Label(sb, text="就绪", foreground="#7B7691")
        self.lbl_status.pack(side="left")
        self.progress = ttk.Progressbar(sb, length=220, mode="determinate")
        self.progress.pack(side="right", padx=(8, 0))
        self.lbl_live = ttk.Label(sb, text="", foreground="#7C5CFF")
        self.lbl_live.pack(side="right")

    # ------------------------------------------------------------ 日志 / 状态
    def _post(self, fn):
        """后台线程要改界面，统一走这里交给主线程执行。

        Tk 不是线程安全的：在别的线程里直接调 root.after 也会碰 Tcl 解释器，
        偶发 SIGSEGV 直接把整个窗口崩掉（共享/连接这些线程里都有日志回调）。
        """
        try:
            if threading.current_thread() is self._ui_main:
                fn()
                return
        except Exception:
            pass
        try:
            self._ui_q.put(fn)
        except Exception:
            pass

    def _drain_ui(self):
        try:
            for _ in range(80):
                try:
                    fn = self._ui_q.get_nowait()
                except queue.Empty:
                    break
                try:
                    fn()
                except Exception:
                    pass
        except Exception:
            pass
        try:
            self.root.after(80, self._drain_ui)
        except Exception:
            pass

    def _log(self, msg, level="INFO"):
        line = "%s [%s] %s" % (datetime.now().strftime("%H:%M:%S"), level, msg)
        core.log(msg, level)
        self._post(lambda: self._append(line))

    def _append(self, line):
        try:
            self.log_text.insert("end", line + "\n")
            self.log_text.see("end")
        except Exception:
            pass

    def _set_live(self, t):
        self._post(lambda: self.lbl_live.configure(text=t))

    def _set_progress(self, v):
        self._post(lambda: self.progress.configure(value=v))

    # ------------------------------------------------------------ 数据
    def load_servers(self):
        self.servers = core.get_server_inventory()
        if self.servers:
            n = core.apply_latency_cache(self.servers)
            self._log("已载入 %d 台服务器" % len(self.servers), "OK")
            if n:
                self._log("已套用测速缓存：%d 台" % n, "OK")
        else:
            self._log("没有服务器配置，请先「一键提取免费服务器」", "WARN")
        self._sort()
        self._refresh_tree()

    def _sort(self):
        def key(s):
            r = s.get("Reachable")
            return (0 if r is True else (1 if r is None else 2),
                    s.get("Latency") if s.get("Latency") is not None else 999999,
                    s.get("Country", ""), s.get("Name", ""))
        self.servers.sort(key=key)

    def _refresh_tree(self):
        self.tree.delete(*self.tree.get_children())
        for s in self.servers:
            self.tree.insert("", "end", values=(
                s.get("Country", ""), s.get("Name", ""), s.get("Ip", ""),
                "" if s.get("Latency") is None else s["Latency"],
                "/".join(str(p) for p in s.get("UdpPorts", [])),
                "/".join(str(p) for p in s.get("TcpPorts", [])),
                "● " + s.get("Status", "未知")))

    def _selected(self):
        sel = self.tree.selection()
        if not sel:
            return None
        i = self.tree.index(sel[0])
        return self.servers[i] if 0 <= i < len(self.servers) else None

    def _proto(self):
        return self.var_proto.get().lower()

    # ------------------------------------------------------------ 测速
    def on_scan(self):
        if self.worker_busy:
            self._log("有任务正在执行", "WARN")
            return
        targets = [s for s in self.servers if s.get("Ip")]
        if not targets:
            self._log("没有可测速的服务器", "WARN")
            return
        self._log("开始测速：%d 台" % len(targets))
        self.worker_busy = True
        self._set_progress(10)
        self._set_live("正在测速...")

        def work():
            try:
                probes = core.measure_latency_batch(targets, 443, 1500)
                alive = 0
                for p in probes:
                    srv = next((s for s in self.servers if s["Name"] == p["Name"] and s["Country"] == p["Country"]), None)
                    if not srv:
                        continue
                    srv["Reachable"] = bool(p["Reachable"])
                    srv["Latency"] = p["Latency"]
                    if p["Reachable"]:
                        alive += 1
                        if srv["Status"] != "已连接":
                            srv["Status"] = "可达"
                    elif srv["Status"] != "已连接":
                        srv["Status"] = "不可达"
                core.save_latency_cache(self.servers)
                self._log("测速完成：%d/%d 可达" % (alive, len(targets)), "OK")
                self._set_live("可达 %d 台" % alive)
                self._sort()
                self._post(self._refresh_tree)
            except Exception as e:
                self._log("测速失败：" + str(e), "ERROR")
            finally:
                self._set_progress(0)
                self.worker_busy = False

        threading.Thread(target=work, daemon=True).start()

    def on_alltest(self):
        if self.servers:
            self.tree.selection_set(self.tree.get_children())
        self._log("已全选 %d 台，开始测试延迟..." % len(self.servers))
        self.on_scan()

    def on_deep(self):
        srv = self._selected()
        if not srv:
            self._log("请先选择一台服务器", "WARN")
            return
        self._log("正在真实握手验证：%s..." % srv["Name"])

        def work():
            hs = core.test_protocol_handshake(srv, self._proto(), 8000)
            srv["Status"] = "可达(TLS通过)" if hs["Ok"] else "不可达"
            srv["Reachable"] = hs["Ok"]
            self._log(("握手成功：" if hs["Ok"] else "握手失败：") + hs["Note"], "OK" if hs["Ok"] else "WARN")
            self._post(self._refresh_tree)

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ 连接
    def on_auto_best(self, exclude_name="", switch_from=""):
        if self.worker_busy:
            self._log("有任务正在执行", "WARN")
            return
        self.worker_busy = True
        self.btn_best.configure(state="disabled")
        self._log("正在挑选最优服务器（延迟 + 真实握手）...")

        def work():
            try:
                best = core.select_best_server(self.servers, self._proto(), 15,
                                               progress=lambda m: self._set_live(m),
                                               exclude_name=exclude_name)
                if not best and exclude_name:
                    self._log("排除失效服务器后没有可用节点，放开全池重选", "WARN")
                    best = core.select_best_server(self.servers, self._proto(), 15,
                                                   progress=lambda m: self._set_live(m))
                if not best:
                    self._log("没有找到可用服务器", "ERROR")
                    return
                # 时段切换：新规则下的最优还是当前这台，就别白白断开重连
                if switch_from and best.get("Name") == switch_from:
                    self._log("新时段最优仍是 %s，保持当前连接" % switch_from, "OK")
                    return
                self._log("最优：%s (%s ms)" % (best["Name"], best["Latency"]), "OK")
                self._do_connect(best)
            except Exception as e:
                self._log("选优失败：" + str(e), "ERROR")
            finally:
                self.worker_busy = False
                self._post(lambda: self.btn_best.configure(state="normal"))

        threading.Thread(target=work, daemon=True).start()

    def on_export_ovpn(self):
        srv = self._selected()
        if not srv:
            self._log("请先在列表里选中一台服务器", "WARN")
            return
        from tkinter import filedialog
        proto = self._proto()
        default = "%s.protonvpn.%s.ovpn" % (srv["Name"], proto)
        path = filedialog.asksaveasfilename(
            parent=self.root, title="导出 OpenVPN 配置",
            initialfile=default, defaultextension=".ovpn",
            filetypes=[("OpenVPN 配置", "*.ovpn")])
        if not path:
            return
        try:
            core.export_ovpn(srv, proto, path)
            self._log("已导出：%s (%s)" % (path, proto.upper()), "OK")
        except Exception as e:
            self._log("导出失败：" + str(e), "ERROR")

    def on_export_router(self):
        srv = self._selected()
        if not srv:
            self._log("请先在列表里选中一台服务器", "WARN")
            return
        from tkinter import filedialog
        default = "%s.router.tcp443.ovpn" % srv["Name"]
        path = filedialog.asksaveasfilename(
            parent=self.root, title="导出路由器兼容配置（TCP 443）",
            initialfile=default, defaultextension=".ovpn",
            filetypes=[("OpenVPN 配置", "*.ovpn")])
        if not path:
            return
        try:
            core.export_ovpn(srv, "tcp", path, router_mode=True)
            self._log("已导出路由器版：%s（TCP 443，单服务器）" % path, "OK")
        except Exception as e:
            self._log("导出失败：" + str(e), "ERROR")

    def on_connect(self):
        srv = self._selected()
        if not srv:
            self._log("请先选择一台服务器", "WARN")
            return
        self._do_connect(srv)

    def _do_connect(self, server):
        self.want_connected = True
        self.connecting = True
        core.set_manual_off(False)
        self.last_attempt_server = server
        proto = self._proto()

        def work():
            try:
                if self.settings.get("AutoShareOnConnect") and not core.get_lan_share_status()["Running"]:
                    self._autoshare_done = True
                    self._log("按设置先开启局域网共享...", "OK")
                    self._enable_share()
                self._log("正在连接 %s [%s] ..." % (server["Name"], proto.upper()))
                self._post(lambda: self.status_lbl.configure(text="正在连接...", foreground="#E0A03A"))
                core.start_vpn(server, proto)
                if core.wait_vpn_connected(25):
                    st = core.get_vpn_status()
                    self.desired_connected = True
                    self.want_connected = True
                    self.reconnect_attempts = 0
                    self.desired_server = server
                    self.failed_server = None
                    self.down_since = 0.0
                    server["Status"] = "已连接"
                    server["Reachable"] = True
                    self._log("连接成功：%s  内网地址 %s" % (server["Name"], st["Ip"]), "OK")
                    self._update_conn_ui(st)
                    # 主隧道刚起来：清掉上一轮的失败退避，立刻拉副隧道（副隧道只在主隧道通了之后建）
                    self._dual_retry_at = 0
                    self._post(self._guard_dual_tunnel)
                else:
                    core.stop_vpn()
                    # 保持 want_connected=True：自动重连要继续重试，不能一次失败就放弃。
                    self.failed_server = server
                    server["Status"] = "连接失败"
                    self._log("连接失败，日志末尾：", "ERROR")
                    for l in core.get_last_vpn_log_lines():
                        self._log("  " + l, "ERROR")
                self._post(self._refresh_tree)
            except Exception as e:
                msg = str(e)
                if "请先填写" in msg:
                    self.want_connected = False
                    self.reconnect_attempts = 0
                self.failed_server = server
                self._log("连接出错：" + msg, "ERROR")
                try:
                    core.stop_vpn()
                except Exception:
                    pass
            finally:
                self.connecting = False

        threading.Thread(target=work, daemon=True).start()

    def on_disconnect(self):
        # 手动断开要让登录前守护也别自动连回来
        core.set_manual_off(True)

        def work():
            core.stop_vpn()
            self.desired_connected = False
            self.want_connected = False
            self.reconnect_attempts = 0
            self.down_since = 0.0
            self.failed_server = None
            for s in self.servers:
                if s["Status"] == "已连接":
                    s["Status"] = "已断开"
            self._post(self._refresh_tree)
            self._post(lambda: self.status_lbl.configure(text="● 未连接", foreground="#7B7691"))
            self._log("已断开连接", "OK")

        threading.Thread(target=work, daemon=True).start()

    @staticmethod
    def _account_name(iface, ups):
        """把隧道接口名映射成账号名。uplinks 固定为 [主(账号1), 副(账号2)]，主重连时也不会互换。"""
        if not iface or not ups:
            return ""
        try:
            idx = ups.index(iface)
        except ValueError:
            return ""
        return ("账号%d" % (idx + 1)) if idx in (0, 1) else ""

    def _fo_info(self):
        try:
            return core._proxy_mod().get_failover_state()
        except Exception:
            return {}

    def _backup_serving(self):
        """智能切换模式下，主账号断开/重连时副账号是否仍在正常承载代理流量。"""
        try:
            ps = self._fo_info()
            if ps.get("Mode") != "failover":
                return False
            ups = list(ps.get("Uplinks") or [])
            act = ps.get("Active") or ""
            off = set(ps.get("Unavailable") or [])
            d = core.dual_status()
            if not d.get("Enabled"):
                return False
            sec = d.get("Iface") or ""
            return bool(act and act == sec and act in ups and act not in off)
        except Exception:
            return False

    def _refresh_mode_label(self):
        """右上角显示双账号模式状态：
        · 智能切换模式：「当前使用账号1/账号2 · 双账号切换」，切号瞬间即更新（重连期间也不消失）；
        · 聚合模式：两路隧道都就绪时显示「多路聚合」。"""
        try:
            ps = core._proxy_mod().get_failover_state()
            mode = ps.get("Mode") or ""
            ups = list(ps.get("Uplinks") or [])
            active = ps.get("Active") or ""
            text, color = "", "#7B7691"
            if mode == "failover":
                if active and active in ups:
                    acct = self._account_name(active, ups)
                    text = ("当前使用%s · 双账号切换" % acct) if acct else "双账号切换"
                    color = "#22B573"
            else:
                up = core.test_vpn_session_alive(core.get_vpn_status())["Up"]
                has2 = core.has_second_account()
                enabled = bool(up and has2 and len(ups) >= 2 and core.dual_status()["Enabled"])
                if enabled:
                    text = "多路聚合"
                    color = "#22B573"
            key = (mode, active, tuple(ups), text)
            if key != getattr(self, "_mode_dbg", None):
                self._mode_dbg = key
                self._log("右上角双账号状态：%s（模式=%s 当前=%s 上游=%s）"
                          % (text or "不显示", mode, active or "-", "、".join(ups) or "-"), "INFO")
            self._post(lambda: self.mode_lbl.configure(text=text, foreground=color))
        except Exception as e:
            try:
                self._log("聚合状态字判定异常：%s" % e, "WARN")
            except Exception:
                pass
            try:
                self._post(lambda: self.mode_lbl.configure(text="", foreground="#7B7691"))
            except Exception:
                pass

    def _update_conn_ui(self, st):
        self._refresh_mode_label()
        if not core.test_vpn_session_alive(st)["Up"]:
            if self.connecting:
                self._post(lambda: self.status_lbl.configure(
                    text="● 正在连接...", foreground="#E0A03A"))
                return
            # 智能切换：主账号重连/掉线期间，副账号仍在承载流量，别显示成「未连接」
            if getattr(self, "_failover_busy", False) or self._backup_serving():
                ps = self._fo_info()
                ups = list(ps.get("Uplinks") or [])
                act = ps.get("Active") or ""
                cur = self._account_name(act, ups) or "备用账号"
                others = [u for u in ups if u != act]
                old = self._account_name(others[0], ups) if others else ""
                old = old or "主账号"
                if getattr(self, "_failover_busy", False):
                    txt = "● %s重连中（当前使用%s）" % (old, cur)
                else:
                    txt = "● %s离线（当前使用%s）" % (old, cur)
                self._post(lambda t=txt: self.status_lbl.configure(text=t, foreground="#E0A03A"))
                return
            self._post(lambda: self.status_lbl.configure(
                text="● 未连接", foreground="#7B7691"))
            return
        srv = next((s for s in self.servers if s["Status"] == "已连接"), None)
        name = srv["Name"] if srv else st.get("Server", "")
        if not name:
            self._post(lambda: self.status_lbl.configure(text="● 已连接", foreground="#22B573"))
            return
        lat = (" · %sms" % srv["Latency"]) if (srv and srv.get("Latency") is not None) else ""
        country = srv["Country"].split("-", 1)[-1] if srv else ""
        txt = "● 已连接 %s %s%s" % (country, name, lat)
        self._post(lambda: self.status_lbl.configure(text=txt, foreground="#22B573"))

    # ------------------------------------------------------------ 共享
    def on_share_toggle(self):
        if core.get_lan_share_status()["Running"]:
            threading.Thread(target=self._disable_share, daemon=True).start()
        else:
            threading.Thread(target=self._enable_share, daemon=True).start()

    # ------------------------------------------------------------ 双账号聚合
    def _ensure_dual_tunnel(self):
        """为当前服务器补建第二条隧道（第二组账号）。失败退避 5 分钟再试。"""
        if getattr(self, "_dual_busy", False):
            return
        if time.time() < getattr(self, "_dual_retry_at", 0):
            return
        self._dual_busy = True

        def work():
            try:
                st = core.get_vpn_status()
                name = st.get("Server") or ""
                srv = next((s for s in self.servers if s.get("Name") == name), None)
                if not srv:
                    return
                # 副隧道目标服务器：运行期 .dual-cmd 覆盖 → 设置 DualSecondServer → 默认跟主隧道同服务器。
                # 不同服务器聚合可绕开单台免费服务器的带宽瓶颈（代价：各连接出口 IP 不一致）。
                same = True
                want = getattr(self, "_dual_second", None)
                if want is None:
                    try:
                        want = (core.get_settings().get("DualSecondServer") or "").strip()
                    except Exception:
                        want = ""
                if want and want != name:
                    cand = next((s for s in self.servers if s.get("Name") == want), None)
                    if cand:
                        srv, same = cand, False
                    else:
                        self._log("聚合副服务器 %s 不存在，改用主服务器 %s" % (want, name), "WARN")
                self._log("双账号聚合：正在为 %s 建立第二条隧道..." % srv["Name"], "INFO")
                ok, msg = core.start_second_tunnel(srv, st.get("Protocol") or "udp")
                if ok:
                    main_iface = core._vpn_interface()
                    if main_iface and msg and msg != main_iface:
                        try:
                            core._proxy_mod().set_uplinks([main_iface, msg])
                        except Exception:
                            pass
                        self._dual_retry_at = 0
                        self._log("双账号聚合已就绪：主 %s + 副 %s（%s %s）"
                                  % (main_iface, msg, "同服务器" if same else "另一服务器", srv["Name"]), "OK")
                    else:
                        # 接口名不对或撞名：宁可拆掉重来，也不能把代理上游配成同一个接口
                        try:
                            core.stop_second_tunnel()
                        except Exception:
                            pass
                        self._dual_retry_at = time.time() + 60
                        self._log("双账号聚合未启用：主副接口异常（主 %s / 副 %s），稍后重试"
                                  % (main_iface or "?", msg or "?"), "WARN")
                else:
                    self._dual_retry_at = time.time() + 60
                    self._log("双账号聚合未启用：%s（1 分钟后重试）" % msg, "WARN")
            except Exception as e:
                self._dual_retry_at = time.time() + 60
                self._log("双账号聚合异常：%s" % e, "ERROR")
            finally:
                self._dual_busy = False

        threading.Thread(target=work, daemon=True).start()

    def _guard_dual_tunnel(self):
        """副隧道掉了就补建；主隧道完全不受影响。
        账号 2 没填（或聚合被关闭）时，主动停掉残留的副隧道，回到干净的单路。"""
        try:
            if getattr(self, "_failover_busy", False):
                return
            if not self.settings.get("DualAccount", True) or not core.has_second_account():
                # 单账号模式：清掉任何残留副隧道，别让上一轮的双路进程一直挂着。
                # 放后台：若此刻正在建副隧道，stop 要等它释放全局锁，不能卡住心跳线程。
                if core._second_pids() or core.dual_status()["Enabled"]:
                    threading.Thread(target=core.stop_second_tunnel, daemon=True).start()
                    self._log("已回到单隧道：清理残留副隧道", "INFO")
                return
            if not core.get_vpn_status()["AdapterUp"]:
                return
            if not core.dual_status()["Enabled"]:
                self._ensure_dual_tunnel()
        except Exception:
            pass

    def _maybe_autoshare(self, force=False):
        """按设置自动开启局域网共享。

        关键点：开机时隧道是「登录前守护」先建好的，界面走的是接管分支而不是 _do_connect，
        所以自动共享必须在这里也触发一次，否则共享会一直停在关闭态。
        """
        if self._autoshare_done and not force:
            return
        if not self.settings.get("AutoShareOnConnect"):
            return
        try:
            if core.get_lan_share_status()["Running"]:
                self._autoshare_done = True
                return
        except Exception:
            pass
        if self._sharing_starting:
            return
        self._sharing_starting = True
        self._autoshare_done = True
        self._log("按设置自动开启局域网共享...", "OK")

        def work():
            try:
                try:
                    ok = self._enable_share()
                except Exception as e:
                    ok = False
                    self._log("自动开启局域网共享异常：%s" % e, "ERROR")
                if ok:
                    self._autoshare_tries = 0
                    return
                # 端口被上一个实例占着/系统还没释放时启动会失败，过一会儿重试
                self._autoshare_done = False
                n = getattr(self, "_autoshare_tries", 0) + 1
                self._autoshare_tries = n
                if n <= 5:
                    self._log("自动开启局域网共享未成功（端口可能被占用），8 秒后第 %d 次重试" % n, "WARN")
                    self._post(lambda: self.root.after(8000, lambda: self._maybe_autoshare(force=True)))
            finally:
                self._sharing_starting = False

        threading.Thread(target=work, daemon=True).start()

    def _enable_share(self):
        try:
            p = int(self.var_port.get().strip() or "7891")
        except Exception:
            p = 7891
        if p < 1024 or p > 65535:
            p = 7891
        self._post(lambda: self.var_port.set(str(p)))
        try:
            r = core.start_lan_share(p)
            # 真正连一下再报成功：以前只看返回值，端口没监听也显示「已开启」
            ok_port = False
            for _ in range(6):
                try:
                    c = socket.create_connection(("127.0.0.1", p), 2)
                    c.close()
                    ok_port = True
                    break
                except Exception:
                    time.sleep(0.4)
            if not ok_port:
                raise OSError("端口 %d 没能开始监听（可能被占用）" % p)
            self._log("局域网共享已开启：端口 %d" % p, "OK")
            up = core.get_lan_share_upstream()
            self._log("共享上游：%s" % up["Text"], "OK" if up["Mode"] != "direct" else "WARN")
            self._publish_alias(p)
            addr = core.get_alias_address(p)
            ips = core.get_lan_ip_addresses()
            if addr:
                self._log("其他设备代理设为：" + addr, "OK")
                if ips:
                    self._log("不认 .local 的设备可改用：" + " 或 ".join("%s:%d" % (i, p) for i in ips))
            elif ips:
                self._log("其他设备代理设为：" + " 或 ".join("%s:%d" % (i, p) for i in ips), "OK")
            self._update_share_ui()
            return True
        except Exception as e:
            self._log("开启共享失败：" + str(e), "ERROR")
            self._update_share_ui()
            return False

    def _publish_alias(self, port=None):
        try:
            p = int(port or self.var_port.get().strip() or "7891")
        except Exception:
            p = 7891
        name = self.var_alias.get().strip() or "pr.vpn"
        try:
            st = core.start_alias(name, p)
        except Exception as e:
            self._log("固定地址发布失败：" + str(e), "WARN")
            return
        if st["Running"]:
            self._log("固定地址已发布：%s:%s（局域网内直接填这个，换 WiFi 也不用改设备）" % (st["Host"], p), "OK")
            if st.get("Ip"):
                self._log("老设备不认 .local 时，hosts 加一行：%s  %s" % (st["Ip"], st["Host"]))
            self._alias_warned = False
        else:
            if not getattr(self, "_alias_warned", False):
                self._alias_warned = True
                self._log("固定地址 %s 未生效（%s），仍可用 IP:端口"
                          % (core.alias_host(name), st.get("Err") or "mDNS 未就绪"), "WARN")

    def _ensure_alias(self, port=None):
        """共享开着但别名掉了（换网络/进程退出）时静默补发。"""
        try:
            if core.get_alias_status()["Running"]:
                return
        except Exception:
            return
        now = time.time()
        if now - getattr(self, "_alias_retry_at", 0.0) < 20:
            return
        self._alias_retry_at = now
        threading.Thread(target=self._publish_alias, args=(port,), daemon=True).start()

    def _apply_alias(self):
        nm = core.normalize_alias(self.var_alias.get())
        if self.var_alias.get().strip().lower() != nm:
            self.var_alias.set(nm)
        if self.settings.get("LanAlias") == nm:
            return
        self.settings["LanAlias"] = nm
        try:
            core.save_settings(self.settings)
        except Exception:
            pass
        if core.get_lan_share_status()["Running"]:
            def work():
                self._publish_alias()
                self._update_share_ui()
            threading.Thread(target=work, daemon=True).start()

    def _refresh_rate_label(self):
        try:
            v = float(self.settings.get("ProxyRateLimitMBps", 0) or 0)
        except Exception:
            v = 0.0
        if v > 0:
            txt = "全部连接合计 ≤ %g MB/s（≈%g Mbps）" % (v, v * 8)
        else:
            txt = "全部连接合计 不限（0=关闭）"
        try:
            self.lbl_rate.config(text=txt)
        except Exception:
            pass

    def _refresh_perconn_label(self):
        try:
            v = int(self.settings.get("ProxyPerUplinkConcurrency", 0) or 0)
        except Exception:
            v = 0
        if v > 0:
            txt = "每个账号同时最多 %d 条连接（两条隧道合计 %d 条，0=不限）" % (v, v * 2)
        else:
            txt = "不限并发（0=关闭）"
        try:
            self.lbl_perconn.config(text=txt)
        except Exception:
            pass

    def _apply_per_uplink(self, feedback=False):
        raw = self.var_perconn.get().strip()
        try:
            v = int(float(raw))
            if v < 0:
                v = 0
        except Exception:
            v = int(self.settings.get("ProxyPerUplinkConcurrency", 1) or 0)
            self.var_perconn.set(str(v))
            if feedback:
                self._log("并发值无效，请输入整数（如 1、2；0=不限）", "WARN")
            return
        cur = int(self.settings.get("ProxyPerUplinkConcurrency", 0) or 0)
        if cur == v:
            if feedback:
                self._log("每账号并发已是 %s" % (("%d 条" % v) if v > 0 else "不限"), "INFO")
            return
        self.settings["ProxyPerUplinkConcurrency"] = v
        try:
            core.save_settings(self.settings)
        except Exception:
            pass
        self.var_perconn.set(str(v))
        self._refresh_perconn_label()
        try:
            core.set_lan_share_per_uplink(v)
            if v > 0:
                self._log("每账号并发已设为 %d 条（每条隧道同时最多 %d 条连接，合计 %d 条）" % (v, v, v * 2), "OK")
            else:
                self._log("每账号并发限制已关闭（不限）", "OK")
        except Exception as e:
            self._log("设置每账号并发失败：%s" % e, "WARN")

    def _apply_rate_limit(self, feedback=False):
        raw = self.var_rate.get().strip().lower().replace(" ", "")
        unit = 1.0  # 默认 MB/s
        try:
            if raw.endswith("mbps") or raw.endswith("mbit"):
                unit = 1.0 / 8.0
                raw = raw.replace("mbps", "").replace("mbit", "")
            elif raw.endswith("mb/s"):
                unit = 1.0
                raw = raw[:-4]
            elif raw.endswith("mb"):
                unit = 1.0
                raw = raw[:-2]
            elif raw.endswith("kb/s") or raw.endswith("k"):
                unit = 1.0 / 1024.0
                raw = raw.replace("kb/s", "").rstrip("k")
            v = float(raw) * unit
            if v < 0:
                v = 0.0
        except Exception:
            v = float(self.settings.get("ProxyRateLimitMBps", 6) or 0)
            self.var_rate.set("%g" % v)
            if feedback:
                self._log("限速值无效，请输入数字（MB/s），例如 6、0.5 或 0（不限）", "WARN")
            return
        cur = float(self.settings.get("ProxyRateLimitMBps", 0) or 0)
        if abs(cur - v) < 1e-9:
            if feedback:
                self._log("代理总限速已是 %g MB/s（全部连接合计）" % v, "INFO")
            return
        self.settings["ProxyRateLimitMBps"] = v
        try:
            core.save_settings(self.settings)
        except Exception:
            pass
        self.var_rate.set("%g" % v)
        self._refresh_rate_label()
        try:
            core.set_lan_share_rate(v)
            if v > 0:
                self._log("代理总限速已设为 %g MB/s（全部连接合计，单连/并发共用）" % v, "OK")
            else:
                self._log("代理总限速已关闭（不限速）", "OK")
        except Exception as e:
            self._log("设置代理限速失败：%s" % e, "WARN")

    def _teardown_system_proxy(self, port=None):
        """共享停用/退出前关掉本机系统代理，避免代理指向没人监听的端口导致本机断网。"""
        try:
            sp = core.system_proxy_status()
            if sp["Enabled"] and sp["Host"] in ("127.0.0.1", "localhost", "::1"):
                core.set_system_proxy(False, sp["Port"] or port or 7891)
                try:
                    if getattr(self, "var_sysproxy", None) is not None:
                        self._post(lambda: self.var_sysproxy.set(False))
                except Exception:
                    pass
                self._log("已关闭本机系统代理（共享端口停用，避免本机断网）", "WARN")
        except Exception:
            pass

    def _on_sysproxy_toggle(self):
        """本机系统代理开关：立即改当前活动的网络服务，设置持久保存。"""
        want = bool(self.var_sysproxy.get())
        try:
            port = int(self.var_port.get().strip() or "7891")
        except Exception:
            port = 7891

        def work():
            ok, msg = core.set_system_proxy(want, port)
            if ok:
                self.settings["SystemProxyViaShare"] = want
                core.save_settings(self.settings)
                if want:
                    self._log("本机系统代理已开启：%s → 127.0.0.1:%d（本机浏览器等应用现在也走共享，受总限速与双账号切换控制）"
                              % (msg, port), "OK")
                else:
                    self._log("本机系统代理已关闭（%s 恢复直连）" % msg, "OK")
            else:
                self._log("设置本机系统代理失败：%s" % msg, "ERROR")
                self._post(lambda: self.var_sysproxy.set(not want))

        threading.Thread(target=work, daemon=True).start()

    def _disable_share(self):
        try:
            p = int(self.var_port.get().strip() or "7891")
        except Exception:
            p = 7891
        self._teardown_system_proxy(p)
        core.stop_lan_share(p)
        try:
            core.stop_alias()
        except Exception:
            pass
        self._log("局域网共享已关闭", "OK")
        self._update_share_ui()

    def _update_share_ui(self):
        sh = core.get_lan_share_status()
        p = self.var_port.get().strip() or "7891"
        if sh["Running"]:
            ips = core.get_lan_ip_addresses()
            fallback = " 或 ".join("%s:%s" % (i, p) for i in ips)
            al = core.get_alias_address(p)
            if al:
                addr = al + ("（或 %s）" % fallback if fallback else "")
            else:
                addr = fallback or "本机IP:%s" % p
            self._ensure_alias(p)
            dev = len(core.get_lan_share_clients())
            self._post(lambda: (
                self.lbl_share.configure(text="● 已开启（%d 个设备）\n代理：%s" % (dev, addr), foreground="#22B573"),
                self.btn_share.configure(text="关闭共享")))
        else:
            self._post(lambda: (
                self.lbl_share.configure(text="○ 未启用\n开启后其他设备用 %s%s 作代理" % (
                    core.alias_host(self.var_alias.get()), ":端口"), foreground="#7B7691"),
                self.btn_share.configure(text="启用共享")))

    def on_gateway_toggle(self):
        if self.var_gateway.get():
            try:
                r = core.enable_gateway(split=self.var_split.get())
                self._log("网关模式已开启：%s 网段 → %s" % (r["Subnet"], r["Utun"]), "OK")
                self._show_gateway_help(r)
            except Exception as e:
                self.var_gateway.set(False)
                self._log("开启网关模式失败：" + str(e), "ERROR")
        else:
            try:
                core.disable_gateway()
            except Exception:
                pass
            self._log("网关模式已关闭", "OK")

    def on_split_toggle(self):
        if not self.var_gateway.get():
            return
        try:
            core.disable_gateway()
            r = core.enable_gateway(split=self.var_split.get())
            self._log("分流已切换：%s" % ("国内直连、国外走 VPN" if r.get("Split") else "全部走 VPN"), "OK")
        except Exception as e:
            self._log("切换分流失败：" + str(e), "ERROR")

    def _show_gateway_help(self, r):
        ips = core.get_lan_ip_addresses()
        ip = ips[0] if ips else "192.168.1.10"
        prefix = ip.rsplit(".", 1)[0] if "." in ip else "192.168.1"
        win = tk.Toplevel(self.root)
        win.title("网关模式：设备设置")
        win.geometry("640x480")
        win.transient(self.root)
        txt = tk.Text(win, wrap="word", padx=14, pady=12,
                      font=("PingFang SC", 12), bg="#FFFFFF", fg="#222222", relief="flat")
        txt.pack(fill="both", expand=True)
        txt.insert("1.0",
            "网关模式已开启：%s 网段 → %s\n\n"
            "设备端（手机/电脑）只需把网络改成静态 IP，不用装任何软件：\n\n"
            "  IP 地址：%s.x（选没被占用的，如 %s.50）\n"
            "  子网掩码：255.255.255.0\n"
            "  路由器 / 网关：%s\n"
            "  DNS：%s（本机，自动做国内/国外 DNS 分流）\n\n"
            "保存后，设备所有流量（含 Telegram、UDP、游戏）都会经本机 VPN 出去。\n"
            "国内域名解析走路由器（快），国外域名解析走 VPN（干净）。\n\n"
            "注意：\n"
            "· 本机 VPN 断开时，网关模式会自动关闭；\n"
            "· 关闭本程序也会自动还原（pf 规则 / 转发 / DNS 服务）。\n"
            % (r["Subnet"], r["Utun"], prefix, prefix, ip, ip))
        txt.configure(state="disabled")
        ttk.Button(win, text="关闭", command=win.destroy).pack(pady=8)

    def on_show_clients(self):
        win = tk.Toplevel(self.root)
        win.title("连接设备")
        win.geometry("720x420")
        cols = ("ip", "conn", "since", "last", "target", "req")
        tv = ttk.Treeview(win, columns=cols, show="headings")
        for c, t, w in [("ip", "设备 IP", 130), ("conn", "连接数", 70), ("since", "首次连接", 90),
                        ("last", "最近活动", 90), ("target", "最近访问", 220), ("req", "请求数", 70)]:
            tv.heading(c, text=t)
            tv.column(c, width=w, anchor="w")
        tv.pack(fill="both", expand=True, padx=10, pady=10)
        note = ttk.Label(win, text="", foreground="#7B7691")
        note.pack(fill="x", padx=10, pady=(0, 8))
        ttk.Button(win, text="刷新", command=lambda: refresh()).pack(pady=(0, 10))

        def refresh():
            tv.delete(*tv.get_children())
            clients = core.get_lan_share_clients()
            for c in clients:
                tv.insert("", "end", values=(c["Ip"], c["Connections"], c["Since"], c["LastAt"],
                                             c["Target"], c["Requests"]))
            up = core.get_lan_share_upstream()["Text"]
            ips = core.get_lan_ip_addresses()
            p = self.var_port.get().strip()
            fallback = " 或 ".join("%s:%s" % (i, p) for i in ips) or "本机IP:%s" % p
            al = core.get_alias_address(p)
            note.configure(text="上游：%s   ·   代理地址 %s" % (
                up, ("%s（或 %s）" % (al, fallback)) if al else fallback))
        refresh()

    # ------------------------------------------------------------ 归档
    def _update_deleted(self):
        s = core.get_deleted_stats()
        if s["Count"] == 0:
            self._post(lambda: self.lbl_del.configure(text="已删除区：空"))
        else:
            self._post(lambda: self.lbl_del.configure(
                text="已删除区：%d 个文件 / %.1f MB（最早 %d 小时前）" % (s["Count"], s["SizeMB"], s["OldestHours"])))

    def on_cleardel(self):
        if not messagebox.askyesno("清空已删除", "确定清空「已删除」归档区？不可恢复。", icon="warning"):
            return
        r = core.clear_deleted_all()
        self._log("已清空归档区：%d 个文件" % r["Removed"], "OK")
        self._update_deleted()

    def on_purge(self):
        if self.worker_busy:
            self._log("有任务正在执行", "WARN")
            return
        total = sum(1 for s in self.servers if s.get("Ip"))
        if total == 0:
            self._log("没有可扫描的服务器", "WARN")
            return
        if not messagebox.askyesno("清理不可用", "扫描 %d 台，把连不上的配置移到「已删除」（可恢复）。" % total):
            return
        self._log("开始扫描 %d 台..." % total)
        self.worker_busy = True

        def work():
            try:
                probes = core.measure_latency_batch([s for s in self.servers if s.get("Ip")], 443, 1500)
                dead = [p for p in probes if not p["Reachable"]]
                if not dead:
                    self._log("全部可达，无需清理", "OK")
                    return
                if len(dead) > int(total * 0.6):
                    self._log("拒绝执行：%d/%d 超过 60%% 安全阈值" % (len(dead), total), "ERROR")
                    return
                paths = []
                for d in dead:
                    srv = next((s for s in self.servers if s["Name"] == d["Name"] and s["Country"] == d["Country"]), None)
                    if srv:
                        paths += [p for p in (srv["UdpConfig"], srv["TcpConfig"]) if p and os.path.exists(p)]
                if paths:
                    r = core.move_server_config_to_deleted(paths)
                    self._log("已归档 %d 个配置" % r["Moved"], "OK")
                self._post(self.load_servers)
                self._update_deleted()
            except Exception as e:
                self._log("清理失败：" + str(e), "ERROR")
            finally:
                self.worker_busy = False

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ 提取
    def on_fetch(self):
        if self.worker_busy:
            self._log("有任务正在执行", "WARN")
            return
        # 脚本只认 --all / --windows / --macos；传 --both 会掉进交互菜单直接退出
        plat = {"仅 Windows": "windows", "仅 macOS": "macos", "Windows + macOS": "all"}[self.var_plat.get()]
        node = self._find_node()
        if not node:
            self._log("找不到 Node.js，无法运行提取工具（brew install node）", "ERROR")
            return
        script = os.path.join(core.EXTRACT_TOOL, "extract_free_servers.js")
        if not os.path.exists(script):
            self._log("缺少 extract_free_servers.js", "ERROR")
            return
        self.worker_busy = True
        self.btn_cancel.configure(state="normal")
        out = os.path.join(core.ROOT, "下载", "免费服务器")
        os.makedirs(out, exist_ok=True)
        # --auto-login：界面拉起没有终端可输入，登录失效时自动弹浏览器等登录，成功后继续
        cmd = [node, script, "--" + plat, "--out=" + out, "--auto-login"]
        # 本机已连 VPN 时直连官网即可（走隧道）；没连 VPN 且共享在跑就借本机共享端口
        try:
            if not core.get_vpn_status().get("AdapterUp") and core.get_lan_share_status().get("Running"):
                port = int(self.var_port.get().strip() or "7891")
                cmd.append("--proxy=http://127.0.0.1:%d" % port)
        except Exception:
            pass
        self._log("开始提取（%s）..." % plat)
        try:
            self.login_proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                               text=True, bufsize=1)
        except Exception as e:
            self._log("启动失败：" + str(e), "ERROR")
            self.worker_busy = False
            self.btn_cancel.configure(state="disabled")
            return

        def reader():
            for line in self.login_proc.stdout:
                line = line.strip()
                if not line:
                    continue
                m = re.match(r"\[(\d+)/(\d+)\]", line)
                if m:
                    self._set_progress(int(65 + int(m.group(1)) * 33.0 / max(1, int(m.group(2)))))
                self._set_live(line)
                self._log(line)
            code = self.login_proc.wait()
            self._post(lambda: self._finish_fetch(code))

        threading.Thread(target=reader, daemon=True).start()

    def _finish_fetch(self, code):
        self.worker_busy = False
        self.btn_cancel.configure(state="disabled")
        self._set_progress(0)
        self._set_live("")
        self.login_proc = None
        if code == 0:
            # 提取工具把 ovpn 下到 下载/免费服务器/，界面读的是 服务器/ 目录 —— 必须导入，
            # 否则列表永远是安装包里自带的那份，提取了等于没提取。
            try:
                out = os.path.join(core.ROOT, "下载", "免费服务器")
                imp = core.import_extracted_servers(out, prune=True)
                if imp.get("Total", 0) == 0:
                    self._log("提取没有产出新配置（可能需要登录或网络失败），列表未变化", "WARN")
                else:
                    self._log("已导入服务器目录：新增 %d / 更新 %d / 未变化 %d / 跳过已删除 %d / 归档下线 %d"
                              % (imp.get("Added", 0), imp.get("Updated", 0),
                                 imp.get("Same", 0), imp.get("SkippedDeleted", 0),
                                 imp.get("Pruned", 0)), "OK")
                    if imp.get("Pruned"):
                        self._log("官方已下线的旧服务器已移入「已删除」：%s（可在已删除区恢复）"
                                  % "、".join(imp.get("PrunedServers") or [])[:200], "INFO")
            except Exception as e:
                self._log("导入提取结果失败：%s" % e, "ERROR")
            self._log("提取完成，刷新列表...", "OK")
            self.load_servers()
            self._update_deleted()
        else:
            self._log("提取进程退出，代码 %d" % code, "WARN")

    def on_cancel(self):
        try:
            if self.login_proc and self.login_proc.poll() is None:
                self.login_proc.kill()
            self._log("已中断提取", "WARN")
        except Exception:
            pass
        self.worker_busy = False
        self.btn_cancel.configure(state="disabled")

    def _find_node(self):
        import shutil
        for c in [shutil.which("node"),
                  "/Users/macmini/.dsh/dsh-runtimes/dsh-primary-runtime/dependencies/node/bin/node",
                  "/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"]:
            if c and os.path.isfile(c):
                return c
        return ""

    # ------------------------------------------------------------ 定时器
    def _check_tz_switch(self, now_connected):
        """跨过 20:00 / 08:00 时，把已连接的会话切到新时段的最优服务器。

        两套选优倾向差别很大（夜间挑同区/邻近，白天挑差 12 时区的错峰节点），
        只等「断线重连」根本触发不到，所以在时段边界主动切一次。
        """
        tag = core.tz_rule_tag()
        prev = getattr(self, "_tz_rule_tag", tag)
        if not tag:
            return
        if not prev:
            self._tz_rule_tag = tag          # 首次拿到规则：只记录，不动作
            return
        if tag == prev:
            return
        if not now_connected or not getattr(self, "desired_connected", False):
            self._tz_rule_tag = tag          # 没连着：更新记录，下次连接自然按新规则选
            return
        if not self.chk["TzAutoSwitch"].get():
            self._tz_rule_tag = tag
            self._log("时段已切换，但「20点/8点自动切换最优」未勾选，保持当前服务器", "INFO")
            return
        if self.worker_busy or self.connecting:
            return                           # 忙：tag 先不动，下个心跳再试
        if time.time() - self._tz_switch_at < 120:
            self._tz_rule_tag = tag
            return
        self._tz_rule_tag = tag
        self._tz_switch_at = time.time()
        label = "夜间（20:00 后，优先同区）" if tag == "near" else "白天（08:00 后，优先差 12 时区）"
        cur = self.desired_server.get("Name", "") if self.desired_server else ""
        self._log("进入%s时段，自动切换到当前最优服务器%s" % (
            label, ("（当前 %s）" % cur) if cur else ""), "OK")
        self.on_auto_best(switch_from=cur)

    def _tick_again(self):
        """请求文件分支要提前结束本轮心跳，但绝不能把心跳链断掉。

        以前这些分支直接 return，after 链断掉，界面从此不再刷新、
        也不再处理任何请求（看起来就像卡死/一直「重建中」）。
        """
        try:
            if getattr(self, "_tick_id", None):
                self.root.after_cancel(self._tick_id)
        except Exception:
            pass
        self._tick_id = self.root.after(1500, self._tick)

    def _tick(self):
        try:
            # 每 ~4.5 秒更新一次前台心跳，登录前守护据此让位
            self._mark_tick = getattr(self, "_mark_tick", 0) + 1
            if self._mark_tick % 3 == 1:
                core.touch_gui_marker(getattr(self, "marker_phase", "managing"))
            req = os.path.join(core.CONFIG_DIR, ".restart-request")
            if os.path.exists(req):
                try:
                    os.remove(req)
                except Exception:
                    pass
                self.on_save_restart()
                return self._tick_again()
            # 切换节点请求：写 "<节点名>" 到 .force-connect 即可让界面切过去（便于排查/脚本化）
            fc = os.path.join(core.CONFIG_DIR, ".force-connect")
            if os.path.exists(fc):
                try:
                    want_name = open(fc, encoding="utf-8").read().strip()
                    os.remove(fc)
                except Exception:
                    want_name = ""
                if want_name:
                    srv = next((s for s in self.servers if s.get("Name") == want_name), None)
                    if srv:
                        self._log("收到切换请求，连接到 %s ..." % want_name, "INFO")
                        self._do_connect(srv)
                    else:
                        self._log("切换请求的节点不存在：%s" % want_name, "ERROR")
                return self._tick_again()
            # DNS 中继重载：写 "reload" 到 .dns-cmd。中继是 root 进程，
            # 改了 dns_split.py 后只有界面这边有权限把它换掉（重启应用不会重启它）。
            dc = os.path.join(core.CONFIG_DIR, ".dns-cmd")
            if os.path.exists(dc):
                try:
                    cmd = open(dc, encoding="utf-8").read().strip()
                    os.remove(dc)
                except Exception:
                    cmd = ""
                if cmd == "reload":
                    def _reload_dns():
                        try:
                            ok = core.set_local_split_dns()
                            self._log("分流 DNS 中继已重载" if ok else "分流 DNS 中继重载失败",
                                      "OK" if ok else "ERROR")
                        except Exception as e:
                            self._log("分流 DNS 重载异常：%s" % e, "ERROR")
                    threading.Thread(target=_reload_dns, daemon=True).start()
                elif cmd == "flush":
                    def _flush_dns():
                        try:
                            r = core.flush_dns_cache()
                            self._log("DNS 缓存已清理：系统=%s 中继=%s" % (
                                "已刷新" if r.get("System") else "失败",
                                "已重启" if r.get("Relay") else "未在运行"), "OK")
                        except Exception as e:
                            self._log("清理 DNS 缓存异常：%s" % e, "ERROR")
                    threading.Thread(target=_flush_dns, daemon=True).start()
                return self._tick_again()
            # 手动触发一次「账号被限速」切换（排查/测试用）：写 "trigger" 到 .failover-cmd。
            ffc = os.path.join(core.CONFIG_DIR, ".failover-cmd")
            if os.path.exists(ffc):
                try:
                    os.remove(ffc)
                except Exception:
                    pass
                try:
                    ok = core._proxy_mod().force_failover()
                    self._log("手动触发切号：%s" % ("已触发" if ok else "当前不是智能切换模式或无备用隧道"), "WARN")
                except Exception as e:
                    self._log("手动触发切号失败：%s" % e, "ERROR")
                return self._tick_again()
            # 副隧道服务器切换（脚本/排查用）：写 "<服务器名>" 或 "auto" 到 .dual-cmd。
            # 例：echo jp-free-13 > .dual-cmd → 主隧道不变，副隧道改连日本并重建代理上游。
            dc2 = os.path.join(core.CONFIG_DIR, ".dual-cmd")
            if os.path.exists(dc2):
                try:
                    cmd2 = open(dc2, encoding="utf-8").read().strip()
                    os.remove(dc2)
                except Exception:
                    cmd2 = ""
                if cmd2:
                    def _dual_switch(want=cmd2):
                        try:
                            self._dual_second = None if want.lower() in ("auto", "same") else want
                            self._log("切换副隧道服务器：%s" % (want if self._dual_second else "跟随主服务器"), "INFO")
                            core.stop_second_tunnel()
                            self._dual_retry_at = 0
                            self._ensure_dual_tunnel()
                        except Exception as e:
                            self._log("切换副隧道服务器异常：%s" % e, "ERROR")
                    threading.Thread(target=_dual_switch, daemon=True).start()
                return self._tick_again()
            st = core.get_vpn_status()
            health = core.test_vpn_session_alive(st)
            self._update_conn_ui(st)
            now_connected = bool(health["Up"])
            fo_busy = getattr(self, "_failover_busy", False)
            backup_ok = self._backup_serving()
            service_up = now_connected or backup_ok
            try:
                core._proxy_mod().set_main_tunnel_up(now_connected)
            except Exception:
                pass
            if self._was_connected and not service_up and not fo_busy:
                self._log("检测到 VPN 已断开（%s）" % health["Reason"], "WARN")
            self._was_connected = service_up
            if not now_connected:
                if not fo_busy and self.down_since <= 0:
                    self.down_since = time.time()
            else:
                self.down_since = 0.0
            # 本机分流：勾了但还没生效就补上（开机由守护先连、或刚才应用失败的情况）
            self._reconcile_local_split(service_up and not fo_busy)
            # 双账号聚合：副隧道缺失就补（接管守护建的隧道时也走这里）
            if now_connected and self._mark_tick % 20 == 0:
                self._guard_dual_tunnel()
                # 主隧道 0/1、128/1 是默认出口：被副隧道顶掉时流量会静默退回直连，
                # 这里每 ~30 秒核对一次，缺了就补回来。
                try:
                    core.ensure_main_defaults()
                except Exception:
                    pass
            # 时段边界（20:00 / 08:00）：已连接时主动切到新时段的最优服务器
            self._check_tz_switch(now_connected)
            if not service_up and getattr(self, "var_gateway", None) and self.var_gateway.get():
                try:
                    core.disable_gateway()
                except Exception:
                    pass
                self.var_gateway.set(False)
                self._log("VPN 已断开，网关模式自动关闭", "WARN")
            # DNS 看门狗：VPN 未连接但系统 DNS 还指向 10.96.x 时自动恢复
            # （只切账号时副账号仍在服务，不动 DNS，避免打断另一条隧道上的解析）
            if not service_up:
                if not getattr(self, "_dns_ok", False):
                    try:
                        if core.system_dns_is_vpn():
                            core.restore_vpn_dns()
                            try:
                                core.stop_split_dns()
                            except Exception:
                                pass
                            self._log("VPN 未连接，已恢复系统 DNS", "OK")
                    except Exception:
                        pass
                    self._dns_ok = True
            else:
                self._dns_ok = False
            # 持续掉线 6 秒才认定失效，避免 OpenVPN 重协商期间误判。
            if (not now_connected) and self.down_since > 0 \
                    and (time.time() - self.down_since >= 6) \
                    and getattr(self, "want_connected", False) \
                    and self.chk["AutoReconnect"].get() \
                    and not getattr(self, "_failover_busy", False) \
                    and not self.worker_busy and not self.connecting:
                wait = 8 if self.reconnect_attempts < 5 else 30
                if time.time() - self.last_reconnect >= wait:
                    self.last_reconnect = time.time()
                    self.reconnect_attempts += 1
                    self.down_since = 0.0
                    failed = self.failed_server or self.desired_server
                    failed_name = failed.get("Name", "") if failed else ""
                    self._log("检测到断开（%s），自动重连（第 %d 次）"
                              % (health["Reason"], self.reconnect_attempts), "WARN")
                    for s in self.servers:
                        if s["Status"] == "已连接":
                            s["Status"] = "已断开"
                    self._post(self._refresh_tree)
                    if backup_ok and failed:
                        # 智能切换：副账号还在承载流量 → 只重连主账号，绝不把副账号一起拆掉
                        self._reconnect_main_only(failed)
                    elif self.chk["AutoBest"].get():
                        self._post(lambda n=failed_name: self.on_auto_best(exclude_name=n))
                    elif failed:
                        self._post(lambda s=failed: self._do_connect(s))
            self._update_share_ui()
            self.sync_tick += 1
            if self.sync_tick >= 3:
                self.sync_tick = 0
                for ch in core.sync_lan_share_upstream():
                    self._log("共享已切换：" + ch, "OK")
        except Exception:
            pass
        self._tick_id = self.root.after(1500, self._tick)

    # ------------------------------------------------------------ 启动
    def _init_log(self):
        self._log("%s 已启动" % APP_NAME, "OK")
        ovpn = core.find_openvpn()
        if ovpn:
            self._log("OpenVPN 已就绪：%s" % ovpn, "OK")
            if core.has_passwordless_sudo(ovpn):
                self._log("免密码授权：已就绪（连接 VPN 不再弹密码）", "OK")
            else:
                self._log("免密码授权：未设置（首次连接会弹一次管理员密码，之后不再弹）", "WARN")
        else:
            self._log("未检测到 Tunnelblick/openvpn：连接前需安装（openvpn 目录内有 dmg）", "WARN")

    def _startup_setup(self):
        # 清理上次异常退出残留的菜单栏 helper（但别杀掉本次刚拉起的）
        if getattr(self, "_bar_proc", None) is None:
            self._kill_helpers()
        # 清理上次异常退出留下的网关规则
        try:
            if os.path.exists(core._gw_state_file()):
                core.disable_gateway()
                self._log("已清理上次遗留的网关模式规则", "WARN")
        except Exception:
            pass
        # 若 VPN 未连接但 DNS 还指向 VPN，立即恢复
        try:
            if not core.get_vpn_status()["AdapterUp"] and core.system_dns_is_vpn():
                core.restore_vpn_dns()
                self._log("已恢复系统 DNS", "OK")
        except Exception:
            pass
        ovpn = core.find_openvpn()
        if ovpn and not core.has_passwordless_sudo(ovpn):
            self._log("首次连接会请求一次管理员密码（一次性写入免密码授权），之后连接不再弹密码", "WARN")
        # 登录前守护的状态先打到日志里：下次开机就能直接看出它什么时候被拉起
        try:
            bs = core.boot_agent_status()
            if bs["Installed"]:
                if bs["Alive"]:
                    st_ts = bs.get("StartTs") or bs.get("Ts") or 0
                    started = (time.strftime("%H:%M:%S", time.localtime(st_ts))
                               if st_ts else "未知")
                    self._log("登录前守护：运行中（%s，启动于 %s）" % (bs.get("State") or "-", started), "OK")
                else:
                    self._log("登录前守护：已安装（当前未运行，可能已让位）", "INFO")
                try:
                    with open(core.BOOT_PLIST, "r", encoding="utf-8") as f:
                        _cur = f.read()
                    if _cur.strip() != core.boot_agent_plist().strip():
                        if self.settings.get("BootBeforeLogin") and not getattr(self, "_boot_upgraded", False):
                            self._boot_upgraded = True
                            self._auto_apply_boot_agent()
                        else:
                            self._log("登录前守护配置与当前版本不一致：可在选项里取消再勾选一次以更新", "WARN")
                except Exception:
                    pass
        except Exception:
            pass
        adopted = self._adopt_existing_tunnel()
        if not adopted and self._daemon_is_working():
            self._log("登录前守护比界面先启动，正在连接；等它完成（最多 12 秒）...", "INFO")
            self.root.after(500, lambda: self._wait_daemon_then_connect(40))
            return
        self._take_over_ui()

    def _daemon_is_working(self):
        """守护进程是否正在（或刚完成）连接：是的话界面先别抢。"""
        try:
            bs = core.boot_agent_status()
        except Exception:
            return False
        if not bs.get("Alive") or bs.get("Gui"):
            return False
        if time.time() - float(bs.get("Ts") or 0) > 20:   # 心跳太旧，视为没在干活
            return False
        return (bs.get("State") or "") in ("starting", "disconnected", "retrying", "connected")

    def _wait_daemon_then_connect(self, left):
        if self._adopt_existing_tunnel():
            self._take_over_ui()
            return
        if left <= 0 or not self._daemon_is_working():
            self._log("登录前守护未完成连接，改由界面自己连接", "WARN")
            self._take_over_ui()
            return
        self.root.after(500, lambda: self._wait_daemon_then_connect(left - 1))

    def _take_over_ui(self):
        self.marker_phase = "managing"
        core.touch_gui_marker("managing")
        try:
            core.set_tunnel_failover_handler(self._on_tunnel_failover)
        except Exception:
            pass
        # 不管隧道是守护建的还是界面马上要建的，只要勾了「连接前自动开启局域网共享」就先开
        self._maybe_autoshare()
        # 接管已有隧道后立刻补建副隧道，不用等心跳轮询
        self._guard_dual_tunnel()
        if (self.chk.get("AutoConnectBest") and self.chk["AutoConnectBest"].get()
                and not self.want_connected):
            self._log("已启用「启动后自动连接最优服务器」，2 秒后开始...", "OK")
            self.root.after(2000, self._startup_autoconnect)

    def _startup_autoconnect(self):
        if self.worker_busy:
            return
        self._log("启动自动连接：正在挑选最优服务器...", "OK")
        self.on_auto_best()

    # ------------------------------------------------------------ 选项 / 关闭
    def _on_opt(self, key, var):
        # CloseToTray 不是独立配置项：settings 里只有 CloseBehavior，勾选状态由它反推。
        # 以前直接存 settings["CloseToTray"]，save_settings 只写 DEFAULTS 的键，会被静默丢弃。
        if key == "CloseToTray":
            self.settings["CloseBehavior"] = "tray" if var.get() else "exit"
        else:
            self.settings[key] = var.get()
        core.save_settings(self.settings)
        if key == "AutoShareOnConnect" and var.get():
            self._maybe_autoshare(force=True)
        if key == "AutoStartBoot":
            self._set_autostart(var.get())
        elif key == "BootBeforeLogin":
            self._apply_boot_agent(var.get())
        elif key == "LocalSplitCN":
            self._apply_local_split(var.get())

    def _on_proto(self):
        self.settings["Protocol"] = self._proto()
        core.save_settings(self.settings)

    def _set_autostart(self, enabled):
        plist_dir = os.path.expanduser("~/Library/LaunchAgents")
        plist = os.path.join(plist_dir, "com.protonvpneasy.plist")
        try:
            if enabled:
                os.makedirs(plist_dir, exist_ok=True)
                app_bundle = os.environ.get("PVNEASY_APP", "")
                exe = (os.path.join(app_bundle, "Contents", "MacOS", "ProtonVPNeasy")
                       if app_bundle else os.path.join(core.ROOT, "ProtonVPNeasy.app", "Contents", "MacOS", "ProtonVPNeasy"))
                content = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                           '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                           '<plist version="1.0"><dict>\n'
                           '  <key>Label</key><string>com.protonvpneasy</string>\n'
                           '  <key>ProgramArguments</key><array><string>%s</string></array>\n'
                           '  <key>RunAtLoad</key><true/>\n'
                           '</dict></plist>' % exe)
                with open(plist, "w") as f:
                    f.write(content)
                subprocess.run(["launchctl", "load", plist], capture_output=True)
            else:
                subprocess.run(["launchctl", "unload", plist], capture_output=True)
                if os.path.exists(plist):
                    os.remove(plist)
        except Exception as e:
            self._log("设置开机自启失败：" + str(e), "WARN")

    def _apply_boot_agent(self, enabled):
        """安装/移除“登录前”系统级守护（LaunchDaemon，需要一次管理员授权）。"""
        if enabled:
            self._log("正在安装登录前守护：会请求一次管理员密码（之后不再需要）...", "WARN")
            try:
                self.root.update()  # 先把日志刷到界面，再弹系统授权框
            except Exception:
                pass
            ok, msg = core.install_boot_agent()
            if ok:
                self._log("已启用：开机（磁盘解锁后、桌面登录前）自动连接 VPN", "OK")
            else:
                self.chk["BootBeforeLogin"].set(False)
                self.settings["BootBeforeLogin"] = False
                try:
                    core.save_settings(self.settings)
                except Exception:
                    pass
                self._log("启用登录前守护失败：" + msg, "ERROR")
        else:
            ok, msg = core.uninstall_boot_agent()
            if ok:
                self._log("已关闭登录前守护（开机不再后台连接）", "OK")
            else:
                self._log("关闭登录前守护失败：" + msg, "ERROR")

    def _apply_local_split(self, enabled, auto=False):
        """本机分流：国内网段直连，国外才走 VPN（不动局域网共享）。

        auto=True 表示后台自愈重放：失败只记日志、不能改写用户设置，
        否则一次临时失败（例如重启期间无网关权限）就会把分流永久关掉。
        """
        if self._split_busy:
            return
        self._split_busy = True
        self._split_try_at = time.time()

        def work():
            try:
                if enabled:
                    if not core.get_vpn_status()["AdapterUp"]:
                        self._log("本机分流需要先连上 VPN；已记住设置，连上后自动应用", "WARN")
                        return
                    self._log("正在应用本机分流：国内网段直连（首次会请求一次管理员密码）...", "INFO")
                    ok, msg = core.enable_local_split()
                    if ok:
                        self._log("本机分流已生效：" + msg + "，国内网站不再绕道海外", "OK")
                    else:
                        self._log("本机分流失败：" + msg, "ERROR")
                        if not auto:
                            self._post(self._set_split_off)
                else:
                    core.disable_local_split()
                    self._log("已取消本机分流：本机恢复全流量走 VPN", "OK")
            except Exception as e:
                self._log("本机分流出错：" + str(e), "ERROR")
            finally:
                self._split_busy = False

        threading.Thread(target=work, daemon=True).start()

    def _set_split_off(self):
        try:
            self.chk["LocalSplitCN"].set(False)
            self.settings["LocalSplitCN"] = False
            core.save_settings(self.settings)
        except Exception:
            pass

    def _reconcile_local_split(self, connected):
        """勾了但还没生效时补应用（开机由守护先连、或刚才失败的情况）。"""
        if getattr(self, "_failover_busy", False):
            return                      # 切换账号重连期间不碰分流路由/DNS，避免打断另一条隧道
        if self._split_busy or not connected:
            return
        if not self.settings.get("LocalSplitCN"):
            return
        st = core.local_split_status()
        if st["Enabled"]:
            # 路由实况核验：VPN 重连时 OpenVPN 会重写 0/1，已下发的国内路由会一起丢失，
            # 但状态文件仍是 Enabled 且条数不变。只看文件会导致分流永久失效——
            # 国内网站重新被塞进隧道绕道海外，延迟变得很大。这里抽样核对真实路由表。
            try:
                if (time.time() - getattr(self, "_routes_live_at", 0) > 20
                        and not core.split_routes_present()):
                    self._routes_live_at = time.time()
                    self._log("检测到国内直连路由已丢失（VPN 重连清空），正在重新下发...", "WARN")
                    self._apply_local_split(True, auto=True)
                    return
            except Exception:
                pass
            # 路由清单变了（例如修正了超网误伤）必须重放，
            # 否则旧的宽网段一直留在表里，海外地址会继续被拉进直连。
            # 注意用独立时间戳：_split_try_at 会被下面的 DNS 自愈每 15 秒刷新，
            # 共用它的话这里的条件永远等不到。
            try:
                want = len(core.local_split_routes())
                if (want and st["Count"] != want
                        and time.time() - getattr(self, "_routes_check_at", 0) > 30):
                    self._routes_check_at = time.time()
                    self._log("国内网段清单已更新（%d -> %d 条），重新应用本机分流"
                              % (st["Count"], want), "WARN")
                    self._apply_local_split(True, auto=True)
                    return
            except Exception:
                pass
            # DNS 分流是「系统 DNS 指向 127.0.0.1 的中继」，两种失效都要自愈：
            # 中继进程退出（全机断网）、或重连后 _post_connect_dns 把 DNS 改回 10.96.x。
            try:
                dns_ok = "127.0.0.1" in core.system_dns_servers()
                if (not dns_ok or not core.split_dns_running()) and time.time() - self._split_try_at > 15:
                    self._split_try_at = time.time()
                    self._log("DNS 分流未生效或中继已退出，正在恢复...", "WARN")

                    def revive():
                        try:
                            if not core.set_local_split_dns():
                                if not core.split_dns_running():
                                    core.restore_vpn_dns()
                                    self._log("分流 DNS 恢复失败，已回退到 DHCP DNS", "ERROR")
                        except Exception:
                            pass

                    threading.Thread(target=revive, daemon=True).start()
            except Exception:
                pass
            # 换了网络导致网关变化时，旧路由会指向不存在的网关，需要重加
            try:
                cur = core._lan_gateway()
            except Exception:
                cur = ""
            if cur and st["Gateway"] and cur != st["Gateway"]:
                self._split_try_at = time.time()
                self._log("局域网网关变了（%s -> %s），重新应用本机分流" % (st["Gateway"], cur), "WARN")
                self._apply_local_split(True, auto=True)
            return
        if time.time() - self._split_try_at < 30:
            return
        self._split_try_at = time.time()
        self._log("按设置应用本机分流（国内直连）...", "INFO")
        self._apply_local_split(True, auto=True)

    def _auto_apply_boot_agent(self):
        """守护配置与代码不一致时自动重装（一次管理员密码），不用用户手工勾选。"""
        self._log("登录前守护配置需要更新，正在自动应用（会请求一次管理员密码）...", "WARN")

        def work():
            ok, msg = core.install_boot_agent()
            if ok:
                self._log("登录前守护配置已更新：下次开机将更早拉起", "OK")
            else:
                self._log("自动更新登录前守护失败：" + msg + "（可在选项里取消再勾选重试）", "ERROR")

        threading.Thread(target=work, daemon=True).start()

    def _adopt_existing_tunnel(self):
        """启动时若隧道已存在（登录前守护建的），直接接管而不是重连。"""
        try:
            st = core.get_vpn_status()
            if not core.test_vpn_session_alive(st)["Up"]:
                return False
            name = st.get("Server") or ""
            srv = None
            for s in self.servers:
                if s.get("Name") == name:
                    srv = s
                    s["Status"] = "已连接"
                    s["Reachable"] = True
                    break
            if srv:
                self.desired_server = srv
                self._post(self._refresh_tree)
            self.want_connected = True
            self.desired_connected = True
            self.reconnect_attempts = 0
            self.down_since = 0.0
            self.failed_server = None
            self._log("检测到登录前守护已建立隧道（%s），直接接管，不重复连接"
                      % (name or "未知服务器"), "OK")
            self._update_conn_ui(st)
            return True
        except Exception:
            return False

    def _minimize_to_bar(self):
        """隐藏主窗口；优先用 Swift 菜单栏图标（真实菜单栏），否则回退为浮动小图标。"""
        try:
            self.root.withdraw()
        except Exception:
            pass
        helper = os.path.join(os.path.dirname(os.path.abspath(__file__)), "menubar_helper")
        icon = os.path.join(ASSETS, "menubar_icon.png")
        signal = os.path.join(core.CONFIG_DIR, ".show-request")
        if os.path.isfile(helper) and os.path.isfile(icon):
            try:
                self._kill_helpers()
                if os.path.exists(signal):
                    os.remove(signal)
                self._bar_proc = subprocess.Popen([helper, icon, signal, str(os.getpid())],
                                                  stdout=subprocess.DEVNULL,
                                                  stderr=subprocess.DEVNULL)
                self._bar_signal = signal
                self._poll_bar()
                return
            except Exception:
                self._bar_proc = None
        self._minimize_to_float_icon()

    def _kill_helpers(self):
        try:
            subprocess.run(["pkill", "-f", "menubar_helper"], capture_output=True, timeout=5)
        except Exception:
            pass

    def _poll_bar(self):
        if not self._bar_proc:
            return
        # helper 意外退出：自动把主窗口恢复出来，避免"打不开"
        try:
            if self._bar_proc.poll() is not None:
                self._log("菜单栏助手已退出，自动恢复主窗口", "WARN")
                self._restore_from_bar()
                return
        except Exception:
            pass
        try:
            if self._bar_signal and os.path.exists(self._bar_signal):
                os.remove(self._bar_signal)
                self._restore_from_bar()
                return
        except Exception:
            pass
        try:
            self.root.after(300, self._poll_bar)
        except Exception:
            pass

    def _minimize_to_float_icon(self):
        if self._bar is not None:
            try:
                self._bar.deiconify()
                self._bar.lift()
            except Exception:
                pass
            return
        bar = tk.Toplevel(self.root)
        bar.overrideredirect(True)
        try:
            bar.attributes("-topmost", True)
        except Exception:
            pass
        bar.configure(bg="#F2F2F2")
        w, h = 30, 30
        sw = bar.winfo_screenwidth()
        bar.geometry("%dx%d+%d+%d" % (w, h, max(0, sw - w - 10), 24))
        cv = tk.Canvas(bar, width=w, height=h, bg="#F2F2F2", highlightthickness=0, bd=0)
        cv.pack()
        try:
            from PIL import Image, ImageTk
            p = os.path.join(ASSETS, "menubar_icon.png")
            im = Image.open(p).resize((24, 24), Image.LANCZOS)
            self._bar_icon = ImageTk.PhotoImage(im)
            cv.create_image(w // 2, h // 2, image=self._bar_icon)
        except Exception:
            cv.create_text(w // 2, h // 2, text="◈", fill="black", font=("PingFang SC", 16))
        cv.bind("<Button-1>", lambda e: self._restore_from_bar())
        cv.bind("<Button-3>", self._bar_menu)
        self._bar = bar
        bar.lift()

    def _bar_menu(self, e):
        from tkinter import Menu
        m = Menu(self._bar, tearoff=0)
        m.add_command(label="显示主界面", command=self._restore_from_bar)
        m.add_separator()
        m.add_command(label="彻底退出（断开 VPN）", command=self._force_quit)
        try:
            m.tk_popup(e.x_root, e.y_root)
        finally:
            m.grab_release()

    def _restore_from_bar(self):
        if getattr(self, "_bar_proc", None):
            try:
                self._bar_proc.terminate()
            except Exception:
                pass
            self._bar_proc = None
        if self._bar is not None:
            try:
                self._bar.destroy()
            except Exception:
                pass
            self._bar = None
        try:
            self.root.deiconify()
            self.root.lift()
            self.root.focus_force()
        except Exception:
            pass

    def _force_quit(self):
        if getattr(self, "var_gateway", None) and self.var_gateway.get():
            try:
                core.disable_gateway()
            except Exception:
                pass
            self.var_gateway.set(False)
        try:
            self._teardown_system_proxy(int(self.var_port.get().strip() or "7891"))
        except Exception:
            pass
        try:
            core.stop_lan_share(int(self.var_port.get().strip() or "7891"))
        except Exception:
            pass
        try:
            core.stop_alias()
        except Exception:
            pass
        try:
            core.stop_vpn()
        except Exception:
            pass
        try:
            core.restore_vpn_dns()
        except Exception:
            pass
        if getattr(self, "_bar_proc", None):
            try:
                self._bar_proc.terminate()
            except Exception:
                pass
            self._bar_proc = None
        try:
            if self._bar is not None:
                self._bar.destroy()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def on_close(self):
        if getattr(self, "var_gateway", None) and self.var_gateway.get():
            try:
                core.disable_gateway()
            except Exception:
                pass
            self.var_gateway.set(False)
        to_tray = self.chk["CloseToTray"].get()
        self.settings["OvpnUser"] = self.tb_user.get().strip()
        self.settings["OvpnPass"] = self.tb_pass.get()
        self.settings["OvpnUser2"] = self.tb_user2.get().strip()
        self.settings["OvpnPass2"] = self.tb_pass2.get()
        self.settings["DualAccount"] = bool(self.var_dual.get())
        self.settings["DualFailover"] = bool(self.var_failover.get())
        self.settings["Protocol"] = self._proto()
        try:
            self.settings["LanPort"] = int(self.var_port.get().strip() or "7891")
        except Exception:
            self.settings["LanPort"] = 7891
        self.settings["LanAlias"] = core.normalize_alias(self.var_alias.get())
        self.settings["AutoReconnect"] = self.chk["AutoReconnect"].get()
        self.settings["AutoBest"] = self.chk["AutoBest"].get()
        self.settings["AutoConnectBest"] = self.chk["AutoConnectBest"].get()
        self.settings["AutoShareOnConnect"] = self.chk["AutoShareOnConnect"].get()
        self.settings["DisconnectOnExit"] = self.chk["DisconnectOnExit"].get()
        self.settings["StartMinimized"] = self.chk["StartMinimized"].get()
        self.settings["AutoStartBoot"] = self.chk["AutoStartBoot"].get()
        self.settings["CloseBehavior"] = "tray" if to_tray else "exit"
        self.settings["ExtractPlatform"] = {"仅 Windows": "windows", "仅 macOS": "macos",
                                            "Windows + macOS": "both"}.get(self.var_plat.get(), "both")
        core.save_settings(self.settings)
        if to_tray:
            self._log("关闭窗口：最小化到顶部小条", "INFO")
            self._minimize_to_bar()
            return
        self._log("关闭窗口：退出程序", "INFO")
        try:
            if getattr(self, "_tick_id", None):
                self.root.after_cancel(self._tick_id)
                self._tick_id = None
        except Exception:
            pass
        try:
            self._teardown_system_proxy(int(self.var_port.get().strip() or "7891"))
        except Exception:
            pass
        try:
            core.stop_lan_share(int(self.var_port.get().strip() or "7891"))
        except Exception:
            pass
        try:
            core.stop_alias()
        except Exception:
            pass
        if self.chk["DisconnectOnExit"].get():
            try:
                self._log("退出：断开 VPN 并恢复 DNS ...", "INFO")
                core.stop_vpn()
            except Exception:
                pass
            try:
                core.restore_vpn_dns()
            except Exception:
                pass
            try:
                core.stop_split_dns()
            except Exception:
                pass
            core.set_manual_off(True)
        # 界面下线：让登录前守护重新接管（若上面没勾“退出时断开”）
        core.clear_gui_marker()
        self.root.after(300, self.root.destroy)

    def _on_failover_toggle(self):
        """双账号模式切换：智能切换（不聚合） / 聚合。立即生效于正在运行的代理。"""
        val = bool(self.var_failover.get())
        self.settings["DualFailover"] = val
        core.save_settings(self.settings)
        try:
            core.set_lan_share_failover(val)
        except Exception as e:
            self._log("切换双账号模式失败：%s" % e, "WARN")
            return
        if val:
            self._log("双账号模式：智能切换（不聚合；一条隧道承载连接，被限速自动切到另一条并重连旧账号）", "OK")
        else:
            self._log("双账号模式：聚合（按连接轮询分摊到两条隧道）", "OK")
        self._refresh_mode_label()

    def _reconnect_main_only(self, failed_server=None):
        """主账号掉线且副账号仍在承载流量时：只重连主账号，绝不拆副隧道。"""
        if getattr(self, "_failover_busy", False):
            return
        self._failover_busy = True
        self._dual_busy = True
        try:
            self._refresh_mode_label()
        except Exception:
            pass

        def work():
            try:
                srv = failed_server or self.desired_server
                if not srv:
                    name = core.get_vpn_status().get("Server") or ""
                    srv = next((s for s in self.servers if s.get("Name") == name), None)
                if not srv:
                    self._log("主账号自动重连失败：找不到目标服务器", "ERROR")
                    self.down_since = time.time()
                    return
                proto = core.get_settings().get("Protocol") or "udp"
                self._log("检测到主账号掉线（副账号仍在用）：只重连主账号 %s..." % srv["Name"], "WARN")
                lp = core._proxy_mod()
                try:
                    lp.set_main_tunnel_up(False)
                    ps = lp.get_failover_state()
                    act = ps.get("Active") or ""
                    for u in (ps.get("Uplinks") or []):
                        if u != act:
                            lp.set_uplink_unavailable(u)
                except Exception:
                    pass
                ok, msg = core.restart_main_only(srv, proto)
                if ok:
                    new_main = msg
                    sec = core.second_tunnel_iface()
                    if new_main and sec and new_main != sec:
                        lp.set_uplinks([new_main, sec])
                    else:
                        lp.set_uplinks([new_main] if new_main else [])
                    lp.set_main_tunnel_up(True)
                    self.desired_server = srv
                    self.failed_server = None
                    for s in self.servers:
                        if s.get("Name") == srv["Name"]:
                            s["Status"] = "已连接"
                    self._dual_retry_at = 0
                    self._log("主账号已恢复：新接口 %s（副隧道保持不动）" % new_main, "OK")
                else:
                    self._log("主账号自动重连失败：%s" % msg, "ERROR")
                    self.down_since = time.time()
            except Exception as e:
                self._log("主账号自动重连异常：%s" % e, "ERROR")
                self.down_since = time.time()
            finally:
                self._failover_busy = False
                self._dual_busy = False
                try:
                    self._refresh_mode_label()
                except Exception:
                    pass
                try:
                    self._update_conn_ui(core.get_vpn_status())
                except Exception:
                    pass

        threading.Thread(target=work, daemon=True).start()

    def _on_tunnel_failover(self, old_iface, new_iface):
        """代理检测到 active 账号被限速并已切换后调用（来自代理监控线程）。
        负责重连被限速的那条隧道，另一条保持不动，保证下载连接不被一起掐断。"""
        if getattr(self, "_failover_busy", False):
            self._log("账号切换：上一次重连还在进行，忽略本次（%s）" % old_iface, "WARN")
            return
        self._failover_busy = True
        self._dual_busy = True      # 重连期间不让守卫再并发补建副隧道
        lp = core._proxy_mod()
        try:
            # 立即把被限速的旧隧道标记为「重连中」：不接新连接、不作为切号目标；
            # 保留它在 uplinks 里的位置（账号1/账号2 标签不跳），等新会话就绪后 set_uplinks 恢复
            lp.set_uplink_unavailable(old_iface)
        except Exception:
            pass
        try:
            self._refresh_mode_label()   # 右上角立刻刷新为已切换到的账号
        except Exception:
            pass

        def _acct(iface):
            try:
                ps = core._proxy_mod().get_failover_state()
                a = self._account_name(iface, list(ps.get("Uplinks") or []))
                return ("%s %s" % (a, iface)) if a else (iface or "?")
            except Exception:
                return iface or "?"

        def work():
            try:
                self._log("账号被限速：%s → 新连接已改走 %s；1.5 秒后重连 %s（另一条不受影响）..."
                          % (_acct(old_iface), _acct(new_iface), _acct(old_iface)), "WARN")
                time.sleep(1.5)
                proto = core.get_settings().get("Protocol") or "udp"
                name = core.get_vpn_status().get("Server") or ""
                srv = next((s for s in self.servers if s.get("Name") == name), None)
                if not srv:
                    self._log("账号切换重连失败：找不到当前服务器 %s" % (name or "?"), "ERROR")
                    return
                sec_iface = core.second_tunnel_iface()
                if old_iface and old_iface == sec_iface:
                    # 副账号被限速：只重建副隧道
                    self._log("正在重连副账号（%s）..." % srv["Name"], "INFO")
                    core.stop_second_tunnel()
                    ok, msg = core.start_second_tunnel(srv, proto)
                    if ok:
                        a = core._vpn_interface()
                        b = msg
                        if a and b and a != b:
                            lp.set_uplinks([a, b])
                            self._log("副账号已重连完成（新会话 %s），当前使用 %s" % (b, _acct(new_iface)), "OK")
                            self._dual_retry_at = 0
                        else:
                            self._log("副账号重连后接口异常（主 %s / 副 %s）" % (a or "?", b or "?"), "WARN")
                            self._dual_retry_at = time.time() + 30
                    else:
                        # stop_second_tunnel 已把旧副隧道从上游摘掉；主隧道继续服务，守卫稍后补建
                        self._dual_retry_at = time.time() + 30
                        self._log("副账号重连失败：%s（稍后由守卫重试，主账号不受影响）" % msg, "WARN")
                else:
                    # 主账号被限速：只重启主隧道，副隧道保持不动
                    self._log("正在重连主账号（%s）..." % srv["Name"], "INFO")
                    try:
                        lp.set_main_tunnel_up(False)   # 主隧道重连期间 DNS 解析走副账号，不依赖主隧道
                    except Exception:
                        pass
                    ok, msg = core.restart_main_only(srv, proto)
                    if ok:
                        new_main = msg
                        sec = core.second_tunnel_iface()
                        lp.set_uplinks([new_main, sec] if sec else [new_main])
                        try:
                            lp.set_main_tunnel_up(True)
                        except Exception:
                            pass
                        self._log("主账号已重连完成（新会话 %s），当前使用 %s" % (new_main, _acct(new_iface)), "OK")
                    else:
                        self._log("主账号重连失败：%s（交给自动重连兜底）" % msg, "ERROR")
                        self._failover_busy = False
                        self._dual_busy = False
                        self._dual_retry_at = time.time() + 30
                        # 主隧道可能已被杀掉：让自动重连在几秒后接手（副账号继续服务，不会被拆）
                        self.down_since = time.time()
            except Exception as e:
                self._log("账号切换重连异常：%s" % e, "ERROR")
            finally:
                self._failover_busy = False
                self._dual_busy = False
                try:
                    self._refresh_mode_label()
                except Exception:
                    pass

        threading.Thread(target=work, daemon=True).start()

    def _on_dual_toggle(self):
        """双账号聚合开关：立刻存盘；关闭时马上拆掉副隧道。"""
        self.settings["DualAccount"] = bool(self.var_dual.get())
        self.settings["DualFailover"] = bool(self.var_failover.get())
        self.settings["OvpnUser2"] = self.tb_user2.get().strip()
        self.settings["OvpnPass2"] = self.tb_pass2.get()
        core.save_settings(self.settings)
        if not self.var_dual.get():
            # 放后台：若此刻正在建副隧道，stop 要等它释放全局锁，不能卡住界面
            threading.Thread(target=core.stop_second_tunnel, daemon=True).start()
            self._log("双账号聚合已关闭，已回到单隧道", "INFO")
            return
        if not (self.settings["OvpnUser2"] and self.settings["OvpnPass2"]):
            self._log("已开启双账号聚合，但账号 2 还没填；填好后点「保存并重启」", "WARN")
            return
        self._log("双账号聚合已开启：重连后会为同一台服务器再建一条隧道", "OK")

    def on_save_restart(self):
        """保存凭据，2 秒后重启应用。"""
        self.settings["OvpnUser"] = self.tb_user.get().strip()
        self.settings["OvpnPass"] = self.tb_pass.get()
        self.settings["OvpnUser2"] = self.tb_user2.get().strip()
        self.settings["OvpnPass2"] = self.tb_pass2.get()
        self.settings["DualAccount"] = bool(self.var_dual.get())
        self.settings["DualFailover"] = bool(self.var_failover.get())
        self.settings["Protocol"] = self._proto()
        try:
            self.settings["LanPort"] = int(self.var_port.get().strip() or "7891")
        except Exception:
            self.settings["LanPort"] = 7891
        self.settings["LanAlias"] = core.normalize_alias(self.var_alias.get())
        core.save_settings(self.settings)
        self._log("凭据已保存，2 秒后重启应用...", "OK")
        self._set_live("正在重启...")
        try:
            self.btn_save_restart.configure(state="disabled")
        except Exception:
            pass
        self.root.after(2000, self._do_restart)

    def _do_restart(self):
        """启动新实例并关闭当前窗口（先释放单实例锁，避免新实例被挡）。"""
        global _LOCK_FILE
        try:
            if getattr(self, "_tick_id", None):
                self.root.after_cancel(self._tick_id)
                self._tick_id = None
        except Exception:
            pass
        try:
            if _LOCK_FILE:
                try:
                    fcntl.flock(_LOCK_FILE, fcntl.LOCK_UN)
                    _LOCK_FILE.close()
                except Exception:
                    pass
                _LOCK_FILE = None
        except Exception:
            pass
        self._teardown_system_proxy()
        core.clear_gui_marker()
        try:
            app_path = os.environ.get("PVNEASY_APP", "") or os.path.join(core.ROOT, "ProtonVPNeasy.app")
            if os.path.isdir(app_path):
                subprocess.Popen(["open", "-n", app_path])
            else:
                subprocess.Popen([sys.executable, os.path.join(core.APP_DIR, "ui.py")],
                                 start_new_session=True)
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass


def main():
    root = tk.Tk()
    if not _single_instance():
        root.destroy()
        return 0
    if tk.TkVersion < 8.6:
        # Tk 8.5 在 macOS 上会灰屏/卡死，明确提示用户
        try:
            subprocess.run(["osascript", "-e",
                'display alert "ProtonVPNeasy" message "当前 Python 的 Tk 版本为 %.1f，过低（需要 8.6+）。\n\n请双击 ProtonVPNeasy.app 启动（会自动选择 Tk 9 的 Python）。" as critical' % tk.TkVersion],
                capture_output=True, timeout=30)
        except Exception:
            pass
        root.destroy()
        return 1
    app = App(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    if core.get_settings().get("StartMinimized"):
        root.after(500, app._minimize_to_bar)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
