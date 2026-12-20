# ProtonVPNeasy · macOS 版 · 功能说明

> 版本：v2.0（重新开发，ttk 原生界面，功能优先）
> 位置：`ProtonVPNeasy/mac/`
> 入口：**双击 `ProtonVPNeasy.app`**（安装后在「应用程序」里直接双击；不弹终端）

本版本专注**功能一致 + 使用省事**：用 macOS 原生控件做一个清爽、稳定、好用的工具。**连接 VPN 不再每次弹密码**（一次性授权后静默连接）。

---

## 一、不再每次输密码（重点）

连接 VPN 需要 root 权限。旧版每次连接都用 `osascript` 弹管理员密码，很烦。

新版做法：
1. **首次连接**时，自动执行一次「写入 sudoers 免密码规则」（弹**一次**管理员密码，仅此一次）；
2. 之后所有连接/断开都用 `sudo -n` 静默执行，**不再弹任何密码**。

规则只对程序需要的三条命令生效（最小权限）：
```
<用户> ALL=(root) NOPASSWD: <Tunnelblick 自带 openvpn>, /bin/kill, /usr/bin/pkill
```
文件位置：`/etc/sudoers.d/protonvpneasy`（可用 `sudo rm /etc/sudoers.d/protonvpneasy` 移除）。

> 日志首次启动会提示「免密码授权：未设置（首次连接会弹一次管理员密码，之后不再弹）」，连过一次后变为「已就绪」。

---

## 一·五、连上 VPN 但"外网上不去"（已修复）

原因：连接后系统 DNS 仍是路由器 `192.168.x.1`，它会把 `google.com` / `youtube.com` 等解析成**被污染的假 IP**（实测 `www.google.com` → `104.244.42.197`，其实是 Twitter 的 IP），所以路由明明通了、网页却打不开。

修复：连接成功后自动把系统 DNS 切到 **`10.96.0.1`（Proton 隧道 DNS）+ `1.1.1.1`（Cloudflare）**，并刷新 DNS 缓存；断开时恢复为「自动(DHCP)」。
- 实测用干净 DNS 后 `curl https://www.google.com` 返回 **200**。
- 这需要一次性授权里包含 `networksetup`（新版规则已加入；首次连接会再弹一次密码更新规则）。

> 若你之前用旧版授权过，第一次用新版连接会再弹一次管理员密码（更新规则），之后就彻底不弹了。

---

## 二、功能清单

| 功能 | 说明 |
|---|---|
| 服务器清单 | 读取 `服务器/` 下 90 台免费服务器（10 国），显示国家/服务器/IP/延迟/端口/状态 |
| 延迟测速 | 并行 TCP/443 探测，1.5s 超时；结果写入 `config/latency-cache.json`（48h 有效） |
| 自动最优连接 | 延迟排序 + 真实 OpenVPN 握手验证，选第一台可用的连接 |
| 连接所选 / 断开 | 用选中行连接；断开清理进程与路由 |
| 协议 UDP / TCP | 下拉切换，写入设置 |
| 检测所选 | 真实 OpenVPN 握手（`--dev null`，不建隧道） |
| 断线自动重连 / 重连选最优 | 隧道断开后自动重连 |
| 局域网共享 | 本机变 SOCKS5 + HTTP 代理（监听 0.0.0.0），其他设备填 `本机IP:端口`；支持 WebSocket / keep-alive / **SOCKS5 UDP（QUIC、游戏、DNS）** |
| 连接设备 | 二级窗口按 IP 聚合展示设备/连接数/请求数 |
| 连接前自动开共享 | 连接 VPN 前先开共享（顺序更稳） |
| 一键提取免费服务器 | 调用 `提取工具/`（Node + Playwright），支持平台选择 |
| 清理不可用 | 把连不上的配置移到 `服务器/已删除/`（60% 安全阀） |
| 已删除区 | 24h 自动清理 + 立即清空 |
| 运行日志 | 深色日志框 + `logs/app.log` |
| 开机自启 | LaunchAgents |
| 点关闭最小化 | 隐藏主窗口，在**菜单栏**显示一个**黑色镂空盾牌图标**（真实 NSStatusItem），点击图标恢复主界面 |
| 启动后自动连接最优 | 勾选后启动 2 秒自动挑选并连接（已修复） |
| 凭据保存 | `config/settings.json`（base64）；密码框右侧「保存并重启」按钮：保存凭据后 2 秒自动重启应用 |

---

## 三、界面说明

- **顶部**：logo + 程序名 + 状态（● 未连接 / ● 已连接 …）
- **工具栏**：自动最优连接 / 连接所选 / 断开 / 扫描延迟 / 检测所选 / 中断获取 / 清理不可用
- **第二行**：协议 UDP/TCP、全选并测延迟、清空已删除、已删除区统计
- **选项**：8 个开关（断线重连、重连选优、启动自动连接、连接前共享、退出断开、启动最小化、开机自启、关闭最小化）
- **服务器表**：可滚动、可多选
- **右侧**：局域网共享 / Proton 账号 / OpenVPN 凭据（可滚动）
- **底部**：运行日志 + 状态栏

---

## 四、与 Windows 版的功能对应

| Windows | macOS 版 |
|---|---|
| OpenVPN MSI | Tunnelblick DMG（`openvpn/`） |
| DPAPI 凭据 | `settings.json` base64（去掉了钥匙串弹窗） |
| UAC 每次提权 | sudoers 一次性授权，之后免密码 |
| netsh 防火墙 | 首次监听弹「允许接受传入连接」 |
| 注册表开机自启 | LaunchAgents |
| 桌面快捷方式 | 无（用 Launchpad / Dock） |

---

## 五、文件与数据

| 路径 | 内容 |
|---|---|
| `ProtonVPNeasy.app` | 主入口（双击直接开图形界面，不弹终端） |
| `ProtonVPNeasy-终端版.command` | 终端版入口（仅排错用，会开终端） |
| `app/core.py` | 核心逻辑（清单/测速/连接/归档/共享） |
| `app/ui.py` | 界面（ttk） |
| `app/lanproxy.py` | 局域网 SOCKS5+HTTP 代理 |
| `app/assets/` | logo / 图标 |
| `服务器/` | 90 台 `.ovpn`（10 国） |
| `服务器/已删除/` | 归档区 |
| `openvpn/Tunnelblick-10.0.1-build-6570-macOS.dmg` | 客户端安装包 |
| `提取工具/` | Node + Playwright 提取器 |
| `config/settings.json` | 设置与凭据 |
| `logs/app.log` / `logs/lanproxy.log` | 日志 |

---

## 六、常见问题

**Q1：连接时仍弹密码？**
- 只有在**第一次**连接时弹一次（写入 sudoers）。若每次都弹，说明 sudoers 写入失败：检查 `logs/app.log`，或手动执行 `sudo -n <openvpn> --version` 看是否免密。
- 也可手动删除 `/etc/sudoers.d/protonvpneasy` 后重启程序重新授权。

**Q2：连接失败？**
- 确认填了 **OpenVPN 专用**账号（不是邮箱密码）。
- 看 `logs/openvpn.log` 末尾。

**Q3：其他设备连不上共享？**
- 首次监听要允许「接受传入连接」；用局域网 IP 不是 127.0.0.1；端口一致。

**Q4：没有 Tunnelblick？**
- 程序会提示并打开自带 dmg；也可 `brew install --cask tunnelblick`。
