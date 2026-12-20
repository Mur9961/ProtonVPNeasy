# ProtonVPNeasy · macOS 版 · 安装与使用

## 0. 用安装程序（推荐）

双击 **`ProtonVPNeasy-安装程序.dmg`**（或直接 `ProtonVPNeasy-Installer.pkg`）：

1. 向导会显示「安装须知 / 软件说明教程 / 许可」；
2. 点「继续 → 安装」，输入管理员密码；
3. 程序会安装到「**应用程序/ProtonVPNeasy.app**」（一个完整的独立应用）；
4. **自动检测 Tunnelblick**：未安装时用自带的 `Tunnelblick-10.0.1-build-6570-macOS.dmg` 安装，已安装则跳过；
5. 安装完成后打开「应用程序 → ProtonVPNeasy」。首次运行会把服务器/提取工具复制到 `~/Library/Application Support/ProtonVPNeasy`（配置与日志也在那里）。

## 1. 系统要求
- macOS 10.13+（Intel / Apple Silicon）
- Python 3 且 **Tk >= 8.6**（系统自带 `/usr/bin/python3` 的 Tk 8.5 在 macOS 上会灰屏，程序会自动优先选 Tk 9 的 Python；若没有，建议 `brew install python-tk`）
- 连接 VPN 需要 **Tunnelblick**（`openvpn/` 已自带 dmg）

## 2. 启动（推荐用 .app，不会弹终端）
- **双击 `ProtonVPNeasy.app`** → 直接打开图形界面（不会出现终端窗口）；也可以把它拖入「应用程序」。
- `ProtonVPNeasy-终端版.command` 是终端版（会开一个终端窗口），仅用于排错，平时不用。
- 首次双击 `.app` 若被系统拦截：右键 → 打开。

## 3. 第一次使用
1. 填右侧 **OpenVPN 凭据**（用户名/密码，来自 `account.protonvpn.com` 的 OpenVPN/IKEv2，不是登录密码）。
2. 点 **「自动最优连接」**。
3. **连接不再弹密码**：免密码授权已完成（`/etc/sudoers.d/protonvpneasy`），之后连接/断开都静默执行。

## 4. 关于「不再每次输密码」
程序会在首次连接时写入 `/etc/sudoers.d/protonvpneasy`，内容只允许当前用户免密运行：
```
<用户> ALL=(root) NOPASSWD: <Tunnelblick 的 openvpn>, /bin/kill, /usr/bin/pkill
```
- 想撤销：`sudo rm /etc/sudoers.d/protonvpneasy`。
- 想手动预授权：在程序里先连一次即可。

## 5. Tunnelblick（替代 Windows 的 OpenVPN MSI）
- Windows 版是 `openvpn/OpenVPN-*.msi`；**macOS 版已换成** `openvpn/Tunnelblick-10.0.1-build-6570-macOS.dmg`。
- 程序自动检测 Tunnelblick 自带 openvpn，也兼容 Homebrew 的 `openvpn`。
- 未检测到时：`open openvpn/Tunnelblick-10.0.1-build-6570-macOS.dmg` 手动安装。

## 6. 卸载
1. 退出程序。
2. 删除整个 `mac/` 目录（或删除「应用程序」里的 `ProtonVPNeasy.app`）。
3. 关闭开机自启：`launchctl unload ~/Library/LaunchAgents/com.protonvpneasy.plist 2>/dev/null; rm -f ~/Library/LaunchAgents/com.protonvpneasy.plist`
4. 移除免密码规则：`sudo rm -f /etc/sudoers.d/protonvpneasy`

## 7. 数据
- 全部在本目录：`服务器/`、`config/`、`logs/`。
- 凭据存 `config/settings.json`（base64），不再使用钥匙串。
- `提取工具/profile/` 是浏览器登录态，**不要分享**。

## 8. 完整功能说明
见同目录 **`功能介绍-mac.md`**。
