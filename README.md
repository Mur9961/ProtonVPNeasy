# ProtonVPNeasy（v1.2.0 · macOS 版）

一个使用 ProtonVPN 的免费 OpenVPN 账户实现局域网共享 VPN 的桌面工具。
支持自动挑选延迟最低的可用服务器、一条命令连接/断开、局域网共享（HTTP / SOCKS5 代理）、本机代理、以及双账号智能切换（被限速自动切换到另一账号并重连旧账号）。

> **本版本：v1.2.0（macOS 版）**
> 源码为 macOS 版（Python 3 / Tk 界面，`app/` 目录），安装包为 macOS 版 `.dmg`。
> 历史发布 v1.0.0 / v1.1.0 为 Windows 版安装包，仍保留在 Releases 中。

---

## 一、下载与安装（macOS）

1. 打开本仓库的 **Releases** 页面，下载最新版本 `v1.2.0` 的安装包：
   - `ProtonVPNeasy-1.2.0-macOS.dmg`
2. 双击 dmg，将 **ProtonVPNeasy.app** 拖入「应用程序」。
3. 首次打开若被系统拦截（应用未签名）：在「应用程序」里 **右键 → 打开**，
   或终端执行：
   ```bash
   xattr -dr com.apple.quarantine /Applications/ProtonVPNeasy.app
   ```
4. 运行环境要求：
   - macOS 10.13 及以上（Intel / Apple Silicon）
   - 系统有 **Python 3 且 Tk ≥ 8.6**（macOS 自带 `/usr/bin/python3` 的 Tk 8.5 会灰屏；可 `brew install python-tk`）
   - 需要 **Tunnelblick**（见下方「OpenVPN 客户端软件」章节，仓库内已附带 dmg）
5. 启动后：
   - 在右侧填入自己的 **OpenVPN 凭据**（来自 account.protonvpn.com 的 OpenVPN/IKEv2 用户名与密码，不是登录密码）；
   - 点击「自动最优连接」。首次连接会弹一次管理员密码用于写入免密码授权（`/etc/sudoers.d/protonvpneasy`），之后不再弹。

更详细的使用说明见：
- [`安装说明-mac.md`](安装说明-mac.md)
- [`功能介绍-mac.md`](功能介绍-mac.md)

---

## 二、OpenVPN 客户端软件（必须）

本软件需要系统中安装 **OpenVPN 客户端软件** 才能建立隧道。
源码 / 开发机上的原始目录为：

```
/Users/macmini/Desktop/ProtonVPNeasy/openvpn
```

该目录下的安装包与说明文档已随本版本发布一并上传：

| 文件 | 平台 | 获取位置 |
|---|---|---|
| `Tunnelblick-10.0.1-build-6570-macOS.dmg` | macOS | **Releases v1.2.0 附件**（macOS 版必须。程序自动查找 `/Applications/Tunnelblick.app/Contents/Resources/openvpn` 下的 openvpn 二进制，也兼容 Homebrew / PATH 中的 `openvpn`） |
| `OpenVPN-2.7.8-stable-amd64-Windows.msi` | Windows | **Releases v1.2.0 附件**（Windows 版使用，包含 openvpn-gui 与虚拟网卡驱动） |
| `_download-manifest.json` | — | 本仓库 [`openvpn/`](openvpn/)（两个安装包的官方下载来源记录） |
| `说明.txt` | — | 本仓库 [`openvpn/说明.txt`](openvpn/说明.txt)（**OpenVPN 软件安装与使用说明**，含安装步骤、SHA256 校验值；同样作为 Release 附件上传） |
| `ProtonVPNeasy-1.2.0-macOS.dmg` | macOS | **Releases v1.2.0 主安装包**（`ProtonVPNeasy.app` 内部已内置 `Tunnelblick-10.0.1-build-6570-macOS.dmg` 于 `Contents/Resources/openvpn/`，安装后即带） |

> 为避免源码仓库体积过大，两个 OpenVPN 客户端二进制安装包（共约 34 MB）放在 **Releases v1.2.0 的附件** 里，不直接提交进 Git 源码树；
> 详细说明请直接查看 [`openvpn/说明.txt`](openvpn/说明.txt)。
> 打包后的 `ProtonVPNeasy.app` 内，该目录位于 `ProtonVPNeasy.app/Contents/Resources/openvpn/`；
> 源码直接运行时，程序按「源码根目录/openvpn」查找（即 `/Users/macmini/Desktop/ProtonVPNeasy/openvpn`）。

---

## 三、源码结构与运行

```text
.
├── app/                    # macOS 版 Python 源码（核心逻辑 / 界面 / 局域网代理 / 双账号切换）
│   ├── ui.py               # 图形界面入口
│   ├── core.py             # 核心逻辑（服务器清单/测速/选优/OpenVPN 连接/系统代理等）
│   ├── lanproxy.py         # 局域网共享代理（HTTP/SOCKS5、限速、并发、主备智能切换）
│   ├── dns_split.py        # 国内/国外分流 DNS
│   ├── boot_agent.py       # 开机自启守护
│   ├── menubar_helper / menubar_helper.swift
│   └── assets/
├── openvpn/                # OpenVPN 客户端软件：说明.txt + 下载清单（二进制安装包见 Releases 附件）
├── 服务器/                  # ProtonVPN 免费服务器 .ovpn 配置（按国家分类）
├── 提取工具/                # 一键提取免费服务器配置（Node.js + playwright-core，node_modules 需自行安装/见安装包）
├── 安装说明-mac.md
├── 功能介绍-mac.md
├── ProtonVPNeasy.icns
└── README.md
```

### 从源码运行（开发模式）

```bash
# 确保 openvpn/ 目录位于源码根目录（本仓库根目录已包含）
python3 app/ui.py
```

- 需要 Python 3（Tk ≥ 8.6）；在开发机上源码根目录即 `/Users/macmini/Desktop/ProtonVPNeasy`。
- 开发模式下，配置与日志写入源码根目录下的 `config/`、`logs/`（首次运行自动创建）；
  打包为 `.app` 后，配置与数据写入 `~/Library/Application Support/ProtonVPNeasy/`。
- 提取工具依赖 `提取工具/node_modules/`（playwright-core，**已内置在安装包的 `.app` 中**）。
  直接运行源码时请先在该目录执行：`npm install playwright-core`（或直接把 `ProtonVPNeasy.app/Contents/Resources/提取工具/node_modules` 复制过来），再 `node extract_free_servers.js`。

---

## 四、版本更新记录

| 版本 | 平台 | 内容 |
|---|---|---|
| **v1.2.0** | **macOS** | **源码替换为 macOS 版；新增双账号主备智能切换（被限速自动切号、另一账号不中断）、每账号并发控制、共享端口限速、本机系统代理、账号切换状态显示；修复单账号模式代理死锁；附带 macOS 安装包与 OpenVPN 软件说明** |
| v1.1.0 | Windows | 修复 UI 比例问题，以及第一次安装后登录 bug |
| v1.0.0 | Windows | 首次上传软件 |

---

## 五、隐私与安全说明

- 本仓库**不包含**任何用户的 Proton 账号、OpenVPN 用户名/密码、登录 Cookie、`settings.json`、`openvpn-auth.txt`、`提取工具/profile/` 等私人文件。
- 使用前请自行在软件界面填入自己的 OpenVPN 凭据；凭据只保存在本机
  （`~/Library/Application Support/ProtonVPNeasy/config/` 或源码目录 `config/`），不会上传。
- 提交源码前请确认不要把自己运行后生成的 `config/`、`logs/`、`提取工具/profile/` 加入仓库。
- 服务器目录中的 `.ovpn` 文件为 ProtonVPN 官方公开下发的免费服务器配置（含官方占位示例注释），不含个人账号信息。

---

## 六、免责声明

本项目仅供学习与个人合法使用；使用 VPN 请遵守所在地区法律法规及 ProtonVPN 服务条款。
