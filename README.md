# Airlock — 本机 MCP 桥

> 让你信任的 AI 客户端连接自己的电脑。内置 MCP Streamable HTTP、OAuth 2.1、账号密码登录和可选两步验证。
> Tauri + Rust，无需 Node.js 运行时，无需外部身份提供商。

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-blue.svg)](LICENSE)

> Fork of [yyh-001/DeskPort](https://github.com/yyh-001/DeskPort) @ `50dd2ec` — 上游 MIT 声明见 [LICENSE.upstream](LICENSE.upstream)。

---

## 简介 · What is Airlock

**Airlock** 是一个极简的跨平台桌面应用（Tauri v2 + Rust）。它在 `127.0.0.1:3334` 上启动内置的
MCP Streamable HTTP 服务，通过 **单个 bash Shell 工具**连接你的本机工作区与可信 AI 客户端 —— ChatGPT、Gemini、Claude、Cursor 等。

- **零运行时依赖**：没有 Node.js，没有后台守护进程，只有一个二进制
- **工作区管理**：默认开启工作区白名单，限制 MCP 的工作目录选择；不等同于文件系统沙箱
- **独立身份认证**：本机创建账号密码，支持可选 TOTP 两步验证、远程浏览器登录及授权
- **OAuth 2.1 + PKCE**：远程强制 S256，支持客户端动态注册、ChatGPT 客户端元数据及授权吊销
- **一键公网接入**：Cloudflare Named Tunnel 只需 Token，自动识别固定 HTTPS 域名，无需 Cloudflare Access 或外部 IdP
- **系统托盘常驻**：关闭窗口只是隐藏，服务与隧道继续后台运行

**Airlock** is a minimal cross-platform desktop app (Tauri v2 + Rust) that runs a built-in
MCP Streamable HTTP server on `127.0.0.1:3334`. It exposes the workspaces (folders) you choose
through a **single bash shell tool** to the AI clients you trust — no Node.js runtime, one binary.

---

## 界面 · Screenshots

以下为 v0.3.0 界面，使用真实前端和认证页面渲染的演示数据截图；不包含生产账号、Token、TOTP 密钥或私有域名。

### 桌面端 · Desktop

[![Airlock 主界面 — 工作区与服务状态](docs/screenshots/workspaces.png)](docs/screenshots/workspaces.png)

| 隧道与远程账号 · Tunnel & account | 日志与授权 · Authorized clients |
| :---: | :---: |
| [![固定域名隧道与远程登录设置](docs/screenshots/tunnel.png)](docs/screenshots/tunnel.png) | [![已授权客户端与吊销管理](docs/screenshots/authorized-clients.png)](docs/screenshots/authorized-clients.png) |

<details>
<summary>深色主题 · Dark mode</summary>

[![深色主题](docs/screenshots/workspaces-dark.png)](docs/screenshots/workspaces-dark.png)

</details>

### 账号安全 · Account security

在桌面应用中创建远程登录账号。可按需绑定验证器 App，以 6 位 TOTP 验证码启用两步验证。

| 设置账号密码 · Create account | 确认两步验证 · Two-factor authentication |
| :---: | :---: |
| [![设置远程账号密码](docs/screenshots/account-setup.png)](docs/screenshots/account-setup.png) | [![两步验证绑定（演示密钥）](docs/screenshots/two-factor.png)](docs/screenshots/two-factor.png) |

### 远程连接 · Remote OAuth flow

从 ChatGPT、Gemini 等 MCP 客户端发起连接，任意设备上的浏览器即可登录 Airlock 并批准授权，不需要在电脑旁操作。

| 1. 登录 Airlock · Sign in | 2. 确认授权 · Authorize |
| :---: | :---: |
| [![远程账号密码与两步验证码登录界面](docs/screenshots/remote-login.png)](docs/screenshots/remote-login.png) | [![远程 OAuth 授权确认页面](docs/screenshots/remote-consent.png)](docs/screenshots/remote-consent.png) |

确认客户端身份、回调来源与权限后点击「允许连接」，浏览器自动返回客户端。可以在桌面端随时查看、吊销或移除授权。

---

## 特性 · Features

| | |
| :--- | :--- |
| 🐚 **单个跨平台 MCP 工具** | `bash` —— 执行 Shell 命令，`workspace` / `cwd` 受工作区白名单约束 |
| 🔐 **OAuth 2.1 + PKCE** | 内置 OAuth 服务，RFC 8414 / RFC 9728 自动发现、动态客户端注册、ChatGPT 客户端元数据、远程强制 S256、精确回调匹配、刷新令牌轮换及即时吊销 |
| 👤 **远程登录与两步验证** | 桌面端首次设密、Argon2 密码哈希、8 小时浏览器会话、可选 TOTP、失败限流；无需外部身份服务。远程 MCP 访问令牌有效期 30 天，长期刷新授权，可随时吊销 |
| 🔗 **授权管理** | 统一列表展示远程客户端状态、授权与最近使用时间、令牌有效期，支持吊销和移除；支持按 OAuth 和 API Token 筛选。旧本机 OAuth 管理入口已移除，升级不会撤销既有令牌 |
| 🛡 **工作区白名单** | 对工作目录进行路径规范化与符号链接解析；这是工作目录约束，不是 shell 的文件系统沙箱 |
| 🐚 **跨平台 Shell** | Windows 自动探测 Git Bash → PowerShell，`CREATE_NO_WINDOW` + 进程树超时清理；macOS/Linux 使用 `$SHELL` 与独立进程组 |
| 🌐 **隧道** | Cloudflare Named（只填 Token，自动识别固定域名）；日志自动把 Token 脱敏为 `***` |
| 🖥 **系统托盘** | 显示窗口、复制 MCP URL、启动/停止全部、检查更新、退出；关闭窗口仅隐藏 |
| 🚀 **启动设置** | 开机启动（登录后自动启动程序并运行服务与隧道）；默认启动隧道（打开应用即按当前默认隧道模式启动，默认开启） |
| 🎨 **原生授权页** | 与主程序一致的 Linear 风格深浅自适应授权界面，所有动态内容 HTML 转义 |
| 🔄 **应用内更新** | 自动检查 GitHub Releases；macOS 安装版支持签名验证后确认安装与重启，其他形态沿用相应更新方式 |

---

## 安装 · Install

### 从 Release 安装

> 本 README 对应 **v0.3.7 源码版本**。可用安装包及最新正式版本以 [Releases](https://github.com/catnuko/airlock/releases) 为准。
> 当前发布构建支持 Windows x64 / macOS Apple Silicon（aarch64）；也可直接使用下方源码构建。

发版后从 [Releases](https://github.com/catnuko/airlock/releases) 下载。两种形态都提供：

**免安装版 · Portable**（推荐，解压即用，不写注册表、不建快捷方式）

| 平台 | 文件 | 用法 |
| :--- | :--- | :--- |
| **Windows 10/11 (x64)** | `airlock_windows_x64.exe` | 双击直接运行（依赖系统自带 WebView2，Win10/11 一般已预装） |
| **macOS Apple Silicon** | `airlock_darwin_aarch64` | `chmod +x` 后运行；首次打开需右键「打开」绕过 Gatekeeper |

**安装包 · Installer**

| 平台 | 产物 |
| :--- | :--- |
| **Windows 10/11 (x64)** | `.msi`（WiX）或 `.exe`（NSIS） |
| **macOS 11+ Apple Silicon** | `.dmg`（`aarch64`） |

> 两者共用同一份数据目录，换成免安装版不会丢配置。macOS 若提示未签名，可在「系统设置 → 隐私与安全性」中选择「仍要打开」。

### 从源码构建

前置：Rust（stable，≥ 1.77.2）、Node.js 20+（仅用于 Tauri CLI），以及各平台的 Tauri v2 系统依赖
（Linux：`libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev`）。

```bash
git clone https://github.com/catnuko/airlock.git
cd airlock
npm install          # 只装 @tauri-apps/cli
npm run dev          # 开发模式（tauri dev）
npm run build        # 产出安装包（tauri build）
```

前端是 `ui/` 下的静态页面，**没有打包步骤**（`frontendDist` 直接指向该目录）。

---

## 30 秒接入 · Connect in 30 seconds

1. 打开 Airlock，在 **工作区** 中添加需要使用的文件夹。若需公网连接，在「设置 → 运行参数」开启 MCP 访问认证，在「设置」配置远程账号密码（两步验证可选），再到「公网访问」保存 Cloudflare Named Tunnel Token。Cloudflare 中配置一条指向本机 MCP 端口的固定 HTTPS 公网路由，启动后自动识别域名。
2. 在「概览」点击 **一键启动**，复制对应的 MCP 地址：
   - 仅本地：`http://127.0.0.1:3334/mcp`
   - 公网隧道：`https://<your-tunnel-domain>/mcp`
3. 把地址填进你的 AI 客户端：

**Claude / Claude Code**

```bash
# Claude Code（CLI）
claude mcp add --transport http airlock http://127.0.0.1:3334/mcp
```

Claude Desktop / claude.ai 的自定义连接器（Connectors）中粘贴远端 `https://.../mcp` 地址即可，
客户端会自动完成 OAuth 2.1 发现与授权。

### 使用固定 Bearer Token

在「客户端 → 添加客户端 → API Token」填写名称，选择永不过期（默认）或 7、30、90 天。创建时可指定工作区。点击客户端行可查看连接地址和最近 100 条已认证请求，修改工作区后下一次请求生效。OAuth 客户端在授权完成后可分配工作区。

新建及重置的 API Token 在本机加密保存，可从详情选择「查看 Token 与配置」。请保护本机账户及数据目录，能操作桌面应用的人也能查看令牌。旧版只保存摘要的令牌需重置后才能回看。重置不会改变工作区选择。

「全部工作区」沿用全局设置。「指定工作区」限制工具启动目录，未选择目录则停用工具。Shell 进程仍拥有本机系统账号的文件权限。本机关闭访问认证时允许匿名请求。

客户端日志中的访问域名来自 Host，Origin 为请求方可选声明，公网 IP 取自 CF-Connecting-IP，本机 IP 来自连接对端。仅用于排查，不能作为身份凭证。HTTP 状态表示传输结果，工具执行失败也可能返回 HTTP 200。

在支持自定义请求头的 HTTP MCP 客户端中填写 MCP 地址，请求头名称填 `Authorization`，值填 `Bearer <Token>`。远程连接仍需完成上述公网配置，使用 HTTPS 地址。持有者无需浏览器登录或两步验证，即可在授权的工作区启动工具。请为每个客户端单独签发，避免把密钥提交到仓库。

重置后请更新客户端配置。撤销会移除该条记录。两种操作都会使旧 Token 对后续请求失效。本机若关闭鉴权，仍允许匿名访问。

**ChatGPT（Developer mode / Connectors）**

在 Connectors 中添加自定义 MCP 服务器，填写 `https://.../mcp`。按提示在 Airlock 远程登录页输入账号密码（启用两步验证时填写验证码），然后在授权确认页点击「允许连接」。

**Gemini**

添加自定义 MCP 连接器，填写相同的 HTTPS MCP 地址，按浏览器提示完成登录及授权。

**Cursor**

```json
// ~/.cursor/mcp.json  （Windows: %USERPROFILE%\.cursor\mcp.json）
{
  "mcpServers": {
    "airlock": {
      "url": "http://127.0.0.1:3334/mcp"
    }
  }
}
```

远程客户端会打开系统浏览器进入 Airlock 登录和授权页；确认客户端名称、回调来源与请求权限后批准即可。
已授权的客户端可在 **客户端** 页查看状态、吊销或移除。

---

## 项目结构 · Layout

```
airlock/
├─ src-tauri/                  Rust 内核（Tauri v2）
│  ├─ src/
│  │  ├─ lib.rs                命令注册、托盘、启动流程
│  │  ├─ main.rs               入口
│  │  ├─ config.rs             配置、工作区白名单、路径规范化
│  │  ├─ db.rs                 SQLite（OAuth 客户端 / 授权码 / 令牌）
│  │  ├─ state.rs              运行状态、快照（IPC 契约）
│  │  ├─ tools.rs              路径白名单 + bash 工具
│  │  ├─ mcp_server.rs         MCP Streamable HTTP + OAuth 2.1 端点
│  │  ├─ embedded_oauth.rs     内置 OAuth 2.1 协议与客户端适配
│  │  ├─ owner_auth.rs         账号、会话、TOTP 与登录限流
│  │  ├─ owner_web.rs          远程登录和授权页面
│  │  ├─ oauth_storage.rs      SQLite OAuth 持久化
│  │  ├─ tunnel.rs             Cloudflare Named Tunnel 与日志脱敏
│  │  └─ updater.rs            GitHub Releases 检查更新与自动升级
│  ├─ tests/qa_boundary.rs     边界验收（复用生产模块）
│  ├─ icons/                   图标（ico / icns / png）
│  └─ tauri.conf.json          窗口、打包与标识符
├─ ui/                         前端静态页（index.html / app.js / styles.css）
├─ .github/workflows/release.yml   发布构建矩阵
└─ package.json                只含 @tauri-apps/cli
```

---

## 测试 · Tests

```bash
cd src-tauri
cargo test --locked         # 单元测试及边界验收
cargo clippy --all-targets
cargo fmt --check
```

边界验收覆盖：工作区白名单的 `../` 穿越、前缀伪造、Windows 大小写与分隔符变体；OAuth 2.1
完整流程（发现、注册、授权页 XSS 转义、`javascript:` 拦截、PKCE 失败、授权码重放、refresh、吊销）；
MCP 协议与 `bash` 工具、批量请求、未知方法错误码；隧道日志不泄露明文密钥；配置损坏时的安全回退。

---

## 发布 · Release builds

`release.yml` 在**推送 `v*` 标签**或**手动 `workflow_dispatch`** 时触发，当前构建任务：

| Job | Runner | 目标 |
| :--- | :--- | :--- |
| Windows x64 | `windows-latest` | `.msi` + `.exe`（NSIS） |
| macOS Apple Silicon | `macos-latest` | `aarch64-apple-darwin` |

> 推送 `v*` 标签或手动 `workflow_dispatch` 才会正式发布。macOS 应用内更新发布前需配置签名密钥，参见 [macOS updater](docs/macos-updater.md)。

发版流程：

```bash
git tag v0.3.1
git push origin v0.3.1
```

---

## 数据目录 · Data

可用环境变量 `DESKPORT_DATA_DIR` 覆盖：

- Windows：`%APPDATA%\io.github.catnuko.airlock`
- macOS：`~/Library/Application Support/io.github.catnuko.airlock`
- Linux：`~/.local/share/io.github.catnuko.airlock`

其中包含 `config.json`（工作区与运行参数）、`tunnel.json`（隧道 Token，Unix 权限 `0600`）、
`oauth.db`（SQLite，WAL）与 `bin/`（一键下载的 `cloudflared`）。

---

## 安全说明 · Security

- 服务默认只监听 `127.0.0.1`，公网访问必须由你主动开启隧道
- 公网仅通过固定 HTTPS Named Tunnel 接入，需要配置远程账号并启用 OAuth；远程请求使用独立认证，不接受旧本机授权令牌
- 工作区白名单默认开启，可在桌面端按需关闭；其限制工作目录的选择，不是文件系统沙箱
- `bash` 工具可以执行任意本机命令 —— **只授权给你完全信任的客户端**
- 不内置真实账号、密码、OAuth 私密凭据或签名私钥；演示截图使用虚构数据
- 隧道日志中的 Token 会被替换为 `***`，`tunnel.json` 在 Unix 上以 `0600` 落盘

发现安全问题请通过 GitHub Security Advisories 私下报告。

---

## License

[MITNC-1.0](LICENSE) © 2026 catnuko

Derivative of [DeskPort](https://github.com/yyh-001/DeskPort) © 2026 DeskPort Contributors,
whose original MIT license notice is preserved in [LICENSE.upstream](LICENSE.upstream).
