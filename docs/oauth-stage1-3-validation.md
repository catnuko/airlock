# Airlock 嵌入式 OAuth 改造：阶段 1–3 本地实施和验收（2026-12-26）

## 状态
- 阶段 0：真实 ChatGPT 独立 ping MCP 的握手已通过，见 `oauth-stage0-validation.md`。独立探针当时仅测试 DCR。正式版新增 ChatGPT 限定的 CIMD 适配，详见下文。
- 阶段 1：SQLite Storage 实现、OAuth 2.1 协议引擎、公开 RFC 9728/8414 元数据、DCR、PKCE S256、精确 redirect_uri、固定 resource、opaque token 内部内省。
- 阶段 2：单用户 Argon2 密码、可选 TOTP（XChaCha20-Poly1305 加密密钥，HMAC 派生独立用途密钥）、远程登录/授权 HTML、签名 Secure/HttpOnly/SameSite=Lax cookie、8 小时 DB 会话、CSRF、10 分钟单次授权事务、IP/账号 5 次尝试锁定 5 分钟、每 IP OAuth 限速和有限 Argon2 并发、同会话记住已批准客户端、TOTP 防重放。首次设密/改密/TOTP 绑定仅桌面 IPC。
- 阶段 3：Named Tunnel 启动前检查账号和 OAuth，启动后自动识别固定域名；禁止 Quick/ngrok 启动公网；公网请求与旧环回认证分离，旧 bearer 不能用于公网。公网登录/授权 HTML 不输出宿主机路径。按用户要求不做文件系统级沙箱，白名单只限制工作目录选择。
- 未安装/启动新版，未停止或替换当前 Airlock，未更动生产隧道和 Cloudflare Access，未 commit/push/merge。现有本机项目中的未提交修改保留。

## 实测命令
在 `src-tauri` 中执行：
- `cargo test --lib oauth_storage::tests::storage_conformance -- --nocapture` → 1 passed, 0 failed（官方 Storage conformance，使用 Tokio 多线程 spawner）
- `cargo test --lib embedded_oauth::tests::protocol_round_trip_sqlite -- --nocapture` → 1 passed, 0 failed（注册、PKCE 授权、交换、重开 DB 持久化、授权码重放吊销）
- `cargo test --lib owner_auth::tests::credentials_sessions_lockout_and_csrf -- --nocapture` → 1 passed, 0 failed
- `cargo test --lib owner_auth::tests::totp_enrollment_encryption_and_replay_protection -- --nocapture` → 1 passed, 0 failed（TOTP 加密、正确验证码、重放拒绝、关闭）
- `cargo test --lib remote_oauth_login_and_mcp_end_to_end -- --nocapture` → 1 passed, 0 failed（生产 axum router + 临时 SQLite，模拟 Named Tunnel 请求头）
- `cargo test --locked -- --nocapture` → 71 passed / 0 failed（lib）；86 passed / 0 failed（QA，包括重复包含的 lib 模块测试）；其余 0 tests。
- `cargo build --locked` → Finished dev profile，调试可执行文件 `src-tauri/target/debug/airlock`。实际验证编译器 rustc 1.98.1；oauth-as 精确锁 1.2.0，base64ct 固定 1.6.0 避免新增的较高 MSRV 依赖；没有安装或测试完整 Rust 1.77.2 工具链，因此不宣称整个当前依赖图在 1.77.2 已验证。

### 新公网生产 Router 本地 HTTP 验收
测试数据为假账号和 `https://airlock.example`，未经真实 Cloudflare 隧道；状态码来自 axum 实际响应。
```
Anonymous GET /mcp: 401 Unauthorized
Anonymous POST /mcp: 401 Unauthorized
RFC 9728: 200 OK
RFC 8414: 200 OK
DCR without scope: 201 Created
Unauthorized authorize: 302 Found
Login page: 200 OK
Wrong password #1–5: 401 Unauthorized
Sixth login blocked: 429 Too Many Requests (Retry-After: 300)
Correct login: 303 See Other
Consent page: 200 OK
Bad consent CSRF: 400 Bad Request
Consent callback page: 200 OK
Replayed consent transaction: 400 Bad Request
Token exchange: 200 OK
Authenticated MCP tools/list: 200 OK
Remembered consent in same session: 302 Found
Refresh token rotation: 200 OK
Revoked access token: 401 Unauthorized
Revoked rotated token: 401 Unauthorized
Spoofed local Host through tunnel: 421 Misdirected Request
```
5 分钟锁定的测试检查了 SQLite 的真实截止时间，然后仅在临时测试 DB 模拟时间流逝，未修改生产锁定时长。测试检查 cookie 的 Secure、HttpOnly、SameSite=Lax，检查授权回跳 code/state 和授权页不输出临时宿主机路径。

### 桌面 UI 前后对照
在临时目录复制前端，Chrome headless（临时 profile）用 `--headless=new --dump-dom --virtual-time-budget=1800 file://.../index.html` 渲染。旧版基准为 HEAD 中的前端而不是覆盖工作树，当前版使用现有修改后的文件。模拟 IPC fixture 只在临时副本中注入，非真实 Tauri 应用：
```
before  remote_login_card=False remote_clients=False setup_action=False errors=[]
after   remote_login_card=True  remote_clients=True  setup_action=True  errors=[]
fixture remote_login_card=True  remote_clients=True  change_action=True
        result=PASS_SETUP_CHANGE_TOTP_REVOKE_UI errors=[]
```
测试模拟首次设密提交、表单清除、改密/TOTP 入口出现及吊销动作。真实桌面设置/TOTP 需用户在切换新版后操作。

## 文件级 change list
| 文件 | 修改 / 原因 |
|---|---|
| src-tauri/Cargo.toml、Cargo.lock | oauth-as=1.2.0，Argon2、HMAC、TOTP、加密及常量比较依赖；锁版本 |
| src-tauri/src/oauth_storage.rs（新增） | SQLite 记录、原子 CAS、授权码/刷新轮换、吊销屏障和同意列表；官方一致性测试 |
| src-tauri/src/embedded_oauth.rs（新增） | 生成 OAuth/RFC9728 元数据、封装库 HTTP Service，DCR 补缺省 scope，严格 resource/PKCE/注册回调；内部内省 |
| src-tauri/src/owner_auth.rs（新增） | 单用户凭证、签名会话、TOTP 加密及限流、登录 CSRF 和一次性授权事务 |
| src-tauri/src/owner_web.rs（新增） | 远程移动端可用登录/同意页，CSRF，CSP，安全 cookie，受库验证的 callback 导航 |
| src-tauri/src/db.rs | 复用现有 SQLite 连接； Unix DB 权限 0600；旧表不迁就公网 |
| src-tauri/src/state.rs | 持有认证/Storage 和固定域名 OAuth 实例，桌面状态增加 ownerAuth/remoteClients |
| src-tauri/src/mcp_server.rs | 公网路由门禁、新 token 验证、401 resource_metadata、环回兼容、HTTP 全链路测试 |
| src-tauri/src/config.rs、tunnel.rs | 新默认 Named；启动前检查账号和 OAuth，白名单由桌面端控制 |
| src-tauri/src/lib.rs | 本地 IPC 设密、改密、TOTP 和远程同意吊销；隧道运行时避免关闭保护或改域名 |
| src-tauri/tests/qa_boundary.rs | 追加新模块到复用生产代码的 QA suite，验证新默认 Named |
| ui/app.js、ui/index.html、ui/styles.css | 账号设置、改密、TOTP、远程授权列表和吊销；保留本机旧授权列表，固定隧道模式 |
| docs/oauth-stage0-validation.md | 阶段 0 真实 ChatGPT 兼容性证据 |
| 本文 | 阶段 1–3 实施证据和上线检查清单 |

## 剩余真实环境验收（需要用户参与）
1. 在本机 Mac 退出原 Airlock，使用新构建（当前执行连接依赖正在运行的旧 Airlock，故未自行重启）。可以在 Terminal 从项目目录运行 `cd ~/Documents/projects/airlock/src-tauri && ./target/debug/airlock`；勿同时启动两个实例占用 3334。
2. 桌面“隧道与接入 / 远程登录”设置账号密码，可选绑定 TOTP（在验证器中手动添加密钥；绑定使用过的验证码不能再次用于登录）。请勿将密码、TOTP 秘钥、cookie 或 token 发到聊天。
3. 保持 OAuth 开启，使用已保存的 Named Tunnel Token 启动隧道，无需填写 URL。白名单可选。本机旧 OAuth 仍兼容；**旧公网客户端必须重新授权**，不自动信任没有 owner 身份的遗留 token。
4. 用 ChatGPT 浏览器端连接现有公网域名，按新 Airlock 远程登录及批准，实际调用 MCP 工具。独立 probe 已证明真实 ChatGPT 兼容，不等同正式新版远程验收。
5. 在确认新版公网认证正常后征得用户明确授权，待删清单仅 Cloudflare Zero Trust 应用「Airlock OAuth Guard」及其策略（现有邮箱允许策略）（保护 /oauth/authorize）。保留 Named Tunnel、DNS 和单条路由。不删除整个 Cloudflare 账户/隧道。删除后重新验证匿名 401、未登录 302、限流、真实 ChatGPT 调用及吊销，并记录状态码。未获得删除授权前不得操作。

重要：可信的已授权 MCP 客户端仍可运行 shell；工作区的工作目录白名单不等同文件系统沙箱。用户明确选择保留这一设计。


## 2026-12-27 — Authentication UI refinement (source only)

- Before: remote login/consent/callback rendered basic inline styles; desktop owner setup used the generic confirmation modal.
- After: `src-tauri/src/owner_web.rs` and `owner_web.css` share an embedded, responsive authentication shell, native system light/dark themes, accessible form labels/focus, and client name, ID and callback origin on consent (not local paths). Login, consent, error and return-to-client pages remain self-contained; no external assets. Existing login/consent form actions, transaction/CSRF fields, nonce callback, CSP, no-store and no-referrer preserved.
- `ui/app.js` / `ui/styles.css`: polished local owner setup, password change/TOTP and authorized-client states; form validation keeps mismatched passwords in the modal. Desktop only account creation; no public registration endpoint added.
- `cargo test --locked --lib remote_oauth_login_and_mcp_end_to_end -- --nocapture`: passed the existing end-to-end login, token, MCP, revocation and failure cases. Added `owner_web::page_tests::owner_pages_preserve_forms_and_security_headers`; fake-data preview fixture export is intentionally ignored in normal tests.
- Chrome headless CDP actual emulated viewport using generated fake-data HTML: 390×844 light login/consent/callback/error, 320×568 dark login/consent, 1000×780 dark login all had document scrollWidth equal to viewport width; card remained inside viewport. At 320×568 vertical scrolling is expected. Inspected screenshot contact sheet. Desktop Chromium fixture using mock IPC verified mismatch prevented submission; matching inputs created a mock account, closed modal and removed fields. No real owner credentials were used.
- `cargo test --locked`: 72 library tests passed, 87 integration tests passed, 2 intentionally ignored, 0 failed. `cargo build --locked`: succeeded. `git diff --check`: passed. Node was not on shell PATH; JS was exercised by actual Chromium rendering and modal interaction instead.
- Existing PID 85761 still listens on 127.0.0.1:3334 after build. No running application restart, production configuration, whitelist, tunnel or CF Access changes; no commits, pushes or merges. Live deployment and owner login still await user availability.

## ChatGPT URL 客户端兼容修复

- 原授权入口只查询 DCR 客户端表，ChatGPT 提供 client.json URL 时会因未注册返回 invalid_request。
- src/chatgpt_client.rs 只解析 chatgpt.com 的通用和回调专属 client.json，禁止重定向，固定 JWKS 来源，精确核对回调。公钥缓存 5 分钟。保留 DCR，ChatGPT URL 客户端支持 RS256 private_key_jwt 和元数据明确允许的 none + S256 PKCE。
- src/embedded_oauth.rs 接入 oauth-as 1.2.0 client-assertion 和 jwt-rsa，src/oauth_storage.rs 原子记录并清理断言重放标识。
- AIRLOCK_TEST_CLIENT=https://chatgpt.com/oauth/client.json cargo test --locked --lib live_chatgpt_metadata -- --ignored --nocapture 以及专属地址各一次，真实元数据与 JWKS、临时 SQLite、本地授权均 302，回调精确匹配并携带 code，未访问回调。
- cargo test --locked --lib signed_chatgpt_roundtrip 使用本地签名，换令牌 200，验证了访问令牌、回调不符、无效签名和重放拒绝。cargo test --locked 共 77 + 91 项通过，0 失败。调试版已打包，真实 ChatGPT 换令牌和 MCP 调用待切换后验收。

## ChatGPT 回调后的换令牌兼容性

- 桌面访问日志显示两次授权后均出现 POST /oauth/token，Content-Length 为 377，SQLite 有授权码和同意记录，没有访问令牌。没有采集请求正文。按实际客户端 ID 和资源地址、64 字符测试授权码和 43 字符 PKCE verifier 构造的无断言请求同为 377 字节，属于基于日志的推断。
- 校验 ChatGPT 官方元数据声明的认证方式。仅已校验的双模式客户端在无认证头、无断言、无客户端密钥时采用请求内的 public client 视图，不回写公钥记录。无效签名不重试为公开客户端。
- live_chatgpt_metadata 使用真实客户端文档和 JWKS、独立临时库、本地构造请求。授权 302，377 字节换令牌 200，刷新 200，重复授权码被拒。尚需真实客户端复测。

## v0.3.3: default ChatGPT client on a fresh offline/limited-network host

The official default document at `https://chatgpt.com/oauth/client.json`
explicitly declares both `none` and `private_key_jwt`. Airlock now seeds
only this exact client ID and its exact official callback as a built-in public
client, after owner login. Public authorization-code + S256 and refresh no
longer need a live CIMD/JWKS fetch. The existing owner consent, PKCE, resource,
rotation and replay protections remain. Existing registrations are not replaced.
Signed requests still require verified live metadata and keys; a failed
assertion never falls back to public auth. Dedicated CIMD IDs still use the
restricted online verification flow.

Regression: fresh SQLite, owner/redirect/PKCE rejection, code exchange,
restart and refresh without metadata cache, code replay rejection, and signed
assertions for both the default and dedicated client. Both Windows and macOS
release jobs run these regressions before building.
