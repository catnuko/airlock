# Airlock 嵌入式 OAuth：阶段 0 兼容性验证（2026-12-26）

## 结论
通过 ChatGPT 真实自定义 MCP 连接器的 DCR + OAuth Authorization Code + PKCE S256 + RFC 8707 resource + 独立远程登录/同意页 + token exchange + tools/call ping 全链路。oauth-as 固定 1.2.0，未经修改，axum 0.8。测试服务仅公开 ping，不具备主机访问权限；正式 Airlock/Named Tunnel/CF Access 不变。未 commit/push/merge。

## 命令与实测
- `cargo build --locked`（独立测试目录，CARGO_HOME 和 CARGO_TARGET_DIR 均位于该目录）：oauth-as v1.2.0、axum v0.8.9 编译通过。
- `./target/debug/airlock-oauth-probe --check-cimd`（原样输入从 chatgpt.com 下载的两份客户端元数据）：public-client.json -> InvalidClientMetadata（grant_types names a grant this server does not implement）；client.json -> KeyMaterialPresent。源码与 docs.rs 的 cimd 模块明确拒绝 jwks/jwks_uri。保留 DCR，不宣称 CIMD 支持。
- `python3 local_test.py`、`python3 negative_test.py`：匿名 /mcp GET/POST 401、资源/AS 发现 200、DCR 201、登录前 authorize 302、直接 POST authorize 405、登录 303、同意和 token 200、ping pong、refresh token 轮换验证通过。缺失 PKCE / plain -> invalid_request，不匹配 redirect_uri -> 400，错误 resource -> invalid_target，错误 CSRF -> 400。
- `python3 no-registration-scope.py`：DCR 省略 scope 时原实现登录后 invalid_scope；宿主把缺失/空 scope 补为唯一允许的最小 scope，交给原库验证，后续授权须用户同意。补齐后本地完整流程通过。真实 ChatGPT DCR 日志亦证实 scope_supplied=false。
- `python3 browser_test.py`：独立 Chrome headless 临时 profile、实际浏览器登录和 consent；旧实现跨域回跳时出现 form-action CSP violation。修改宿主：consent POST 以已验证的原事务调用库，使用 no-store/referrer-policy=no-referrer、nonce 限定脚本进行独立导航，附手动返回链接，同时保留 CSRF 和严格 form-action。测试输出 BROWSER CALLBACK REACHED, code and state validated / BROWSER END-TO-END: pong。
- `curl -sS -o /dev/null -w '%{http_code}' "$TEST_BASE/.well-known/oauth-protected-resource/mcp"` -> 200；AS metadata -> 200；未登录 authorize -> 302；GET/POST /mcp -> 401。此次仅临时 Quick Tunnel，正式版仍要求固定 Named Tunnel。

## 真实 ChatGPT 最终日志（已去掉凭证及域名）
```
GET /.well-known/oauth-protected-resource/mcp 200
GET /.well-known/oauth-authorization-server 200
GET /.well-known/openid-configuration 404
DCR scope supplied: false
POST /oauth/register 201
authorize parameters: scope_supplied=true scope_expected=true resource_supplied=true resource_expected=true pkce_s256=true
GET /oauth/authorize 302
GET /oauth/login 200
POST /oauth/login 303
GET /oauth/authorize 200
authorize result: code issued; browser navigation page
POST /oauth/decision 200
POST /oauth/token 200
POST /mcp 200
POST /mcp 202
PROBE_PING_SUCCESS
POST /mcp 200
```

OpenID discovery 返回 404 不妨碍真实客户端；RFC 8414 发现端点足够。最终实际 ChatGPT 工具调用通过。临时测试进程主动关闭，依赖与临时目录清理。正式 Airlock 不做文件系统级沙箱，保留现有工作目录白名单设计；公网启动需强制白名单。

## 下一阶段
- 按已批准计划嵌入 oauth-as 1.2.0；DCR only，不启用 CIMD，不能绕过严格 PKCE、redirect_uri 和 resource 校验。
- 注册缺 scope 时宿主使用明确的固定最小 scope，在 OAuth 库验证前补齐；不得无条件放宽 scopes。
- 采用宿主登录、授权事务/CSRF、保存用户授权并支持即时吊销；远程回跳使用已验证的 OAuth 库 Location。
- 复用现有 SQLite，事务化实现 Storage 接口，验证持久化及 refresh token 原子轮换。
- 正式程序未修改、未部署、未删除 CF Access。阶段 1-3 尚未验收。
