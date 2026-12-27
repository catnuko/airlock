# Airlock macOS 应用内更新

已安装的 .app 启动 3 秒后、之后每 6 小时检查 GitHub 最新正式发布。可从托盘手动检查。发现更新后在内存里下载并验证签名和版本，确认安装才替换应用并重启。退出会清除未安装的缓存。启动时恢复先前运行的服务，仍受认证和隧道就绪检查约束。更新时正在执行的 MCP 调用可能中断。

## 首次发布准备

- 备份本机 .airlock-signing/updater.key，禁止提交、发送到聊天或打进发布包。公钥已写入 src-tauri/tauri.macos.conf.json。避免将包含私钥的目录开放给其他客户端。
- 在 catnuko/airlock 的 GitHub Actions Repository secrets 中设置 TAURI_SIGNING_PRIVATE_KEY，值为私钥文件完整内容。当前密钥无密码。若使用带密码的密钥，另设 TAURI_SIGNING_PRIVATE_KEY_PASSWORD。轮换密钥前应安排旧客户端更新公钥。
- 发布时同步提升 Cargo.toml、Cargo.lock、tauri.conf.json 和 npm 包版本。现有 0.2.1 的更新器只能打开 DMG，需要一次性安装含新更新器的版本。
- 检查正式 Release 有 .app.tar.gz、.sig、latest.json，且 latest.json 的 darwin-aarch64 指向同版本的 GitHub Releases 包。用上一个已接入更新器的测试版本验证升级和服务恢复。不要在唯一的远程连接中测试重启。
- 未发布首次清单时手动检查可能返回错误。Windows 和便携版沿用原更新逻辑。

## 本机测试

在仓库根目录使用 Node 和 Rust 工具链执行

```sh
node --check ui/app.js
(cd src-tauri && cargo test --locked)
TAURI_SIGNING_PRIVATE_KEY="$PWD/.airlock-signing/updater.key" TAURI_SIGNING_PRIVATE_KEY_PASSWORD="" npm run tauri -- build --debug --bundles app --config src-tauri/updater-build.json
```

2026-12-27 本地测试通过 73 + 87 项，2 项忽略。调试包公钥已嵌入，使用 minisign-verify 验签通过，改动一个字节的副本验签失败。模拟 UI 确认前没有安装 IPC，确认后仅发送一次。未发布或替换运行中的应用。
