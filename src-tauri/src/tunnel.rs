//! Tunnel lifecycle: Cloudflare Quick / Named, ngrok, and the one-click
//! `cloudflared` installer.
//!
//! Secrets are never echoed: every log line passes through [`sanitize`] and is
//! additionally scrubbed by [`crate::state::AppState::push_tunnel_log`].

use crate::config::{self, TunnelMode};
use crate::state::AppState;
use regex::Regex;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const USER_AGENT: &str = concat!("Airlock/", env!("CARGO_PKG_VERSION"));
const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Binaries {
    pub cloudflared: Option<PathBuf>,
    pub ngrok: Option<PathBuf>,
}

pub fn detect_binaries(data_dir: &Path) -> Binaries {
    Binaries {
        cloudflared: find_cloudflared(data_dir),
        ngrok: find_ngrok(data_dir),
    }
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

pub fn find_cloudflared(data_dir: &Path) -> Option<PathBuf> {
    let mut candidates = vec![config::bin_dir(data_dir).join(exe_name("cloudflared"))];
    if cfg!(windows) {
        candidates.extend(
            [
                "C:\\Program Files\\cloudflared\\cloudflared.exe",
                "C:\\Program Files (x86)\\cloudflared\\cloudflared.exe",
                "C:\\ProgramData\\cloudflared\\cloudflared.exe",
            ]
            .iter()
            .map(PathBuf::from),
        );
    } else if cfg!(target_os = "macos") {
        candidates.extend(
            [
                "/opt/homebrew/bin/cloudflared",
                "/usr/local/bin/cloudflared",
            ]
            .iter()
            .map(PathBuf::from),
        );
    } else {
        candidates.extend(
            [
                "/usr/local/bin/cloudflared",
                "/usr/bin/cloudflared",
                "/snap/bin/cloudflared",
            ]
            .iter()
            .map(PathBuf::from),
        );
    }
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .or_else(|| crate::tools::which("cloudflared"))
}

pub fn find_ngrok(data_dir: &Path) -> Option<PathBuf> {
    let mut candidates = vec![config::bin_dir(data_dir).join(exe_name("ngrok"))];
    if cfg!(windows) {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let local = PathBuf::from(local);
            candidates.push(local.join("Microsoft/WinGet/Links/ngrok.exe"));
            candidates.push(local.join("ngrok/ngrok.exe"));
        }
        candidates.push(PathBuf::from("C:\\Program Files\\ngrok\\ngrok.exe"));
    } else if cfg!(target_os = "macos") {
        candidates.extend(
            ["/opt/homebrew/bin/ngrok", "/usr/local/bin/ngrok"]
                .iter()
                .map(PathBuf::from),
        );
    } else {
        candidates.extend(
            ["/usr/local/bin/ngrok", "/usr/bin/ngrok", "/snap/bin/ngrok"]
                .iter()
                .map(PathBuf::from),
        );
    }
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .or_else(|| crate::tools::which("ngrok"))
}

/// Replace every occurrence of a configured secret with `***`.
pub fn sanitize(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        if out.contains(secret) {
            out = out.replace(secret, "***");
        }
    }
    out
}

/// Start the tunnel selected by the persisted configuration.
pub fn start(state: &Arc<AppState>) -> Result<(), String> {
    let mut generation = state.tunnel_generation.lock().unwrap_or_else(|e| e.into_inner());
    if state.tunnel_pid().is_some() { return Ok(()); }
    *generation += 1;
    launch(state, *generation, 0)
}

fn launch(state: &Arc<AppState>, generation: u64, attempt: u32) -> Result<(), String> {
    let current = state.tunnel_status();
    if current == "running" || current == "starting" {
        return Ok(());
    }

    if !state.server_running() {
        return Err("Start the local MCP server before starting the tunnel".into());
    }
    let tunnel_config = state.tunnel_config();
    let mode = tunnel_config.mode;
    if mode != TunnelMode::Named {
        return Err("远程登录需要 Cloudflare Named Tunnel，请选择 Fixed 模式".into());
    }
    state.check_tunnel_login()?;
    let port = state.server_port();
    let binaries = detect_binaries(&state.data_dir);

    let metrics = std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|socket| socket.local_addr()).map_err(|e| e.to_string())?;
    let (exe, args, preset_url) = match mode {
        TunnelMode::Quick => {
            let exe = binaries.cloudflared.clone().ok_or_else(|| {
                "cloudflared is not installed. Use the install button to download it.".to_string()
            })?;
            (
                exe,
                vec![
                    "tunnel".to_string(),
                    "--url".to_string(),
                    format!("http://127.0.0.1:{port}"),
                ],
                None,
            )
        }
        TunnelMode::Named => {
            let exe = binaries.cloudflared.clone().ok_or_else(|| {
                "cloudflared is not installed. Use the install button to download it.".to_string()
            })?;
            if tunnel_config.cloudflare_token.is_empty() {
                return Err("请填写 Cloudflare Tunnel Token 并保存设置".to_string());
            }
            (
                exe,
                vec![
                    "tunnel".to_string(),
                    "--protocol".into(), tunnel_config.protocol.label().into(),
                    "--metrics".into(), metrics.to_string(),
                    "run".to_string(),
                    "--token".to_string(),
                    tunnel_config.cloudflare_token.clone(),
                ],
                None,
            )
        }
        TunnelMode::Ngrok => {
            let exe = binaries
                .ngrok
                .clone()
                .ok_or_else(|| "ngrok is not installed or not in PATH".to_string())?;
            if tunnel_config.ngrok_auth_token.is_empty() {
                return Err("ngrok requires an authtoken".to_string());
            }
            if tunnel_config.ngrok_domain.is_empty() {
                return Err("ngrok requires a fixed domain (e.g. demo.ngrok-free.app)".to_string());
            }
            let domain = tunnel_config
                .ngrok_domain
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_string();
            (
                exe,
                vec![
                    "http".to_string(),
                    format!("--domain={domain}"),
                    format!("http://127.0.0.1:{port}"),
                    "--log".to_string(),
                    "stdout".to_string(),
                ],
                Some(format!("https://{domain}")),
            )
        }
    };

    state.tunnel_begin_start(mode);
    state.push_tunnel_log(format!(
        "Starting {} tunnel -> http://127.0.0.1:{port} with {}",
        mode.as_str(),
        exe.display()
    ));

    let mut command = Command::new(&exe);
    command
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if mode == TunnelMode::Ngrok {
        command.env("NGROK_AUTHTOKEN", &tunnel_config.ngrok_auth_token);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child: Child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            let message = format!("Failed to start {}: {err}", exe.display());
            state.push_tunnel_log(&message);
            state.tunnel_mark_error(message.clone());
            return Err(message);
        }
    };

    let pid = child.id();
    state.tunnel_set_pid(pid);
    state.audit.diagnostic("start", pid, tunnel_config.protocol.label());
    let started = std::time::Instant::now();
    let health = Arc::clone(state);
    std::thread::spawn(move || {
        let mut failures = 0;
        let mut confirmed = false;
        let agent = ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(3)).build();
        loop {
            std::thread::sleep(Duration::from_secs(10));
            if health.tunnel_pid() != Some(pid) { break; }
            let status = match agent.get(&format!("http://{metrics}/ready")).call() {
                Ok(resp) => Some(resp.status()),
                Err(ureq::Error::Status(code, _)) => Some(code),
                Err(_) => None,
            };
            let _guard = health.tunnel_generation.lock().unwrap_or_else(|e| e.into_inner());
            if *_guard != generation || health.tunnel_pid() != Some(pid) { break; }
            if failures == 0 && status != Some(200) {
                health.audit.diagnostic("probe_failed", pid, &format!("{status:?}"));
            } else if failures > 0 && status == Some(200) {
                health.audit.diagnostic("recovered", pid, "ready");
            }
            confirmed |= matches!(status, Some(200 | 503));
            if !confirmed {
                if failures == 0 { health.push_tunnel_log("健康检查端点暂不可用，尚未启用自动重启"); }
                failures = 1;
                continue;
            }
            failures = next_failures(failures, status);
            if failures >= 6 && health.tunnel_status() == "running" {
                health.audit.diagnostic("restart", pid, "six failed probes");
                health.push_tunnel_log("隧道连续六次健康检查失败，正在重启");
                kill_tree(pid);
                break;
            }
        }
    });
    if let Some(url) = preset_url {
        state.tunnel_set_public_url_if_empty(url);
    }

    let secrets = tunnel_config
        .secrets()
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
    if let Some(stdout) = child.stdout.take() {
        spawn_pump(stdout, Arc::clone(state), pid, mode, port, secrets.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_pump(stderr, Arc::clone(state), pid, mode, port, secrets);
    }

    let weak = Arc::downgrade(state);
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(60));
        if let Some(state) = weak.upgrade() {
            let guard = state.tunnel_generation.lock().unwrap_or_else(|e| e.into_inner());
            if *guard == generation && state.tunnel_pid() == Some(pid) && state.tunnel_status() == "starting" {
                state.audit.diagnostic("route_timeout", pid, "60s");
                state.push_tunnel_log(format!("60 秒内未收到固定域名，请检查网络和指向 http://127.0.0.1:{port} 的路由"));
                kill_tree(pid);
            }
        }
    });
    let monitor_state = Arc::clone(state);
    std::thread::spawn(move || {
        let status = child.wait();
        let code = status.ok().and_then(|status| status.code());
        let state = monitor_state;
        state.audit.diagnostic("exit", pid, &format!("{code:?}"));
        let guard = state.tunnel_generation.lock().unwrap_or_else(|e| e.into_inner());
        if *guard != generation || state.tunnel_pid() != Some(pid) { return; }
        let retry = state.tunnel_status() != "error" && state.server_running();
        state.tunnel_exited(pid, code);
        if !retry { return; }
        let attempt = if started.elapsed() >= Duration::from_secs(300) { 0 } else { attempt };
        if attempt >= 5 {
            state.tunnel_mark_error("隧道连续重启失败，已暂停自动恢复，请检查网络和配置");
            state.audit.diagnostic("paused", pid, "retry limit");
            return;
        }
        let delay = 2u64 << attempt;
        state.tunnel_mark_error(format!("隧道中断，{delay} 秒后自动重连"));
        state.audit.diagnostic("retry_scheduled", pid, &delay.to_string());
        drop(guard);
        std::thread::sleep(Duration::from_secs(delay));
        let guard = state.tunnel_generation.lock().unwrap_or_else(|e| e.into_inner());
        if *guard == generation && state.server_running() && state.tunnel_pid().is_none() {
            if let Err(e) = launch(&state, generation, attempt + 1) {
                state.tunnel_mark_error(e);
            }
        }
    });

    Ok(())
}

fn spawn_pump<R: Read + Send + 'static>(
    reader: R,
    state: Arc<AppState>,
    pid: u32,
    mode: TunnelMode,
    port: u16,
    secrets: Vec<String>,
) {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        let mut buffer = Vec::new();
        loop {
            buffer.clear();
            match reader.read_until(b'\n', &mut buffer) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
            let line = String::from_utf8_lossy(&buffer).trim_end().to_string();
            if line.is_empty() {
                continue;
            }
            let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
            let safe = sanitize(&line, &secret_refs);
            state.push_tunnel_log(&safe);
            // Persist only fixed event labels. Raw configuration lines can carry credentials.
            if let Some(event) = connection_event(&safe) {
                state.audit.diagnostic(event, pid, "");
            }

            match mode {
                TunnelMode::Quick => {
                    if let Some(url) = extract_quick_url(&safe) {
                        state.tunnel_set_public_url_if_empty(url);
                        if state.tunnel_status() != "running" {
                            state.tunnel_mark_running();
                        }
                    }
                }
                TunnelMode::Named => {
                    if safe.contains("config=") && (safe.contains("ingress") || safe.contains("Updated to new configuration")) {
                        if let Err(message) = state.apply_named_route(pid, extract_ingress_url(&safe, port)) {
                            if state.fail_pending_route(pid, &message) { kill_tree(pid); }
                        }
                    }
                }
                TunnelMode::Ngrok => {
                    let lower = safe.to_ascii_lowercase();
                    if lower.contains("started tunnel")
                        || lower.contains("client session established")
                        || lower.contains("url=https://")
                    {
                        state.tunnel_mark_running();
                    }
                }
            }
        }
    });
}

/// `https://random-words.trycloudflare.com` from a Quick Tunnel log line.
pub fn extract_quick_url(line: &str) -> Option<String> {
    let regex = Regex::new(r"https://[a-z0-9-]+\.trycloudflare\.com").ok()?;
    regex.find(line).map(|found| found.as_str().to_string())
}

/// Index of the `}` that closes the object starting at `payload[0]`.
fn matching_json_end(payload: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, ch) in payload.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' if !in_string => in_string = true,
            '"' => in_string = false,
            '{' if !in_string => depth += 1,
            '}' if !in_string => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Cloudflare logs the resolved ingress configuration; pick the hostname whose
/// service points at our local port.
pub fn extract_ingress_url(line: &str, port: u16) -> Option<String> {
    let index = line.find("config=")?;
    let rest = &line[index + 7..];
    let rest = rest.trim_start();
    let decoded;
    let payload = if rest.starts_with('"') {
        decoded = serde_json::Deserializer::from_str(rest).into_iter::<String>().next()?.ok()?;
        decoded.as_str()
    } else {
        rest
    };
    let value: serde_json::Value = serde_json::from_str(&payload[..=matching_json_end(payload)?]).ok()?;
    let mut found = None;
    for rule in value.get("ingress")?.as_array()? {
        let service = rule.get("service")?.as_str()?.trim_end_matches('/');
        if !["127.0.0.1", "localhost", "[::1]"].iter().any(|host| service == format!("http://{host}:{port}")) {
            continue;
        }
        if found.is_some() || rule["path"].as_str().is_some_and(|p| !p.is_empty()) { return None; }
        let host = rule.get("hostname")?.as_str()?.to_ascii_lowercase();
        if !host.contains('.') || host.len() > 253 || host.parse::<std::net::IpAddr>().is_ok()
            || host.ends_with(".trycloudflare.com")
            || host.split('.').any(|label| label.is_empty() || label.len() > 63
                || label.starts_with('-') || label.ends_with('-')
                || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
            return None;
        }
        found = Some(format!("https://{host}"));
    }
    found
}

fn connection_event(line: &str) -> Option<&'static str> {
    if line.contains("Registered tunnel connection") { Some("connected") }
    else if line.contains("Retrying connection") { Some("retry") }
    else if line.contains("Connection terminated") || line.contains("Failed to serve tunnel connection") { Some("disconnected") }
    else if line.contains("timeout") { Some("timeout") }
    else { None }
}

fn next_failures(count: u32, status: Option<u16>) -> u32 {
    match status { Some(503) | None => count + 1, _ => 0 }
}

pub fn stop(state: &Arc<AppState>) {
    let mut generation = state.tunnel_generation.lock().unwrap_or_else(|e| e.into_inner());
    *generation += 1;
    state.audit.diagnostic("stop", state.tunnel_pid().unwrap_or_default(), "manual");
    state.push_tunnel_log("Stopping tunnel");
    let pid = state.tunnel_pid();
    if let Some(pid) = pid {
        kill_tree(pid);
    }
    state.tunnel_stop_mark("Tunnel stopped");
}

#[cfg(windows)]
fn kill_tree(pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(unix)]
fn kill_tree(pid: u32) {
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }
}

// ---------------------------------------------------------------------------
// One-click cloudflared install
// ---------------------------------------------------------------------------

pub fn install_url() -> Result<&'static str, String> {
    let url = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
        }
        ("windows", "aarch64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-arm64.exe"
        }
        ("macos", "aarch64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-arm64.tgz"
        }
        ("macos", "x86_64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-amd64.tgz"
        }
        ("linux", "x86_64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
        }
        ("linux", "aarch64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64"
        }
        (os, arch) => {
            return Err(format!(
                "No official cloudflared build for {os}/{arch}; install it manually."
            ))
        }
    };
    Ok(url)
}

/// Download `cloudflared` into `<dataDir>/bin`. Blocking — call from a worker
/// thread (the Tauri command wraps it in `spawn_blocking`).
pub fn install_cloudflared(state: &Arc<AppState>) -> Result<PathBuf, String> {
    if !state.begin_install() {
        return Err("cloudflared is already being installed".to_string());
    }
    let result = install_cloudflared_inner(state);
    state.end_install();
    match &result {
        Ok(path) => {
            state.push_tunnel_log(format!("cloudflared installed at {}", path.display()));
        }
        Err(err) => {
            state.push_tunnel_log(format!("cloudflared install failed: {err}"));
        }
    }
    result
}

fn install_cloudflared_inner(state: &Arc<AppState>) -> Result<PathBuf, String> {
    let url = install_url()?;
    let bin_dir = config::bin_dir(&state.data_dir);
    fs::create_dir_all(&bin_dir)
        .map_err(|err| format!("Cannot create {}: {err}", bin_dir.display()))?;
    let destination = bin_dir.join(exe_name("cloudflared"));
    let temp = bin_dir.join(format!("cloudflared.download.{}", std::process::id()));

    state.push_tunnel_log(format!("Downloading cloudflared from {url}"));
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(180))
        .timeout_write(Duration::from_secs(60))
        .user_agent(USER_AGENT)
        .build();
    let response = agent
        .get(url)
        .call()
        .map_err(|err| format!("Download failed: {err}"))?;
    let reader = response.into_reader().take(MAX_DOWNLOAD_BYTES);

    if url.ends_with(".tgz") {
        extract_cloudflared_from_tgz(reader, &temp)?;
    } else {
        let mut file = fs::File::create(&temp)
            .map_err(|err| format!("Cannot write {}: {err}", temp.display()))?;
        let mut reader = reader;
        std::io::copy(&mut reader, &mut file)
            .map_err(|err| format!("Download interrupted: {err}"))?;
        file.flush()
            .map_err(|err| format!("Cannot flush {}: {err}", temp.display()))?;
    }

    let size = fs::metadata(&temp).map(|meta| meta.len()).unwrap_or(0);
    if size < 1024 {
        let _ = fs::remove_file(&temp);
        return Err("Downloaded cloudflared binary looks empty".to_string());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o755));
    }

    if fs::rename(&temp, &destination).is_err() {
        let _ = fs::remove_file(&destination);
        fs::rename(&temp, &destination)
            .map_err(|err| format!("Cannot install {}: {err}", destination.display()))?;
    }
    Ok(destination)
}

fn extract_cloudflared_from_tgz(reader: impl Read, destination: &Path) -> Result<(), String> {
    let mut bytes = Vec::new();
    let mut reader = reader;
    reader
        .read_to_end(&mut bytes)
        .map_err(|err| format!("Download interrupted: {err}"))?;
    let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(bytes));
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|err| format!("Invalid cloudflared archive: {err}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|err| format!("Invalid archive entry: {err}"))?;
        let path = entry
            .path()
            .map_err(|err| format!("Invalid archive path: {err}"))?
            .to_path_buf();
        let is_binary = path
            .file_name()
            .map(|name| name == "cloudflared")
            .unwrap_or(false);
        if !is_binary {
            continue;
        }
        let mut file = fs::File::create(destination)
            .map_err(|err| format!("Cannot write {}: {err}", destination.display()))?;
        std::io::copy(&mut entry, &mut file)
            .map_err(|err| format!("Cannot extract cloudflared: {err}"))?;
        file.flush()
            .map_err(|err| format!("Cannot flush {}: {err}", destination.display()))?;
        return Ok(());
    }
    Err("cloudflared binary was not found inside the archive".to_string())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn isolated_http2_restarts_and_honors_stop() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state = super::AppState::open(dir.path()).unwrap();
        let mut cfg = state.config();
        cfg.auth_enabled = true;
        state.replace_config(cfg);
        state.owner_auth.setup("owner", "test-only-password-123").unwrap();
        let _shutdown = state.server_begin_start(3334).unwrap();
        let mut config = state.tunnel_config();
        config.cloudflare_token = "fake-test-token".into();
        config.protocol = crate::config::TunnelProtocol::Http2;
        state.replace_tunnel_config(config);
        let bin = crate::config::bin_dir(dir.path());
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("cloudflared");
        std::fs::write(&exe, r#"#!/bin/sh
[ "$3" = http2 ] || exit 2
echo "Registered tunnel connection"
echo "attempt" >> "$0.count"
exit 1
"#).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        super::start(&state).unwrap();
        let log = dir.path().join("logs/tunnel.jsonl");
        let read = || std::fs::read_to_string(&log).unwrap_or_default();
        for _ in 0..100 {
            if read().matches("retry_scheduled").count() >= 2 { break; }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        super::stop(&state);
        assert_eq!(read().matches("retry_scheduled").count(), 2);
        assert!(!read().contains("fake-test-token"));
        std::thread::sleep(std::time::Duration::from_millis(4200));
        assert_eq!(std::fs::read_to_string(bin.join("cloudflared.count")).unwrap().lines().count(), 2);
        assert_eq!(state.tunnel_status(), "stopped");
    }

    #[test]
    fn health_resets_and_classifies_events() {
        assert_eq!(super::next_failures(5, Some(200)), 0);
        assert_eq!(super::next_failures(5, Some(503)), 6);
        assert_eq!(super::next_failures(1, None), 2);
        assert_eq!(super::connection_event("Registered tunnel connection token=private"), Some("connected"));
        assert_eq!(super::connection_event("config=private"), None);
    }
    use super::*;

    #[test]
    fn sanitize_removes_every_secret() {
        let text = "run --token abc123 and NGROK=xyz789 abc123";
        let clean = sanitize(text, &["abc123", "xyz789", ""]);
        assert_eq!(clean, "run --token *** and NGROK=*** ***");
        assert!(!clean.contains("abc123"));
        assert!(!clean.contains("xyz789"));
    }

    #[test]
    fn quick_tunnel_url_is_detected() {
        let line = "2026-02-01T10:00:00Z INF +--------------------------------------------------------------------------------------------+";
        assert!(extract_quick_url(line).is_none());
        let line = "INF |  https://funny-otter-deskport.trycloudflare.com  |";
        assert_eq!(
            extract_quick_url(line).as_deref(),
            Some("https://funny-otter-deskport.trycloudflare.com")
        );
    }

    #[test]
    fn named_route_must_be_unique_and_local() {
        let base = r#"config={"ingress":[{"hostname":"mcp.example.com","service":"http://127.0.0.1:3334"}]}"#;
        for bad in [
            base.replace("3334", "33340"),
            base.replace("127.0.0.1", "other.example.com"),
            base.replace("mcp.example.com", "*.example.com"),
            base.replace("mcp.example.com", "mcp.trycloudflare.com"),
            base.replace("mcp.example.com", "mcp.example.com/path"),
            base.replace("[{", r#"[{"hostname":"second.example.com","service":"http://localhost:3334"},{"#),
        ] {
            assert_eq!(extract_ingress_url(&bad, 3334), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn token_only_named_start_and_stop() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let mut cfg = state.config();
        cfg.restrict_to_workspaces = false;
        state.replace_config(cfg);
        state.owner_auth.setup("owner", "test-only-password-123").unwrap();
        let mut tc = state.tunnel_config();
        tc.mode = TunnelMode::Named;
        tc.cloudflare_token = "test-only-token".into();
        tc.fixed_url.clear();
        state.replace_tunnel_config(tc);
        let _shutdown = state.server_begin_start(3334).unwrap();
        let exe = config::bin_dir(dir.path()).join("cloudflared");
        std::fs::write(&exe, r#"#!/bin/sh
test "$2" = "--protocol" && test "$3" = "auto" || exit 1
test "$4" = "--metrics" && test "$6" = "run" || exit 1
test "$7" = "--token" && test "$8" = "test-only-token" || exit 1
echo 'INF Registered tunnel connection' >&2
echo 'INF Updated to new configuration config="{\"ingress\":[{\"hostname\":\"mcp.example.com\",\"service\":\"http://127.0.0.1:3334\"},{\"service\":\"http_status:404\"}]}" version=1' >&2
exec sleep 5
"#).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        start(&state).unwrap();
        for _ in 0..100 {
            if state.public_auth_ready() { break; }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let issuer = state.public_web().map(|web| web.oauth.issuer.clone());
        stop(&state);
        assert_eq!(issuer.as_deref(), Some("https://mcp.example.com"));
        assert!(state.public_web().is_none());
    }

    #[test]
    fn named_tunnel_ingress_is_parsed() {
        let ingress = r#"{"ingress":[{"hostname":"mcp.example.com","service":"http://127.0.0.1:3334"},{"service":"http_status:404"}]}"#;
        let line = format!("INF Updated to new configuration config={ingress} version=1");
        assert_eq!(
            extract_ingress_url(&line, 3334).as_deref(),
            Some("https://mcp.example.com")
        );
        assert!(extract_ingress_url(&line, 9999).is_none());

        let escaped = format!("INF config=\"{}\" version=1", ingress.replace('"', "\\\""));
        assert_eq!(
            extract_ingress_url(&escaped, 3334).as_deref(),
            Some("https://mcp.example.com")
        );
    }

    #[test]
    fn install_url_matches_the_platform() {
        let url = install_url();
        if cfg!(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "linux"
        )) {
            let url = url.expect("supported platform");
            assert!(url.starts_with(
                "https://github.com/cloudflare/cloudflared/releases/latest/download/"
            ));
            match std::env::consts::OS {
                "windows" => assert!(url.ends_with(".exe")),
                "macos" => assert!(url.ends_with(".tgz")),
                _ => assert!(!url.ends_with(".tgz") && !url.ends_with(".exe")),
            }
        }
    }

    #[test]
    fn detection_never_panics_and_prefers_the_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let binaries = detect_binaries(dir.path());
        let local = dir.path().join("bin").join(exe_name("cloudflared"));
        if let Some(found) = binaries.cloudflared {
            assert!(found.is_file());
        }
        assert!(!local.exists());
    }
}
