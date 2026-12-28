//! The single `bash` MCP tool plus the path-allow-list and cross-platform shell layer.
//!
//! Every shell invocation's working directory funnels through [`resolve_path`],
//! which lexically normalises the path, resolves existing prefixes with
//! `canonicalize` (so symlinks cannot escape) and finally compares the result
//! against the configured workspace roots.

use crate::config::{ServerConfig, ShellKind, WorkspaceItem};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const TOOL_NAMES: [&str; 1] = ["bash"];

const MAX_OUTPUT_CHARS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    pub text: String,
    pub is_error: bool,
}

impl ToolResult {
    pub fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
        }
    }
}

type Outcome = Result<(String, bool), String>;

/// Execute one tool. Unknown names and invalid arguments come back as
/// `is_error` results, matching the MCP convention that tool failures are
/// content, not protocol errors.
pub fn call(cfg: &ServerConfig, name: &str, args: &Value) -> ToolResult {
    let null = Value::Null;
    let args = if args.is_null() { &null } else { args };
    let outcome = match name {
        "bash" => tool_bash(cfg, args),
        other => return ToolResult::error(format!("Unknown tool: {other}")),
    };
    match outcome {
        Ok((text, is_error)) => ToolResult { text, is_error },
        Err(message) => ToolResult::error(message),
    }
}

pub fn is_known(name: &str) -> bool {
    TOOL_NAMES.contains(&name)
}

/// Full `tools/list` payload: JSON schemas plus MCP annotations.
pub fn schemas() -> Vec<Value> {
    let workspace = json!({
        "type": "string",
        "description": "Optional workspace id or name"
    });

    vec![json!({
        "name": "bash",
        "description": "Execute a shell command locally. Windows auto-detects Git Bash then PowerShell; macOS/Linux use $SHELL. Timeouts kill the whole process tree.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Command string to execute"},
                "workspace": workspace,
                "cwd": {"type": "string", "description": "Working directory, relative to the workspace or absolute (default '.')"},
                "shell": {
                    "type": "string",
                    "enum": ["auto", "bash", "powershell", "cmd", "zsh", "sh"],
                    "description": "Shell override (default: the configured default shell)"
                },
                "timeoutSec": {"type": "integer", "minimum": 5, "maximum": 300, "description": "Timeout in seconds (default 60)"},
                "gui": {"type": "boolean", "description": "Keep windows visible on Windows when launching GUI apps (default false)"}
            },
            "required": ["command"]
        },
        "annotations": annotations(false, true, false, true),
    })]
}

fn annotations(read_only: bool, destructive: bool, idempotent: bool, open_world: bool) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    })
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

fn opt_string(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("Invalid parameter `{key}`: expected a string")),
    }
}

fn required_string(args: &Value, key: &str) -> Result<String, String> {
    match opt_string(args, key)? {
        Some(value) if !value.trim().is_empty() => Ok(value),
        Some(_) => Err(format!("Parameter `{key}` must not be empty")),
        None => Err(format!("Missing required parameter `{key}`")),
    }
}

fn opt_bool(args: &Value, key: &str) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("Invalid parameter `{key}`: expected a boolean")),
    }
}

fn opt_u64(args: &Value, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("Invalid parameter `{key}`: expected a positive integer")),
        Some(_) => Err(format!(
            "Invalid parameter `{key}`: expected a positive integer"
        )),
    }
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

// ---------------------------------------------------------------------------
// Path resolution & allow-list
// ---------------------------------------------------------------------------

pub fn find_workspace<'a>(
    cfg: &'a ServerConfig,
    reference: Option<&str>,
) -> Result<&'a WorkspaceItem, String> {
    match reference.map(str::trim).filter(|value| !value.is_empty()) {
        Some(reference) => {
            let wanted = reference.to_lowercase();
            cfg.workspaces
                .iter()
                .find(|w| w.id.to_lowercase() == wanted || w.name.to_lowercase() == wanted)
                .ok_or_else(|| {
                    let available = cfg
                        .workspaces
                        .iter()
                        .map(|w| format!("{} ({})", w.id, w.path))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("Unknown workspace \"{reference}\". Available workspaces: {available}")
                })
        }
        None => cfg
            .default_workspace()
            .ok_or_else(|| "No workspace configured".to_string()),
    }
}

/// Resolve a user supplied path against a workspace and enforce the allow-list.
pub fn resolve_path(
    cfg: &ServerConfig,
    workspace: Option<&str>,
    input: &str,
) -> Result<PathBuf, String> {
    let workspace = find_workspace(cfg, workspace)?;
    let raw = input.trim();
    let raw = if raw.is_empty() { "." } else { raw };
    let expanded;
    let raw_path = if let Ok(rest) = Path::new(raw).strip_prefix("~") {
        expanded = crate::config::home_dir().join(rest);
        expanded.as_path()
    } else {
        Path::new(raw)
    };

    let joined = if raw_path.is_absolute() || raw_path.has_root() {
        raw_path.to_path_buf()
    } else {
        Path::new(&workspace.path).join(raw_path)
    };

    let target = canonicalize_best(&joined);

    if cfg.restrict_to_workspaces {
        let allowed = cfg
            .workspaces
            .iter()
            .any(|w| is_within(&canonicalize_best(Path::new(&w.path)), &target));
        if !allowed {
            let roots = cfg
                .workspaces
                .iter()
                .map(|w| format!("{}: {}", w.id, w.path))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(format!(
                "Access denied: path \"{}\" is outside whitelisted workspaces ({roots})",
                target.display()
            ));
        }
    }

    Ok(target)
}

/// Resolve every existing ancestor with `canonicalize`, then append the
/// remaining (not yet created) components.
pub fn canonicalize_best(path: &Path) -> PathBuf {
    let mut current = path.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canonical) = current.canonicalize() {
            let mut resolved = canonical;
            for part in suffix.iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        match current.file_name() {
            Some(name) => {
                suffix.push(name.to_os_string());
                if !current.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    normalize_lexically(path)
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn norm_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        let mut value = raw.replace('/', "\\");
        while value.len() > 3 && value.ends_with('\\') {
            value.pop();
        }
        value.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        let mut value = raw.to_string();
        while value.len() > 1 && value.ends_with('/') {
            value.pop();
        }
        value
    }
}

pub fn is_within(root: &Path, target: &Path) -> bool {
    let root = norm_string(root);
    let target = norm_string(target);
    if root == target {
        return true;
    }
    if root == "/" {
        return target.starts_with('/');
    }
    #[cfg(windows)]
    {
        target.starts_with(&format!("{root}\\"))
    }
    #[cfg(not(windows))]
    {
        target.starts_with(&format!("{root}/"))
    }
}

// ---------------------------------------------------------------------------
// bash
// ---------------------------------------------------------------------------

struct ShellSpec {
    exe: PathBuf,
    args: Vec<String>,
    name: String,
}

fn script_spec(exe: PathBuf, command: &str) -> ShellSpec {
    let name = exe
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .unwrap_or_else(|| "sh".to_string());
    ShellSpec {
        exe,
        args: vec!["-c".to_string(), command.to_string()],
        name,
    }
}

fn powershell_spec(command: &str) -> ShellSpec {
    let prefix = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $OutputEncoding=[System.Text.Encoding]::UTF8; ";
    ShellSpec {
        exe: PathBuf::from("powershell.exe"),
        args: vec![
            "-NoProfile".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-Command".to_string(),
            format!("{prefix}{command}"),
        ],
        name: "powershell".to_string(),
    }
}

fn find_git_bash() -> Option<PathBuf> {
    let candidates = [
        "C:\\Program Files\\Git\\bin\\bash.exe",
        "C:\\Program Files\\Git\\usr\\bin\\bash.exe",
        "C:\\Program Files (x86)\\Git\\bin\\bash.exe",
        "C:\\Program Files (x86)\\Git\\usr\\bin\\bash.exe",
    ];
    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    which("bash")
}

fn resolve_shell(
    cfg: &ServerConfig,
    requested: Option<ShellKind>,
    command: &str,
) -> Result<ShellSpec, String> {
    let requested = requested.unwrap_or(cfg.default_shell);
    match requested {
        ShellKind::Auto => {
            if cfg!(windows) {
                if let Some(bash) = find_git_bash() {
                    return Ok(script_spec(bash, command));
                }
                Ok(powershell_spec(command))
            } else {
                let mut candidates: Vec<PathBuf> = Vec::new();
                if let Some(shell) = std::env::var_os("SHELL") {
                    candidates.push(PathBuf::from(shell));
                }
                candidates.push(PathBuf::from("/bin/bash"));
                candidates.push(PathBuf::from("/bin/sh"));
                match candidates.into_iter().find(|path| path.is_file()) {
                    Some(shell) => Ok(script_spec(shell, command)),
                    None => Err("No usable shell found ($SHELL, /bin/bash, /bin/sh)".to_string()),
                }
            }
        }
        ShellKind::Bash => {
            let exe = if cfg!(windows) {
                find_git_bash().ok_or_else(|| {
                    "Git Bash was not found. Install Git for Windows or pick another shell."
                        .to_string()
                })?
            } else {
                which("bash").ok_or_else(|| "bash was not found in PATH".to_string())?
            };
            Ok(script_spec(exe, command))
        }
        ShellKind::Zsh => {
            let exe = which("zsh").ok_or_else(|| "zsh was not found in PATH".to_string())?;
            Ok(script_spec(exe, command))
        }
        ShellKind::Sh => {
            let exe = which("sh").ok_or_else(|| "sh was not found in PATH".to_string())?;
            Ok(script_spec(exe, command))
        }
        ShellKind::Powershell => {
            #[cfg(windows)]
            {
                Ok(powershell_spec(command))
            }
            #[cfg(not(windows))]
            {
                Err("powershell is only available on Windows".to_string())
            }
        }
        ShellKind::Cmd => {
            #[cfg(windows)]
            {
                Ok(ShellSpec {
                    exe: PathBuf::from("cmd.exe"),
                    args: vec![
                        "/d".to_string(),
                        "/s".to_string(),
                        "/c".to_string(),
                        format!("chcp 65001>nul & {command}"),
                    ],
                    name: "cmd".to_string(),
                })
            }
            #[cfg(not(windows))]
            {
                Err("cmd is only available on Windows".to_string())
            }
        }
    }
}

pub fn which(name: &str) -> Option<PathBuf> {
    let candidate = if cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(&candidate))
        .find(|path| path.is_file())
}

fn tool_bash(cfg: &ServerConfig, args: &Value) -> Outcome {
    let command = required_string(args, "command")?;
    let workspace = opt_string(args, "workspace")?;
    let cwd = opt_string(args, "cwd")?.unwrap_or_else(|| ".".to_string());
    let shell = match opt_string(args, "shell")? {
        Some(raw) => Some(ShellKind::parse(&raw).ok_or_else(|| {
            format!("Unknown shell \"{raw}\"; expected auto|bash|powershell|cmd|zsh|sh")
        })?),
        None => None,
    };
    let timeout_sec = opt_u64(args, "timeoutSec")?
        .unwrap_or(cfg.default_timeout_sec)
        .clamp(5, 300);
    let gui = opt_bool(args, "gui")?;

    let work_dir = resolve_path(cfg, workspace.as_deref(), &cwd)?;
    if !work_dir.is_dir() {
        return Err(format!(
            "Working directory does not exist: {}",
            work_dir.display()
        ));
    }
    #[cfg(target_os = "macos")]
    check_mac_folder(&work_dir)?;
    let spec = resolve_shell(cfg, shell, &command)?;
    Ok(run_shell(cfg, spec, work_dir, timeout_sec, gui))
}

#[cfg(target_os = "macos")]
fn check_mac_folder(dir: &Path) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static CHECKING: AtomicBool = AtomicBool::new(false);
    let home = crate::config::home_dir();
    let Some(folder) = ["Documents", "Desktop", "Downloads"].into_iter()
        .find(|name| dir.starts_with(home.join(name))) else { return Ok(()) };
    let hint = format!("无法确认 {folder} 访问权限，请查看 Mac 上的授权弹窗或系统设置 → 隐私与安全性 → 文件与文件夹 → Airlock。命令尚未执行。");
    let begin = std::time::Instant::now();
    while CHECKING.swap(true, Ordering::AcqRel) {
        if begin.elapsed() >= Duration::from_secs(3) { return Err(hint); }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let path = dir.to_owned();
    if std::thread::Builder::new().spawn(move || {
        let result = std::fs::read_dir(path).map(drop);
        CHECKING.store(false, Ordering::Release);
        let _ = tx.send(result);
    }).is_err() {
        CHECKING.store(false, Ordering::Release);
        return Err("无法启动目录检查".into());
    }
    match rx.recv_timeout(Duration::from_secs(3).saturating_sub(begin.elapsed())) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) if e.kind() != std::io::ErrorKind::PermissionDenied => Err(e.to_string()),
        _ => Err(hint),
    }
}

fn run_shell(
    cfg: &ServerConfig,
    spec: ShellSpec,
    work_dir: PathBuf,
    timeout_sec: u64,
    gui: bool,
) -> (String, bool) {
    let started = Instant::now();
    let mut command = Command::new(&spec.exe);
    command
        .args(&spec.args)
        .current_dir(&work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if !gui {
            command.creation_flags(CREATE_NO_WINDOW);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let _ = gui;
    let _ = cfg!(windows);

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            let result = json!({
                "exitCode": -1,
                "timedOut": false,
                "shell": spec.name,
                "cwd": work_dir.to_string_lossy(),
                "durationMs": started.elapsed().as_millis() as u64,
                "stdout": "",
                "stderr": format!("Failed to spawn {}: {err}", spec.exe.display()),
            });
            return (pretty(&result), true);
        }
    };

    let pid = child.id();
    let cap = cfg.max_output_chars.saturating_mul(4).max(4_096);
    let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (done_tx, done_rx) = mpsc::channel::<()>();

    if let Some(stdout) = child.stdout.take() {
        spawn_reader(stdout, Arc::clone(&stdout_buf), done_tx.clone(), cap);
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_reader(stderr, Arc::clone(&stderr_buf), done_tx, cap);
    }

    let mut timed_out = false;
    let mut exit_code: Option<i32> = None;
    let deadline = Duration::from_secs(timeout_sec);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= deadline {
                    timed_out = true;
                    kill_tree(pid);
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                exit_code = None;
                let result = json!({
                    "exitCode": exit_code,
                    "timedOut": timed_out,
                    "shell": spec.name,
                    "cwd": work_dir.to_string_lossy(),
                    "durationMs": started.elapsed().as_millis() as u64,
                    "stdout": "",
                    "stderr": format!("Failed to wait for process: {err}"),
                });
                return (pretty(&result), true);
            }
        }
    }

    let _ = done_rx.recv_timeout(Duration::from_secs(3));
    let _ = done_rx.recv_timeout(Duration::from_secs(3));

    let stdout = read_buffer(&stdout_buf);
    let stderr = read_buffer(&stderr_buf);
    let stdout = truncate_chars(&stdout, cfg.max_output_chars);
    let stderr = truncate_chars(&stderr, cfg.max_output_chars);

    let result = json!({
        "exitCode": exit_code,
        "timedOut": timed_out,
        "shell": spec.name,
        "cwd": work_dir.to_string_lossy(),
        "durationMs": started.elapsed().as_millis() as u64,
        "stdout": stdout,
        "stderr": stderr,
    });
    let is_error = timed_out || exit_code.map(|code| code != 0).unwrap_or(true);
    (pretty(&result), is_error)
}

fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    buffer: Arc<Mutex<Vec<u8>>>,
    done: mpsc::Sender<()>,
    cap: usize,
) {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    let mut buffer = buffer.lock().unwrap_or_else(|err| err.into_inner());
                    if buffer.len() < cap {
                        let take = (cap - buffer.len()).min(read);
                        buffer.extend_from_slice(&chunk[..take]);
                    }
                }
                Err(_) => break,
            }
        }
        let _ = done.send(());
    });
}

fn read_buffer(buffer: &Arc<Mutex<Vec<u8>>>) -> String {
    let buffer = buffer.lock().unwrap_or_else(|err| err.into_inner());
    String::from_utf8_lossy(&buffer).to_string()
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
    // Negative pid targets the whole process group created with
    // `process_group(0)`, so background children die with their shell.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

fn truncate_chars(value: &str, max: usize) -> String {
    let max = max.min(MAX_OUTPUT_CHARS);
    let total = value.chars().count();
    if total <= max {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max).collect();
    out.push_str(&format!("\n...[truncated {} chars]", total - max));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WorkspaceItem;

    fn fixture() -> (tempfile::TempDir, tempfile::TempDir, ServerConfig) {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let cfg = ServerConfig {
            workspaces: vec![WorkspaceItem {
                id: "work".into(),
                name: "Work".into(),
                path: workspace.path().to_string_lossy().to_string(),
            }],
            default_workspace: "work".into(),
            ..Default::default()
        };
        (workspace, outside, cfg)
    }

    fn call_json(cfg: &ServerConfig, tool: &str, args: Value) -> ToolResult {
        call(cfg, tool, &args)
    }

    #[test]
    fn tool_list_has_only_bash() {
        assert_eq!(TOOL_NAMES.len(), 1);
        assert_eq!(schemas().len(), 1);
        assert_eq!(schemas()[0]["name"], "bash");
        assert!(is_known("bash"));
        assert!(!is_known("read_file"));
        assert!(!is_known("pair_request"));
    }

    #[test]
    fn home_is_expanded_before_workspace_check() {
        let (_ws, _outside, mut cfg) = fixture();
        assert!(resolve_path(&cfg, None, "~/Documents").is_err());
        cfg.workspaces[0].path = crate::config::home_dir().to_string_lossy().to_string();
        assert_eq!(resolve_path(&cfg, None, "~").unwrap(), canonicalize_best(&crate::config::home_dir()));
    }

    #[test]
    fn rejects_relative_escape() {
        let (_ws, _outside, cfg) = fixture();
        let err = resolve_path(&cfg, None, "../outside.txt").unwrap_err();
        assert!(err.contains("Access denied"), "{err}");
    }

    #[test]
    fn rejects_absolute_outside_path() {
        let (_ws, outside, cfg) = fixture();
        let escaped = outside.path().join("secret.txt");
        let err = resolve_path(&cfg, None, &escaped.to_string_lossy()).unwrap_err();
        assert!(err.contains("Access denied"), "{err}");
    }

    #[test]
    fn accepts_valid_sub_path() {
        let (ws, _outside, cfg) = fixture();
        let resolved = resolve_path(&cfg, Some("work"), "nested/file.txt").unwrap();
        assert!(resolved.starts_with(ws.path().canonicalize().unwrap()));
    }

    #[test]
    fn restrict_off_allows_outside_paths() {
        let (_ws, outside, mut cfg) = fixture();
        cfg.restrict_to_workspaces = false;
        let target = outside.path().join("free.txt");
        let resolved = resolve_path(&cfg, None, &target.to_string_lossy()).unwrap();
        assert!(resolved.ends_with("free.txt"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_allow_list_ignores_case() {
        let (ws, _outside, cfg) = fixture();
        let upper = ws.path().to_string_lossy().to_uppercase();
        let probe = Path::new(&upper).join("Case.txt");
        assert!(resolve_path(&cfg, None, &probe.to_string_lossy()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_denied() {
        use std::os::unix::fs::symlink;
        let (ws, outside, cfg) = fixture();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "top secret").unwrap();
        let link = ws.path().join("link");
        symlink(outside.path(), &link).unwrap();
        let err = resolve_path(&cfg, None, "link/secret.txt").unwrap_err();
        assert!(err.contains("Access denied"), "{err}");
    }

    #[test]
    fn unknown_tool_and_workspace_report_errors() {
        let (_ws, _outside, cfg) = fixture();
        let unknown = call_json(&cfg, "rm_rf", json!({}));
        assert!(unknown.is_error);
        assert!(unknown.text.contains("Unknown tool"));

        let removed = call_json(&cfg, "read_file", json!({"filePath": "a.txt"}));
        assert!(removed.is_error);
        assert!(removed.text.contains("Unknown tool"));

        let bad_ws = call_json(
            &cfg,
            "bash",
            json!({"command": "echo hi", "workspace": "nope"}),
        );
        assert!(bad_ws.is_error);
        assert!(bad_ws.text.contains("Unknown workspace"));
    }

    #[test]
    fn bash_runs_in_workspace() {
        let (_ws, _outside, cfg) = fixture();
        let result = call_json(&cfg, "bash", json!({"command": "echo deskport-bash-ok"}));
        assert!(!result.is_error, "{}", result.text);
        assert!(result.text.contains("deskport-bash-ok"), "{}", result.text);
        assert!(result.text.contains("\"exitCode\": 0"), "{}", result.text);
    }

    #[test]
    fn bash_timeout_kills_process() {
        let (_ws, _outside, cfg) = fixture();
        // `sleep` is a Start-Sleep alias in PowerShell and a builtin in Git Bash.
        let command = "sleep 30";
        let started = Instant::now();
        let result = call_json(&cfg, "bash", json!({"command": command, "timeoutSec": 5}));
        assert!(started.elapsed() < Duration::from_secs(25));
        assert!(result.is_error, "{}", result.text);
        assert!(
            result.text.contains("\"timedOut\": true"),
            "{}",
            result.text
        );
    }

    #[test]
    fn truncate_keeps_utf8_boundaries() {
        let text = "桌面端口DeskPort";
        let truncated = truncate_chars(text, 4);
        assert!(truncated.starts_with("桌面端口"));
        assert!(truncated.contains("[truncated"));
    }
}
