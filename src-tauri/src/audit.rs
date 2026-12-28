//! Append-only JSONL audit logs, compatible with the legacy gateway layout:
//!   logs/access.jsonl      - one line per HTTP request
//!   logs/operations.jsonl  - one line per tools/call
//!   logs/shell.jsonl       - one line per shell execution
//!
//! Best-effort by design: a logging failure must never break an MCP request.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{json, Value};

pub struct AuditLog {
    dir: PathBuf,
}

impl AuditLog {
    pub fn open(data_dir: &Path) -> std::io::Result<Self> {
        let dir = data_dir.join("logs");
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub fn diagnostic(&self, event: &str, pid: u32, detail: &str) {
        self.append("tunnel.jsonl", &json!({
            "ts": Utc::now().to_rfc3339(), "event": event, "pid": pid, "detail": detail
        }));
    }

    pub fn request_phase(&self, id: u64, phase: &str, elapsed: u128, status: u16) {
        self.append("requests.jsonl", &json!({
            "ts": Utc::now().to_rfc3339(), "id": id, "phase": phase, "elapsedMs": elapsed, "status": status
        }));
    }

    pub fn access(
        &self,
        method: &str,
        path: &str,
        remote_ip: &str,
        cf_ip: &str,
        cf_country: &str,
        cf_ray: &str,
        ua: &str,
        mcp_session_id: Option<&str>,
        mcp_method: Option<&str>,
        mcp_tool: Option<&str>,
        content_length: &str,
    ) {
        self.append(
            "access.jsonl",
            &json!({
                "ts": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                "remoteIp": remote_ip,
                "cfConnectingIp": cf_ip,
                "cfIpCountry": cf_country,
                "cfRay": cf_ray,
                "ua": ua,
                "httpMethod": method,
                "path": path,
                "mcpSessionId": mcp_session_id,
                "mcpMethod": mcp_method,
                "mcpTool": mcp_tool,
                "contentLength": content_length,
            }),
        );
    }

    // Only fixed protocol labels and status, never credentials or response details.
    pub fn oauth_token_result(&self, grant: &str, status: u16, error: Option<&str>) {
        self.append(
            "oauth.jsonl",
            &json!({
                "ts": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                "grantType": grant, "status": status, "error": error,
            }),
        );
    }

    pub fn operation(
        &self,
        tool: &str,
        args: &Value,
        ok: bool,
        duration_ms: u128,
        error: Option<&str>,
        result_preview: &str,
    ) {
        self.append(
            "operations.jsonl",
            &json!({
                "ts": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                "kind": "tools/call",
                "sessionId": Value::Null,
                "tool": tool,
                "args": args.to_string(),
                "ok": ok,
                "durationMs": duration_ms as u64,
                "error": error,
                "resultPreview": truncate(result_preview, 2000),
            }),
        );
    }

    pub fn shell(
        &self,
        command: &str,
        cwd: &str,
        ok: bool,
        exit_code: i32,
        stdout_len: usize,
        duration_ms: u128,
    ) {
        self.append(
            "shell.jsonl",
            &json!({
                "ts": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                "command": truncate(command, 4000),
                "cwd": cwd,
                "ok": ok,
                "exitCode": exit_code,
                "stdoutLen": stdout_len,
                "durationMs": duration_ms as u64,
            }),
        );
    }

    fn append(&self, file: &str, value: &Value) {
        let path = self.dir.join(file);
        let line = match serde_json::to_string(value) {
            Ok(line) => line,
            Err(_) => return,
        };
        if let Ok(mut handle) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(handle, "{line}");
        }
    }
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max).collect();
    out.push_str("…");
    out
}
