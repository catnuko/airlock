use crate::{
    config::{now_ms, ServerConfig, WorkspaceItem},
    db::OAuthDb,
    state::AppState,
};
use anyhow::{ensure, Result};
use axum::http::HeaderMap;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::{net::IpAddr, sync::Arc};

pub fn init(db: &OAuthDb) -> Result<()> {
    db.lock().execute_batch(
        "
    CREATE TABLE IF NOT EXISTS client_rules (client TEXT PRIMARY KEY, roots TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS client_access (
        seq INTEGER PRIMARY KEY, client TEXT NOT NULL, at INTEGER NOT NULL, info TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS accesses ON client_access(client,at DESC,seq DESC);
    CREATE TRIGGER IF NOT EXISTS forget_api AFTER DELETE ON api_clients BEGIN
      DELETE FROM client_rules WHERE client='api:'||OLD.id;
      DELETE FROM client_access WHERE client='api:'||OLD.id;
    END;",
    )?;
    Ok(())
}

pub fn selection(cfg: &ServerConfig, ids: Option<Vec<String>>) -> Result<Option<String>> {
    let Some(ids) = ids else { return Ok(None) };
    let roots: Vec<_> = cfg
        .workspaces
        .iter()
        .filter(|w| ids.contains(&w.id))
        .collect();
    ensure!(roots.len() == ids.len(), "工作区已变更，请重新选择");
    Ok(Some(serde_json::to_string(&roots)?))
}

pub fn scoped(db: &OAuthDb, key: &str, mut cfg: ServerConfig) -> Result<(ServerConfig, bool)> {
    // A revoked API client must never fall back to unrestricted access when
    // its policy disappears between bearer verification and worker dispatch.
    let rule: Option<String> = {
        let conn = db.lock();
        if let Some(id) = key.strip_prefix("api:") {
            ensure!(
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM api_clients WHERE id=?)",
                    [id],
                    |r| r.get::<_, bool>(0)
                )?,
                "客户端已撤销"
            );
        }
        conn.query_row(
            "SELECT roots FROM client_rules WHERE client=?",
            [key],
            |r| r.get(0),
        )
        .optional()?
    };
    if let Some(rule) = rule {
        let roots: Vec<WorkspaceItem> = serde_json::from_str(&rule)?;
        cfg.workspaces
            .retain(|w| roots.iter().any(|r| w.id == r.id && w.path == r.path));
        cfg.restrict_to_workspaces = true;
        cfg.default_workspace = cfg
            .default_workspace()
            .map(|w| w.id.clone())
            .unwrap_or_default();
        return Ok((cfg, true));
    }
    Ok((cfg, false))
}

fn client_key(state: &AppState, kind: &str, id: &str) -> Result<String> {
    match kind {
        "api" => {
            ensure!(
                state.db.api_clients()?.iter().any(|c| c.id == id),
                "客户端不存在"
            );
            Ok(format!("api:{id}"))
        }
        "oauth" => {
            let c = state
                .oauth_store
                .authorized_clients()?
                .into_iter()
                .find(|c| c.consent_id == id)
                .ok_or_else(|| anyhow::anyhow!("授权已失效"))?;
            Ok(format!("oauth:{}", c.client_id))
        }
        _ => anyhow::bail!("未知客户端类型"),
    }
}

#[tauri::command]
pub fn set_client_workspaces(
    state: tauri::State<'_, Arc<AppState>>,
    kind: String,
    id: String,
    workspaces: Option<Vec<String>>,
) -> Result<(), String> {
    let key = client_key(&state, &kind, &id).map_err(|e| e.to_string())?;
    let roots = selection(&state.config(), workspaces).map_err(|e| e.to_string())?;
    let db = state.db.lock();
    if let Some(roots) = roots {
        db.execute(
            "INSERT OR REPLACE INTO client_rules VALUES (?,?)",
            params![key, roots],
        )
    } else {
        db.execute("DELETE FROM client_rules WHERE client=?", [key])
    }
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub fn client_details(
    state: tauri::State<'_, Arc<AppState>>,
    kind: String,
    id: String,
) -> Result<Value, String> {
    let key = client_key(&state, &kind, &id).map_err(|e| e.to_string())?;
    details(&state, &key).map_err(|e| e.to_string())
}

pub fn details(state: &AppState, key: &str) -> Result<Value> {
    let (cfg, limited) = scoped(&state.db, key, state.config())?;
    let ids = limited.then(|| cfg.workspaces.iter().map(|w| &w.id).collect::<Vec<_>>());
    let db = state.db.lock();
    let mut stmt = db.prepare(
        "SELECT info FROM client_access WHERE client=? ORDER BY at DESC,seq DESC LIMIT 100",
    )?;
    let rows = stmt.query_map([key], |r| r.get::<_, String>(0))?;
    let mut logs = Vec::new();
    for row in rows {
        logs.push(serde_json::from_str::<Value>(&row?)?);
    }
    let saved = if let Some(id) = key.strip_prefix("api:") {
        db.query_row(
            "SELECT sealed_token IS NOT NULL FROM api_clients WHERE id=?",
            [id],
            |r| r.get::<_, bool>(0),
        )?
    } else {
        false
    };
    Ok(json!({"workspaces":ids,"logs":logs,"saved":saved}))
}

pub struct Access {
    pub key: String,
    at: i64,
    info: Value,
}
impl Access {
    pub fn new(key: String, headers: &HeaderMap, peer: Option<IpAddr>, public: bool) -> Self {
        let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        let origin = get("origin")
            .and_then(|s| url::Url::parse(s).ok())
            .filter(|u| matches!(u.scheme(), "https" | "http"))
            .map(|u| u.origin().ascii_serialization());
        let host = get("host")
            .and_then(|s| s.parse::<axum::http::uri::Authority>().ok())
            .map(|a| a.host().to_owned());
        let ip = if public {
            get("cf-connecting-ip").and_then(|s| s.parse::<IpAddr>().ok())
        } else {
            peer
        };
        let at = now_ms();
        Self {
            key,
            at,
            info: json!({"at":at,"host":host,"origin":origin,"ip":ip,"public":public}),
        }
    }
    pub fn finish(mut self, db: &OAuthDb, method: &str, body: &[u8], status: u16) -> Result<()> {
        let rpc = match serde_json::from_slice::<Value>(body).ok() {
            Some(Value::Array(_)) => "batch",
            Some(v) => match v["method"].as_str() {
                Some("initialize") => "initialize",
                Some("ping") => "ping",
                Some("tools/list") => "tools/list",
                Some("tools/call") => "tools/call",
                Some("notifications/initialized") => "initialized",
                _ => "other",
            },
            None => "",
        };
        self.info["method"] = json!(format!("{method} {rpc}"));
        self.info["status"] = json!(status);
        let mut conn = db.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO client_access(client,at,info) VALUES (?,?,?)",
            params![self.key, self.at, self.info.to_string()],
        )?;
        tx.execute("DELETE FROM client_access WHERE seq IN (SELECT seq FROM client_access WHERE client=? ORDER BY at DESC,seq DESC LIMIT -1 OFFSET 100)",[self.key])?;
        tx.commit()?;
        Ok(())
    }
}

// Resolve only after the existing bearer checks have succeeded.
pub fn access_key(db: &OAuthDb, token: &str, manual: bool) -> Result<String> {
    use sha2::{Digest, Sha256};
    let conn = db.lock();
    let key: String = if manual {
        conn.query_row(
            "SELECT 'api:'||id FROM api_clients WHERE digest=?",
            [Sha256::digest(token.as_bytes()).to_vec()],
            |r| r.get(0),
        )?
    } else {
        conn.query_row("SELECT 'oauth:'||client_id FROM oauth_as_records WHERE kind='token' AND id=? AND subject=?",params![token,crate::embedded_oauth::OWNER_SUBJECT],|r|r.get(0))?
    };
    Ok(key)
}

#[test]
fn access_is_bounded_and_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path()).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("host", "mcp.example.org:443".parse().unwrap());
    headers.insert(
        "origin",
        "https://app.example.org/private?q=secret".parse().unwrap(),
    );
    headers.insert("cf-connecting-ip", "203.0.113.7".parse().unwrap());
    headers.insert("authorization", "Bearer secret".parse().unwrap());
    for _ in 0..101 {
        Access::new("oauth:test".into(), &headers, None, true)
            .finish(
                &state.db,
                "POST",
                br#"{"method":"tools/call","params":{"command":"secret"}}"#,
                200,
            )
            .unwrap();
    }
    let logs = details(&state, "oauth:test").unwrap();
    assert_eq!(logs["logs"].as_array().unwrap().len(), 100);
    assert_eq!(logs["logs"][0]["ip"], "203.0.113.7");
    assert_eq!(logs["logs"][0]["origin"], "https://app.example.org");
    assert_eq!(logs["logs"][0]["host"], "mcp.example.org");
    assert!(!logs.to_string().contains("secret"));
    assert_eq!(details(&state, "oauth:other").unwrap()["logs"], json!([]));
}
