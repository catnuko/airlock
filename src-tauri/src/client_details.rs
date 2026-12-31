use crate::{
    config::{ServerConfig, WorkspaceItem},
    db::OAuthDb,
    state::{AppState, LogClient},
};
use anyhow::{ensure, Result};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::sync::Arc;

pub fn init(db: &OAuthDb) -> Result<()> {
    db.lock().execute_batch(
        "
    CREATE TABLE IF NOT EXISTS client_rules (client TEXT PRIMARY KEY, roots TEXT NOT NULL);
    CREATE TRIGGER IF NOT EXISTS forget_api AFTER DELETE ON api_clients BEGIN
      DELETE FROM client_rules WHERE client='api:'||OLD.id;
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
    let saved = if let Some(id) = key.strip_prefix("api:") {
        db.query_row(
            "SELECT sealed_token IS NOT NULL FROM api_clients WHERE id=?",
            [id],
            |r| r.get::<_, bool>(0),
        )?
    } else {
        false
    };
    Ok(json!({"workspaces":ids,"saved":saved}))
}

// Resolve only after the existing bearer checks have succeeded.
pub fn authenticated_client(db: &OAuthDb, token: &str, manual: bool) -> Result<LogClient> {
    use sha2::{Digest, Sha256};
    let read_client = |row: &rusqlite::Row<'_>| {
        Ok(LogClient {
            id: row.get(0)?,
            name: row.get(1)?,
        })
    };
    let conn = db.lock();
    let client = if manual {
        conn.query_row(
            "SELECT id, name FROM api_clients WHERE digest=?",
            [Sha256::digest(token.as_bytes()).to_vec()],
            read_client,
        )?
    } else {
        conn.query_row(
            "SELECT token.client_id, COALESCE(json_extract(client.payload, '$.name'), 'MCP Client')
             FROM oauth_as_records token
             LEFT JOIN oauth_as_records client ON client.kind='client' AND client.id=token.client_id
             WHERE token.kind='token' AND token.id=? AND token.subject=?",
            params![token, crate::embedded_oauth::OWNER_SUBJECT],
            read_client,
        )?
    };
    Ok(client)
}
