use crate::{config::now_ms, db::OAuthDb, state::AppState};
use rand::{rngs::OsRng, RngCore};
use rusqlite::params;
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiClient {
    pub(crate) id: String,
    name: String,
    expires_at: Option<i64>,
    last_used_at: Option<i64>,
}

fn random_key() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    data_encoding::BASE64URL_NOPAD.encode(&bytes)
}

impl OAuthDb {
    pub fn api_clients(&self) -> anyhow::Result<Vec<ApiClient>> {
        let db = self.lock();
        let mut stmt = db.prepare(
            "SELECT id,name,expires_at,last_used_at FROM api_clients ORDER BY rowid DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ApiClient {
                id: row.get(0)?,
                name: row.get(1)?,
                expires_at: row.get(2)?,
                last_used_at: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    #[cfg(test)]
    pub fn issue_api(&self, id: Option<String>, name: String, days: u32) -> anyhow::Result<String> {
        self.issue_saved(id, name, days, None, None)
    }

    pub fn issue_saved(
        &self,
        id: Option<String>,
        name: String,
        days: u32,
        owner: Option<&crate::owner_auth::OwnerAuth>,
        roots: Option<String>,
    ) -> anyhow::Result<String> {
        let name = name.trim();
        anyhow::ensure!(
            !name.is_empty() && name.chars().count() <= 64,
            "请输入 1 至 64 个字符的名称"
        );
        anyhow::ensure!(matches!(days, 0 | 7 | 30 | 90), "无效的有效期");
        let expiry = (days != 0).then(|| now_ms() + i64::from(days) * 86400000);
        let token = format!("alk_{}", random_key());
        let hash = Sha256::digest(token.as_bytes()).to_vec();
        let reset = id.is_some();
        let id = id.unwrap_or_else(random_key);
        let sealed = owner
            .map(|o| o.seal(&format!("api-token:{id}"), token.as_bytes()))
            .transpose()?;
        let mut conn = self.lock();
        let db = conn.transaction()?;
        if reset {
            let changed = db.execute(
                "UPDATE api_clients SET digest=?, expires_at=?, sealed_token=?, last_used_at=NULL WHERE id=?",
                params![hash, expiry, sealed, id],
            )?;
            anyhow::ensure!(changed == 1, "客户端已撤销");
        } else {
            db.execute(
                "INSERT INTO api_clients(id,name,digest,expires_at,sealed_token) VALUES(?,?,?,?,?)",
                params![id, name, hash, expiry, sealed],
            )?;
            if let Some(roots) = roots {
                db.execute(
                    "INSERT INTO client_rules VALUES(?,?)",
                    params![format!("api:{id}"), roots],
                )?;
            }
        }
        db.commit()?;
        Ok(token)
    }

    pub fn accept_api(&self, token: &str, now: i64) -> bool {
        if !token.starts_with("alk_") || token.len() != 47 {
            return false;
        }
        let hash = Sha256::digest(token.as_bytes()).to_vec();
        matches!(self.lock().execute("UPDATE api_clients SET last_used_at=?1 WHERE digest=?2 AND (expires_at IS NULL OR expires_at>?1)",params![now,hash]),Ok(1))
    }

    pub fn revoke_api(&self, id: &str) -> anyhow::Result<()> {
        self.lock()
            .execute("DELETE FROM api_clients WHERE id=?", [id])?;
        Ok(())
    }
}

#[tauri::command]
pub fn issue_api_token(
    state: tauri::State<'_, Arc<AppState>>,
    id: Option<String>,
    name: String,
    days: u32,
    workspaces: Option<Vec<String>>,
) -> Result<String, String> {
    let roots =
        crate::client_details::selection(&state.config(), workspaces).map_err(|e| e.to_string())?;
    let token = state
        .db
        .issue_saved(id, name, days, Some(&state.owner_auth), roots)
        .map_err(|e| e.to_string())?;
    state.notify();
    Ok(token)
}

#[tauri::command]
pub fn revoke_api_token(state: tauri::State<'_, Arc<AppState>>, id: String) -> Result<(), String> {
    state.db.revoke_api(&id).map_err(|e| e.to_string())?;
    state.notify();
    Ok(())
}

#[test]
fn lifecycle() {
    let db = OAuthDb::open(std::path::Path::new(":memory:")).unwrap();
    let issue = |id, days| db.issue_api(id, "test".into(), days);
    assert!(issue(None, 1).is_err());
    let first = issue(None, 7).unwrap();
    let client = db.api_clients().unwrap().pop().unwrap();
    let expiry = client.expires_at.unwrap();
    assert!(db.accept_api(&first, expiry - 1));
    assert_eq!(db.api_clients().unwrap()[0].last_used_at, Some(expiry - 1));
    assert!(!db.accept_api(&first, expiry));
    let second = issue(Some(client.id.clone()), 0).unwrap();
    assert!(!db.accept_api(&first, now_ms()));
    assert!(db.accept_api(&second, i64::MAX));
    db.revoke_api(&client.id).unwrap();
    assert!(!db.accept_api(&second, now_ms()));
    assert!(issue(Some(client.id), 30).is_err());
}

fn reveal(state: &AppState, id: &str) -> anyhow::Result<String> {
    let sealed: Option<String> = state.db.lock().query_row(
        "SELECT sealed_token FROM api_clients WHERE id=?",
        [id],
        |r| r.get(0),
    )?;
    let sealed = sealed.ok_or_else(|| anyhow::anyhow!("旧版令牌无法恢复，请重置后查看"))?;
    Ok(String::from_utf8(
        state
            .owner_auth
            .unseal(&format!("api-token:{id}"), &sealed)?,
    )?)
}

#[tauri::command]
pub fn reveal_api_token(
    state: tauri::State<'_, Arc<AppState>>,
    id: String,
) -> Result<String, String> {
    reveal(&state, &id).map_err(|_| "无法读取令牌。请检查本机密钥或重置令牌。".into())
}

#[test]
fn saved_token_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path()).unwrap();
    let db = &state.db;
    let key = db
        .issue_saved(
            None,
            "saved".into(),
            0,
            Some(&state.owner_auth),
            Some("[]".into()),
        )
        .unwrap();
    let id = db.api_clients().unwrap().pop().unwrap().id;
    assert_eq!(reveal(&state, &id).unwrap(), key);
    assert!(!serde_json::to_string(&state.snapshot())
        .unwrap()
        .contains(&key));
    let raw: String = db
        .lock()
        .query_row("SELECT sealed_token FROM api_clients", [], |r| r.get(0))
        .unwrap();
    assert!(!raw.contains(&key));
    assert!(state.owner_auth.unseal("api-token:other", &raw).is_err());
    drop(state);
    let state = AppState::open(dir.path()).unwrap();
    assert_eq!(reveal(&state, &id).unwrap(), key);
    let new = state
        .db
        .issue_saved(
            Some(id.clone()),
            "saved".into(),
            0,
            Some(&state.owner_auth),
            None,
        )
        .unwrap();
    assert!(!state.db.accept_api(&key, now_ms()));
    assert_eq!(reveal(&state, &id).unwrap(), new);
    assert_eq!(
        crate::client_details::details(&state, &format!("api:{id}")).unwrap()["workspaces"],
        serde_json::json!([])
    );
    state.db.revoke_api(&id).unwrap();
    assert!(reveal(&state, &id).is_err());
}
