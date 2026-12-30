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

    pub fn issue_api(&self, id: Option<String>, name: String, days: u32) -> anyhow::Result<String> {
        let name = name.trim();
        anyhow::ensure!(
            !name.is_empty() && name.chars().count() <= 64,
            "请输入 1 至 64 个字符的名称"
        );
        anyhow::ensure!(matches!(days, 0 | 7 | 30 | 90), "无效的有效期");
        let expiry = (days != 0).then(|| now_ms() + i64::from(days) * 86400000);
        let token = format!("alk_{}", random_key());
        let hash = Sha256::digest(token.as_bytes()).to_vec();
        let db = self.lock();
        if let Some(id) = id {
            let changed = db.execute(
                "UPDATE api_clients SET digest=?, expires_at=?, last_used_at=NULL WHERE id=?",
                params![hash, expiry, id],
            )?;
            anyhow::ensure!(changed == 1, "客户端已撤销");
        } else {
            db.execute(
                "INSERT INTO api_clients(id,name,digest,expires_at) VALUES(?,?,?,?)",
                params![random_key(), name, hash, expiry],
            )?;
        }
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
) -> Result<String, String> {
    let token = state
        .db
        .issue_api(id, name, days)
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
