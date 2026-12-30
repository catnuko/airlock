//! SQLite persistence for OAuth clients, authorization codes and tokens.
//!
//! Manual API clients store only a digest of their bearer credential.
//! No pre-registered client or secret is ever written by the app.

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS api_clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    digest BLOB NOT NULL UNIQUE,
    expires_at INTEGER,
    last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_secret TEXT,
    client_name TEXT NOT NULL DEFAULT 'MCP Client',
    redirect_uris TEXT NOT NULL DEFAULT '[]',
    grant_types TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
    response_types TEXT NOT NULL DEFAULT '["code"]',
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
    created_at INTEGER NOT NULL,
    last_authorized_at INTEGER
);

CREATE TABLE IF NOT EXISTS oauth_codes (
    code TEXT PRIMARY KEY,
    client_id TEXT,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT,
    code_challenge_method TEXT,
    scope TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    token TEXT PRIMARY KEY,
    token_type TEXT NOT NULL,
    client_id TEXT,
    scope TEXT NOT NULL,
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_oauth_tokens_type ON oauth_tokens(token_type);
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRecord {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub created_at: i64,
    pub last_authorized_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRecord {
    pub code: String,
    pub client_id: Option<String>,
    pub redirect_uri: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub scope: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRecord {
    pub token: String,
    pub token_type: String,
    pub client_id: Option<String>,
    pub scope: String,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

impl TokenRecord {
    pub fn is_expired(&self, now: i64) -> bool {
        matches!(self.expires_at, Some(exp) if exp <= now)
    }
}

#[derive(Clone)]
pub struct OAuthDb {
    conn: Arc<Mutex<Connection>>,
}

impl OAuthDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create data dir {}", parent.display()))?;
        }
        let conn =
            Connection::open(path).with_context(|| format!("open sqlite db {}", path.display()))?;
        #[cfg(unix)]
        if path != Path::new(":memory:") {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        conn.pragma_update(None, "journal_mode", "WAL")
            .context("enable sqlite WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA).context("create oauth schema")?;
        migrate(&conn).context("migrate oauth schema")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|err| err.into_inner())
    }

    pub fn save_client(&self, client: &ClientRecord) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR REPLACE INTO oauth_clients
             (client_id, client_secret, client_name, redirect_uris, grant_types,
              response_types, token_endpoint_auth_method, created_at, last_authorized_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                client.client_id,
                client.client_secret,
                client.client_name,
                serde_json::to_string(&client.redirect_uris).unwrap_or_else(|_| "[]".into()),
                serde_json::to_string(&client.grant_types).unwrap_or_else(|_| "[]".into()),
                serde_json::to_string(&client.response_types).unwrap_or_else(|_| "[]".into()),
                client.token_endpoint_auth_method,
                client.created_at,
                client.last_authorized_at,
            ],
        )
        .context("save oauth client")?;
        Ok(())
    }

    pub fn get_client(&self, client_id: &str) -> Result<Option<ClientRecord>> {
        let conn = self.lock();
        let row = conn
            .query_row(
                "SELECT client_id, client_secret, client_name, redirect_uris, grant_types,
                        response_types, token_endpoint_auth_method, created_at, last_authorized_at
                 FROM oauth_clients WHERE client_id = ?1",
                params![client_id],
                |row| {
                    let redirect_uris: String = row.get(3)?;
                    let grant_types: String = row.get(4)?;
                    let response_types: String = row.get(5)?;
                    Ok(ClientRecord {
                        client_id: row.get(0)?,
                        client_secret: row.get(1)?,
                        client_name: row.get(2)?,
                        redirect_uris: parse_list(&redirect_uris),
                        grant_types: parse_list(&grant_types),
                        response_types: parse_list(&response_types),
                        token_endpoint_auth_method: row.get(6)?,
                        created_at: row.get(7)?,
                        last_authorized_at: row.get(8)?,
                    })
                },
            )
            .optional()
            .context("load oauth client")?;
        Ok(row)
    }

    pub fn list_clients(&self) -> Result<Vec<ClientRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT client_id, client_secret, client_name, redirect_uris, grant_types,
                    response_types, token_endpoint_auth_method, created_at, last_authorized_at
             FROM oauth_clients ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                let redirect_uris: String = row.get(3)?;
                let grant_types: String = row.get(4)?;
                let response_types: String = row.get(5)?;
                Ok(ClientRecord {
                    client_id: row.get(0)?,
                    client_secret: row.get(1)?,
                    client_name: row.get(2)?,
                    redirect_uris: parse_list(&redirect_uris),
                    grant_types: parse_list(&grant_types),
                    response_types: parse_list(&response_types),
                    token_endpoint_auth_method: row.get(6)?,
                    created_at: row.get(7)?,
                    last_authorized_at: row.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn save_code(&self, code: &CodeRecord) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR REPLACE INTO oauth_codes
             (code, client_id, redirect_uri, code_challenge, code_challenge_method, scope, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                code.code,
                code.client_id,
                code.redirect_uri,
                code.code_challenge,
                code.code_challenge_method,
                code.scope,
                code.expires_at,
            ],
        )
        .context("save oauth code")?;
        Ok(())
    }

    pub fn get_code(&self, code: &str) -> Result<Option<CodeRecord>> {
        let conn = self.lock();
        let row = conn
            .query_row(
                "SELECT code, client_id, redirect_uri, code_challenge, code_challenge_method,
                        scope, expires_at FROM oauth_codes WHERE code = ?1",
                params![code],
                row_to_code,
            )
            .optional()?;
        Ok(row)
    }

    /// Reads and deletes the code in one step so a successful exchange can
    /// never be replayed.
    pub fn consume_code(&self, code: &str) -> Result<Option<CodeRecord>> {
        let conn = self.lock();
        let row = conn
            .query_row(
                "SELECT code, client_id, redirect_uri, code_challenge, code_challenge_method,
                        scope, expires_at FROM oauth_codes WHERE code = ?1",
                params![code],
                row_to_code,
            )
            .optional()?;
        if row.is_some() {
            conn.execute("DELETE FROM oauth_codes WHERE code = ?1", params![code])?;
        }
        Ok(row)
    }

    pub fn purge_expired_codes(&self, now: i64) -> Result<usize> {
        let conn = self.lock();
        let deleted = conn.execute(
            "DELETE FROM oauth_codes WHERE expires_at <= ?1",
            params![now],
        )?;
        Ok(deleted)
    }

    pub fn save_token(&self, token: &TokenRecord) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR REPLACE INTO oauth_tokens
             (token, token_type, client_id, scope, expires_at, created_at, last_used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                token.token,
                token.token_type,
                token.client_id,
                token.scope,
                token.expires_at,
                token.created_at,
                token.last_used_at,
            ],
        )
        .context("save oauth token")?;
        Ok(())
    }

    /// Returns an unexpired token of the requested type, deleting stale
    /// access tokens as it goes.
    pub fn find_token(
        &self,
        token: &str,
        token_type: &str,
        now: i64,
    ) -> Result<Option<TokenRecord>> {
        let conn = self.lock();
        let row = conn
            .query_row(
                "SELECT token, token_type, client_id, scope, expires_at, created_at, last_used_at
                 FROM oauth_tokens WHERE token = ?1 AND token_type = ?2",
                params![token, token_type],
                |row| {
                    Ok(TokenRecord {
                        token: row.get(0)?,
                        token_type: row.get(1)?,
                        client_id: row.get(2)?,
                        scope: row.get(3)?,
                        expires_at: row.get(4)?,
                        created_at: row.get(5)?,
                        last_used_at: row.get(6)?,
                    })
                },
            )
            .optional()?;
        match row {
            Some(record) if record.is_expired(now) => {
                conn.execute("DELETE FROM oauth_tokens WHERE token = ?1", params![token])?;
                Ok(None)
            }
            other => Ok(other),
        }
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT token, token_type, client_id, scope, expires_at, created_at, last_used_at
             FROM oauth_tokens ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(TokenRecord {
                    token: row.get(0)?,
                    token_type: row.get(1)?,
                    client_id: row.get(2)?,
                    scope: row.get(3)?,
                    expires_at: row.get(4)?,
                    created_at: row.get(5)?,
                    last_used_at: row.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn count_active_tokens(&self, now: i64) -> Result<usize> {
        let conn = self.lock();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM oauth_tokens WHERE expires_at IS NULL OR expires_at > ?1",
            params![now],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    pub fn revoke_token(&self, token: &str) -> Result<usize> {
        let conn = self.lock();
        let deleted = conn.execute("DELETE FROM oauth_tokens WHERE token = ?1", params![token])?;
        Ok(deleted)
    }

    pub fn revoke_all(&self) -> Result<usize> {
        let conn = self.lock();
        let deleted = conn.execute("DELETE FROM oauth_tokens", [])?;
        Ok(deleted)
    }

    /// Records the most recent successful authorization for a client.
    pub fn mark_client_authorized(&self, client_id: &str, ts: i64) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE oauth_clients SET last_authorized_at = ?1 WHERE client_id = ?2",
            params![ts, client_id],
        )
        .context("mark oauth client authorized")?;
        Ok(())
    }

    /// Removes every token currently issued to a client. A fresh authorization
    /// replaces the previous grant instead of stacking token rows.
    pub fn delete_client_tokens(&self, client_id: &str) -> Result<usize> {
        let conn = self.lock();
        let deleted = conn.execute(
            "DELETE FROM oauth_tokens WHERE client_id = ?1",
            params![client_id],
        )?;
        Ok(deleted)
    }

    /// Drops access tokens while keeping refresh tokens (used when rotating an
    /// access token during a refresh grant).
    pub fn delete_client_access_tokens(&self, client_id: &str) -> Result<usize> {
        let conn = self.lock();
        let deleted = conn.execute(
            "DELETE FROM oauth_tokens WHERE client_id = ?1 AND token_type = 'access'",
            params![client_id],
        )?;
        Ok(deleted)
    }

    pub fn touch_token_used(&self, token: &str, ts: i64) -> Result<usize> {
        let conn = self.lock();
        let updated = conn.execute(
            "UPDATE oauth_tokens SET last_used_at = ?1 WHERE token = ?2",
            params![ts, token],
        )?;
        Ok(updated)
    }

    /// Revokes a client's whole grant group (all tokens) plus any pending
    /// authorization codes, leaving the client registration itself in place.
    pub fn revoke_client(&self, client_id: &str) -> Result<usize> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction()?;
        let deleted = tx.execute(
            "DELETE FROM oauth_tokens WHERE client_id = ?1",
            params![client_id],
        )?;
        tx.execute(
            "DELETE FROM oauth_codes WHERE client_id = ?1",
            params![client_id],
        )?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Removes a client registration and cascades to its tokens and codes.
    pub fn delete_client(&self, client_id: &str) -> Result<usize> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM oauth_tokens WHERE client_id = ?1",
            params![client_id],
        )?;
        tx.execute(
            "DELETE FROM oauth_codes WHERE client_id = ?1",
            params![client_id],
        )?;
        let deleted = tx.execute(
            "DELETE FROM oauth_clients WHERE client_id = ?1",
            params![client_id],
        )?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Deletes clients that finished dynamic registration but never received a
    /// token and have no unexpired authorization code in flight.
    pub fn cleanup_unused_clients(&self, now: i64) -> Result<usize> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM oauth_codes WHERE expires_at <= ?1",
            params![now],
        )?;
        let deleted = tx.execute(
            "DELETE FROM oauth_clients
             WHERE NOT EXISTS (
                 SELECT 1 FROM oauth_tokens t WHERE t.client_id = oauth_clients.client_id
             ) AND NOT EXISTS (
                 SELECT 1 FROM oauth_codes c WHERE c.client_id = oauth_clients.client_id
             )",
            [],
        )?;
        tx.commit()?;
        Ok(deleted)
    }
}

/// Brings databases created by older builds up to the current column set.
/// Adding nullable columns is backwards compatible; existing authorized
/// clients get their `last_authorized_at` backfilled from their first token.
fn migrate(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "api_clients", "sealed_token", "TEXT")?;
    add_column_if_missing(conn, "oauth_clients", "last_authorized_at", "INTEGER")?;
    add_column_if_missing(conn, "oauth_tokens", "last_used_at", "INTEGER")?;
    conn.execute(
        "UPDATE oauth_clients
         SET last_authorized_at = (
             SELECT MIN(created_at) FROM oauth_tokens
             WHERE oauth_tokens.client_id = oauth_clients.client_id
         )
         WHERE last_authorized_at IS NULL
           AND EXISTS (
               SELECT 1 FROM oauth_tokens
               WHERE oauth_tokens.client_id = oauth_clients.client_id
           )",
        [],
    )
    .context("backfill last_authorized_at")?;
    Ok(())
}

fn add_column_if_missing(conn: &Connection, table: &str, column: &str, ddl: &str) -> Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let exists = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .filter_map(Result::ok)
        .any(|name| name == column);
    drop(stmt);
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"))
            .with_context(|| format!("add column {table}.{column}"))?;
    }
    Ok(())
}

fn row_to_code(row: &rusqlite::Row<'_>) -> rusqlite::Result<CodeRecord> {
    Ok(CodeRecord {
        code: row.get(0)?,
        client_id: row.get(1)?,
        redirect_uri: row.get(2)?,
        code_challenge: row.get(3)?,
        code_challenge_method: row.get(4)?,
        scope: row.get(5)?,
        expires_at: row.get(6)?,
    })
}

fn parse_list(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> (tempfile::TempDir, OAuthDb) {
        let dir = tempfile::tempdir().unwrap();
        let db = OAuthDb::open(&dir.path().join("oauth.db")).unwrap();
        (dir, db)
    }

    fn client(id: &str) -> ClientRecord {
        ClientRecord {
            client_id: id.into(),
            client_secret: Some("secret".into()),
            client_name: "Test Client".into(),
            redirect_uris: vec!["http://127.0.0.1/cb".into()],
            grant_types: vec!["authorization_code".into()],
            response_types: vec!["code".into()],
            token_endpoint_auth_method: "none".into(),
            created_at: 1000,
            last_authorized_at: None,
        }
    }

    #[test]
    fn schema_contains_oauth_and_api_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oauth.db");
        let db = OAuthDb::open(&path).unwrap();
        let conn = db.lock();
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            )
            .unwrap();
        let names: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let mut names = names;
        names.sort();
        assert_eq!(names, vec!["api_clients", "oauth_clients", "oauth_codes", "oauth_tokens"]);
    }

    #[test]
    fn client_round_trip() {
        let (_dir, db) = db();
        db.save_client(&client("dp_1")).unwrap();
        let loaded = db.get_client("dp_1").unwrap().unwrap();
        assert_eq!(loaded.client_name, "Test Client");
        assert_eq!(loaded.redirect_uris, vec!["http://127.0.0.1/cb"]);
        assert_eq!(db.list_clients().unwrap().len(), 1);
        assert_eq!(db.list_clients().unwrap().len(), 1);
        assert!(db.get_client("missing").unwrap().is_none());
    }

    #[test]
    fn auth_code_can_only_be_consumed_once() {
        let (_dir, db) = db();
        let code = CodeRecord {
            code: "code-1".into(),
            client_id: Some("dp_1".into()),
            redirect_uri: "http://127.0.0.1/cb".into(),
            code_challenge: Some("challenge".into()),
            code_challenge_method: Some("S256".into()),
            scope: "mcp:tools".into(),
            expires_at: 9_999_999_999_999,
        };
        db.save_code(&code).unwrap();
        assert!(db.get_code("code-1").unwrap().is_some());
        let first = db.consume_code("code-1").unwrap();
        assert_eq!(first.unwrap().redirect_uri, "http://127.0.0.1/cb");
        assert!(db.get_code("code-1").unwrap().is_none());
        assert!(db.consume_code("code-1").unwrap().is_none());
    }

    #[test]
    fn expired_codes_are_purged() {
        let (_dir, db) = db();
        for (code, exp) in [("old", 100), ("new", 9_999_999_999_999)] {
            db.save_code(&CodeRecord {
                code: code.into(),
                client_id: None,
                redirect_uri: "http://127.0.0.1/cb".into(),
                code_challenge: None,
                code_challenge_method: None,
                scope: "mcp:tools".into(),
                expires_at: exp,
            })
            .unwrap();
        }
        assert_eq!(db.purge_expired_codes(1_000).unwrap(), 1);
        assert!(db.consume_code("old").unwrap().is_none());
        assert!(db.consume_code("new").unwrap().is_some());
    }

    #[test]
    fn tokens_expire_and_can_be_revoked() {
        let (_dir, db) = db();
        let now = 10_000;
        db.save_token(&TokenRecord {
            token: "valid".into(),
            token_type: "access".into(),
            client_id: Some("dp_1".into()),
            scope: "mcp:tools".into(),
            expires_at: Some(now + 1_000),
            created_at: now,
            last_used_at: None,
        })
        .unwrap();
        db.save_token(&TokenRecord {
            token: "stale".into(),
            token_type: "access".into(),
            client_id: Some("dp_1".into()),
            scope: "mcp:tools".into(),
            expires_at: Some(now - 1),
            created_at: now,
            last_used_at: None,
        })
        .unwrap();
        db.save_token(&TokenRecord {
            token: "refresh".into(),
            token_type: "refresh".into(),
            client_id: Some("dp_1".into()),
            scope: "mcp:tools".into(),
            expires_at: None,
            created_at: now,
            last_used_at: None,
        })
        .unwrap();

        assert!(db.find_token("valid", "access", now).unwrap().is_some());
        assert!(db.find_token("stale", "access", now).unwrap().is_none());
        assert!(db.find_token("refresh", "refresh", now).unwrap().is_some());
        assert_eq!(db.count_active_tokens(now).unwrap(), 2);

        assert_eq!(db.revoke_token("valid").unwrap(), 1);
        assert!(db.find_token("valid", "access", now).unwrap().is_none());
        assert_eq!(db.revoke_all().unwrap(), 1);
        assert_eq!(db.count_active_tokens(now).unwrap(), 0);
    }

    fn token(name: &str, kind: &str, client: &str, expires_at: Option<i64>) -> TokenRecord {
        TokenRecord {
            token: name.into(),
            token_type: kind.into(),
            client_id: Some(client.into()),
            scope: "mcp:tools".into(),
            expires_at,
            created_at: 1_000,
            last_used_at: None,
        }
    }

    #[test]
    fn reauthorization_replaces_tokens_and_rotates_access() {
        let (_dir, db) = db();
        db.save_token(&token("old-access", "access", "dp_1", Some(9_000)))
            .unwrap();
        db.save_token(&token("old-refresh", "refresh", "dp_1", None))
            .unwrap();

        // A fresh authorization drops the whole previous grant.
        assert_eq!(db.delete_client_tokens("dp_1").unwrap(), 2);
        db.save_token(&token("new-access", "access", "dp_1", Some(9_000)))
            .unwrap();
        db.save_token(&token("new-refresh", "refresh", "dp_1", None))
            .unwrap();

        // Refreshing rotates only access tokens; the refresh token survives.
        assert_eq!(db.delete_client_access_tokens("dp_1").unwrap(), 1);
        db.save_token(&token("rotated-access", "access", "dp_1", Some(9_000)))
            .unwrap();

        let names: Vec<String> = db
            .list_tokens()
            .unwrap()
            .into_iter()
            .map(|t| t.token)
            .collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&"new-refresh".to_string()));
        assert!(names.contains(&"rotated-access".to_string()));
    }

    #[test]
    fn revoke_client_drops_tokens_and_pending_codes_only() {
        let (_dir, db) = db();
        db.save_client(&client("dp_1")).unwrap();
        db.save_token(&token("access", "access", "dp_1", Some(9_000)))
            .unwrap();
        db.save_token(&token("refresh", "refresh", "dp_1", None))
            .unwrap();
        db.save_code(&CodeRecord {
            code: "pending".into(),
            client_id: Some("dp_1".into()),
            redirect_uri: "http://127.0.0.1/cb".into(),
            code_challenge: None,
            code_challenge_method: Some("S256".into()),
            scope: "mcp:tools".into(),
            expires_at: 9_000,
        })
        .unwrap();

        assert_eq!(db.revoke_client("dp_1").unwrap(), 2);
        assert!(db.list_tokens().unwrap().is_empty());
        assert!(db.get_code("pending").unwrap().is_none());
        // The registration itself stays, marked as previously authorized.
        db.mark_client_authorized("dp_1", 5_000).unwrap();
        let kept = db.get_client("dp_1").unwrap().unwrap();
        assert_eq!(kept.last_authorized_at, Some(5_000));
    }

    #[test]
    fn delete_client_cascades_and_cleanup_removes_pending_registrations() {
        let (_dir, db) = db();
        db.save_client(&client("dp_authorized")).unwrap();
        db.save_client(&client("dp_pending")).unwrap();
        db.save_client(&client("dp_in_flight")).unwrap();
        db.save_token(&token("access", "access", "dp_authorized", Some(9_000)))
            .unwrap();
        db.save_code(&CodeRecord {
            code: "live".into(),
            client_id: Some("dp_in_flight".into()),
            redirect_uri: "http://127.0.0.1/cb".into(),
            code_challenge: None,
            code_challenge_method: Some("S256".into()),
            scope: "mcp:tools".into(),
            expires_at: 5_000,
        })
        .unwrap();

        // Only the idle registration without tokens or live codes is removed.
        assert_eq!(db.cleanup_unused_clients(2_000).unwrap(), 1);
        let remaining: Vec<String> = db
            .list_clients()
            .unwrap()
            .into_iter()
            .map(|c| c.client_id)
            .collect();
        assert!(remaining.contains(&"dp_authorized".to_string()));
        assert!(remaining.contains(&"dp_in_flight".to_string()));
        assert!(!remaining.contains(&"dp_pending".to_string()));

        // Once its code expires the in-flight client also becomes removable.
        assert_eq!(db.cleanup_unused_clients(6_000).unwrap(), 1);

        assert_eq!(db.delete_client("dp_authorized").unwrap(), 1);
        assert!(db.list_tokens().unwrap().is_empty());
        assert!(db.get_client("dp_authorized").unwrap().is_none());
    }

    #[test]
    fn touch_token_used_records_last_used_at() {
        let (_dir, db) = db();
        db.save_token(&token("access", "access", "dp_1", Some(9_000)))
            .unwrap();
        assert_eq!(db.touch_token_used("access", 4_321).unwrap(), 1);
        let loaded = db.find_token("access", "access", 1_000).unwrap().unwrap();
        assert_eq!(loaded.last_used_at, Some(4_321));
        assert_eq!(db.touch_token_used("missing", 4_321).unwrap(), 0);
    }

    #[test]
    fn legacy_schema_is_migrated_and_backfilled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_secret TEXT,
                    client_name TEXT NOT NULL DEFAULT 'MCP Client',
                    redirect_uris TEXT NOT NULL DEFAULT '[]',
                    grant_types TEXT NOT NULL DEFAULT '[]',
                    response_types TEXT NOT NULL DEFAULT '[]',
                    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE oauth_codes (
                    code TEXT PRIMARY KEY,
                    client_id TEXT,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT,
                    code_challenge_method TEXT,
                    scope TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE oauth_tokens (
                    token TEXT PRIMARY KEY,
                    token_type TEXT NOT NULL,
                    client_id TEXT,
                    scope TEXT NOT NULL,
                    expires_at INTEGER,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO oauth_clients (client_id, client_name, created_at)
                    VALUES ('dp_old', 'Google', 100);
                INSERT INTO oauth_tokens (token, token_type, client_id, scope, created_at)
                    VALUES ('tok', 'access', 'dp_old', 'mcp:tools', 200);",
            )
            .unwrap();
        }

        let db = OAuthDb::open(&path).unwrap();
        let client = db.get_client("dp_old").unwrap().unwrap();
        assert_eq!(client.last_authorized_at, Some(200));
        let token = db.find_token("tok", "access", 100).unwrap().unwrap();
        assert_eq!(token.last_used_at, None);
        // Re-opening an already migrated database is a no-op.
        drop(db);
        assert!(OAuthDb::open(&path).is_ok());
    }
}
