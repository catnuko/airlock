//! SQLite-backed oauth-as storage. All compound changes are serialized in a
//! single SQLite transaction; no protocol state is held in a process-only map.
use crate::db::OAuthDb;
use oauth_as::{
    authorization::{AuthorizationCodeRecord, AuthorizationCodeState},
    client::{Client, ClientId},
    consent::ConsentRecord,
    device::{normalize_user_code, DeviceGrant, DeviceGrantState},
    store::{RevocationWindow, Storage, StorageError, WriteOutcome},
    token::{IssuedToken, RefreshTokenRecord, RefreshTokenState},
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS oauth_as_records (
    kind TEXT NOT NULL, id TEXT NOT NULL, client_id TEXT NOT NULL,
    subject TEXT, family_id TEXT, user_code TEXT, expires_ns INTEGER,
    payload TEXT NOT NULL, PRIMARY KEY(kind, id)
);
CREATE INDEX IF NOT EXISTS oauth_as_records_client ON oauth_as_records(client_id, subject);
CREATE INDEX IF NOT EXISTS oauth_as_records_family ON oauth_as_records(family_id);
CREATE INDEX IF NOT EXISTS oauth_as_records_expiry ON oauth_as_records(expires_ns);
CREATE UNIQUE INDEX IF NOT EXISTS oauth_as_device_user_code
    ON oauth_as_records(user_code) WHERE user_code IS NOT NULL;
CREATE TABLE IF NOT EXISTS oauth_as_cimd_public (
    client_id TEXT PRIMARY KEY, allowed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_as_usage (
    client_id TEXT PRIMARY KEY, last_used_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_as_revocations (
    kind TEXT NOT NULL, id TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '',
    recorded_ns INTEGER NOT NULL, until_ns INTEGER NOT NULL,
    PRIMARY KEY(kind,id,subject)
);
CREATE INDEX IF NOT EXISTS oauth_as_revocations_expiry ON oauth_as_revocations(until_ns);
"#;

type Result<T> = std::result::Result<T, StorageError>;
fn db_error(_: rusqlite::Error) -> StorageError {
    StorageError::new("OAuth SQLite operation failed")
}
fn json_error(_: serde_json::Error) -> StorageError {
    StorageError::new("OAuth record encoding failed")
}
fn nanos(t: SystemTime) -> Result<i64> {
    let value = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    i64::try_from(value).map_err(|_| StorageError::new("OAuth timestamp out of range"))
}
fn required(s: &str) -> Result<()> {
    if s.is_empty() {
        Err(StorageError::new("empty revocation identity"))
    } else {
        Ok(())
    }
}

// oauth-as models one auth method per Client. A verified dual-method CIMD
// gets a request-local public view only for the exact selected client.
// The persisted assertion keys are never modified, even during concurrent exchanges.
tokio::task_local! {
    static PUBLIC_CIMD_ID: String;
}
pub(crate) async fn with_public_cimd<T>(
    id: String,
    request: impl std::future::Future<Output = T>,
) -> T {
    PUBLIC_CIMD_ID.scope(id, request).await
}

#[derive(Clone)]
pub struct SqliteOAuthStore {
    db: OAuthDb,
}

impl SqliteOAuthStore {
    pub fn new(db: OAuthDb) -> Result<Self> {
        db.lock().execute_batch(SCHEMA).map_err(db_error)?;
        Ok(Self { db })
    }
    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        f(&self.db.lock())
    }
    fn write<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut conn = self.db.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        let result = f(&tx)?;
        tx.commit().map_err(db_error)?;
        Ok(result)
    }

    // Persist only a capability explicitly verified from the restricted CIMD document.
    // Updating the client and its public refresh capability is one transaction.
    pub(crate) fn put_verified_cimd(&self, client: Client, public: bool) -> Result<()> {
        self.write(|c| {
            put_client(c, &client)?;
            c.execute(
                "INSERT INTO oauth_as_cimd_public(client_id,allowed) VALUES(?1,?2)
                ON CONFLICT(client_id) DO UPDATE SET allowed=excluded.allowed",
                params![client.client_id.as_str(), public],
            )
            .map_err(db_error)?;
            Ok(())
        })
    }
    // Seed only a missing built-in public client, atomically. Do not replace
    // previously verified assertion keys or an existing client's capabilities.
    pub(crate) fn put_builtin_public_cimd(&self, client: Client) -> Result<()> {
        self.write(|c| {
            if get::<Client>(c, "client", client.client_id.as_str())?.is_none() {
                put_client(c, &client)?;
                c.execute(
                    "INSERT INTO oauth_as_cimd_public(client_id,allowed) VALUES(?1,1)
                    ON CONFLICT(client_id) DO UPDATE SET allowed=excluded.allowed",
                    [client.client_id.as_str()],
                )
                .map_err(db_error)?;
            }
            Ok(())
        })
    }
    pub(crate) fn cimd_public_refresh(&self, id: &str) -> Result<bool> {
        self.read(|c| {
            c.query_row(
                "SELECT EXISTS(SELECT 1 FROM oauth_as_cimd_public p
             JOIN oauth_as_records r ON r.kind='client' AND r.id=p.client_id
             WHERE p.client_id=?1 AND p.allowed=1)",
                [id],
                |r| r.get(0),
            )
            .map_err(db_error)
        })
    }
    // Extend only still-live owner grants for this exact resource. Never revive
    // a spent, expired, revoked or unconsented grant, or modify an access token.
    pub(crate) fn promote_active_refresh(&self, subject: &str, resource: &str) -> Result<usize> {
        self.write(|c| {
            let now = SystemTime::now();
            let rows = {
                let mut stmt = c
                    .prepare(
                        "SELECT payload FROM oauth_as_records
                    WHERE kind='refresh' AND subject=?1 AND expires_ns>?2
                    AND json_extract(payload,'$.state')='Active'",
                    )
                    .map_err(db_error)?;
                let rows = stmt
                    .query_map(params![subject, nanos(now)?], |r| r.get::<_, String>(0))
                    .map_err(db_error)?;
                rows.collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(db_error)?
            };
            let mut count = 0;
            for raw in rows {
                let mut v: RefreshTokenRecord = serde_json::from_str(&raw).map_err(json_error)?;
                if v.state != RefreshTokenState::Active
                    || v.subject.as_deref() != Some(subject)
                    || !v.expires_at.is_some_and(|t| t > now)
                    || v.resource.len() != 1
                    || v.resource[0] != resource
                    || !v.scope.contains(crate::embedded_oauth::SCOPE)
                    || get::<Client>(c, "client", v.client_id.as_str())?.is_none()
                    || !find_consent(c, &v.client_id, subject)?.is_some_and(|consent| {
                        consent.resource.iter().any(|r| r == resource)
                            && consent.scope.contains(crate::embedded_oauth::SCOPE)
                    })
                    || revoked(
                        c,
                        &v.client_id,
                        Some(&v.family_id),
                        Some(subject),
                        v.grant_established_at,
                    )?
                {
                    continue;
                }
                v.expires_at = None;
                put_refresh(c, &v)?;
                count += 1;
            }
            Ok(count)
        })
    }
    // Called only after a successful bearer check on the public MCP route.
    pub fn note_usage(&self, token: &str) -> Result<()> {
        let now = nanos(SystemTime::now())?;
        self.db.lock().execute("INSERT INTO oauth_as_usage(client_id,last_used_ms)
            SELECT client_id,?2 FROM oauth_as_records WHERE kind='token' AND id=?1 AND expires_ns>?3 AND subject=?4
            ON CONFLICT(client_id) DO UPDATE SET last_used_ms=excluded.last_used_ms
            WHERE excluded.last_used_ms-oauth_as_usage.last_used_ms>=1000",
            params![token,now/1_000_000,now,crate::embedded_oauth::OWNER_SUBJECT]).map_err(db_error)?;
        Ok(())
    }
    pub fn authorized_clients(&self) -> Result<Vec<AuthorizedClientView>> {
        self.read(|c| {
            let mut stmt=c.prepare("SELECT a.payload,b.payload,u.last_used_ms,
                MAX(CASE WHEN t.kind='token' THEN t.expires_ns END)/1000000,
                MAX(CASE WHEN t.kind='refresh' AND json_extract(t.payload,'$.state')='Active' THEN t.expires_ns END)/1000000,
                MAX(CASE WHEN t.kind='refresh' AND json_extract(t.payload,'$.state')='Active' AND t.expires_ns IS NULL THEN 1 ELSE 0 END)
                FROM oauth_as_records a JOIN oauth_as_records b ON b.kind='client' AND b.id=a.client_id
                LEFT JOIN oauth_as_usage u ON u.client_id=a.client_id
                LEFT JOIN oauth_as_records t ON t.client_id=a.client_id AND t.subject=a.subject AND t.kind IN ('token','refresh')
                WHERE a.kind='consent' AND a.subject=?1 GROUP BY a.id ORDER BY u.last_used_ms DESC, a.rowid DESC").map_err(db_error)?;
            let rows=stmt.query_map([crate::embedded_oauth::OWNER_SUBJECT],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<u64>>(2)?,r.get(3)?,r.get(4)?,r.get::<_,bool>(5)?))).map_err(db_error)?;
            rows.map(|row|{
                let (consent,client,used,access_expires_at,refresh_expires_at,refresh_permanent)=row.map_err(db_error)?;
                let consent:ConsentRecord=serde_json::from_str(&consent).map_err(json_error)?;
                let client:Client=serde_json::from_str(&client).map_err(json_error)?;
                let granted_at=consent.granted_at.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
                Ok(AuthorizedClientView{client_id:client.client_id.as_str().to_owned(),name:client.name.unwrap_or_else(||"MCP Client".into()),consent_id:consent.consent_id.to_string(),granted_at,last_used_at:used.filter(|t| *t>=granted_at),access_expires_at,refresh_expires_at,refresh_permanent})
            }).collect()
        })
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedClientView {
    pub client_id: String,
    pub name: String,
    pub consent_id: String,
    pub granted_at: u64,
    pub last_used_at: Option<u64>,
    pub access_expires_at: Option<u64>,
    pub refresh_expires_at: Option<u64>,
    pub refresh_permanent: bool,
}

struct Key<'a> {
    kind: &'static str,
    id: &'a str,
    client: &'a str,
    subject: Option<&'a str>,
    family: Option<&'a str>,
    user_code: Option<&'a str>,
    expires: Option<SystemTime>,
}
impl<'a> Key<'a> {
    fn new(kind: &'static str, id: &'a str, client: &'a str) -> Self {
        Self {
            kind,
            id,
            client,
            subject: None,
            family: None,
            user_code: None,
            expires: None,
        }
    }
}
fn put<T: Serialize>(c: &Connection, key: Key<'_>, record: &T) -> Result<()> {
    c.execute("INSERT INTO oauth_as_records(kind,id,client_id,subject,family_id,user_code,expires_ns,payload)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
        ON CONFLICT(kind,id) DO UPDATE SET client_id=excluded.client_id, subject=excluded.subject,
        family_id=excluded.family_id,user_code=excluded.user_code,expires_ns=excluded.expires_ns,payload=excluded.payload",
        params![key.kind,key.id,key.client,key.subject,key.family,key.user_code,
                key.expires.map(nanos).transpose()?,serde_json::to_string(record).map_err(json_error)?])
        .map_err(db_error)?;
    Ok(())
}
fn get<T: DeserializeOwned>(c: &Connection, kind: &str, id: &str) -> Result<Option<T>> {
    let payload: Option<String> = c
        .query_row(
            "SELECT payload FROM oauth_as_records WHERE kind=?1 AND id=?2",
            params![kind, id],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_error)?;
    payload
        .map(|p| serde_json::from_str(&p).map_err(json_error))
        .transpose()
}
fn remove(c: &Connection, kind: &str, id: &str) -> Result<usize> {
    c.execute(
        "DELETE FROM oauth_as_records WHERE kind=?1 AND id=?2",
        params![kind, id],
    )
    .map_err(db_error)
}
fn take<T: DeserializeOwned>(c: &Connection, kind: &str, id: &str) -> Result<Option<T>> {
    let value = get(c, kind, id)?;
    if value.is_some() {
        remove(c, kind, id)?;
    }
    Ok(value)
}
fn record_barrier(
    c: &Connection,
    kind: &str,
    id: &str,
    subject: &str,
    w: RevocationWindow,
) -> Result<()> {
    required(id)?;
    if kind == "consent" {
        required(subject)?;
    }
    c.execute("INSERT INTO oauth_as_revocations(kind,id,subject,recorded_ns,until_ns) VALUES(?1,?2,?3,?4,?5)
        ON CONFLICT(kind,id,subject) DO UPDATE SET recorded_ns=max(recorded_ns,excluded.recorded_ns),
        until_ns=max(until_ns,excluded.until_ns)",
        params![kind,id,subject,nanos(w.recorded_at)?,nanos(w.until)?]).map_err(db_error)?;
    Ok(())
}
fn revoked(
    c: &Connection,
    client: &ClientId,
    family: Option<&str>,
    subject: Option<&str>,
    established: SystemTime,
) -> Result<bool> {
    c.query_row(
        "SELECT EXISTS(SELECT 1 FROM oauth_as_revocations b WHERE
        (b.kind='family' AND b.id=?2) OR
        (b.kind='client' AND b.id=?1 AND (b.recorded_ns>=?4 OR NOT EXISTS(
          SELECT 1 FROM oauth_as_records r WHERE r.kind='client' AND r.id=?1))) OR
        (b.kind='consent' AND b.id=?1 AND b.subject=?3 AND b.recorded_ns>=?4))",
        params![client.as_str(), family, subject, nanos(established)?],
        |r| r.get(0),
    )
    .map_err(db_error)
}
fn put_client(c: &Connection, v: &Client) -> Result<()> {
    put(
        c,
        Key::new("client", v.client_id.as_str(), v.client_id.as_str()),
        v,
    )
}
fn put_device(c: &Connection, v: &DeviceGrant) -> Result<()> {
    let code = normalize_user_code(&v.user_code);
    let mut k = Key::new("device", &v.device_code, v.client_id.as_str());
    k.user_code = Some(&code);
    k.expires = Some(v.expires_at);
    if let DeviceGrantState::Approved { subject } = &v.state {
        k.subject = Some(subject);
    }
    put(c, k, v)
}
fn put_code(c: &Connection, v: &AuthorizationCodeRecord) -> Result<()> {
    let mut k = Key::new("code", &v.code, v.client_id.as_str());
    k.subject = Some(&v.subject);
    k.expires = Some(v.expires_at);
    put(c, k, v)
}
fn put_token(c: &Connection, v: &IssuedToken) -> Result<()> {
    let mut k = Key::new("token", &v.access_token, v.client_id.as_str());
    k.subject = v.subject.as_deref();
    k.family = v.family_id.as_deref();
    k.expires = Some(v.expires_at);
    put(c, k, v)
}
fn put_refresh(c: &Connection, v: &RefreshTokenRecord) -> Result<()> {
    let mut k = Key::new("refresh", &v.refresh_token, v.client_id.as_str());
    k.subject = v.subject.as_deref();
    k.family = Some(&v.family_id);
    k.expires = v.expires_at;
    put(c, k, v)
}
fn put_consent(c: &Connection, v: &ConsentRecord) -> Result<()> {
    let mut k = Key::new("consent", &v.consent_id, v.client_id.as_str());
    k.subject = Some(&v.subject);
    put(c, k, v)
}
fn find_consent(c: &Connection, client: &ClientId, subject: &str) -> Result<Option<ConsentRecord>> {
    let raw: Option<String> = c.query_row(
        "SELECT payload FROM oauth_as_records WHERE kind='consent' AND client_id=?1 AND subject=?2 LIMIT 1",
        params![client.as_str(),subject], |r| r.get(0)).optional().map_err(db_error)?;
    raw.map(|p| serde_json::from_str(&p).map_err(json_error))
        .transpose()
}

impl Storage for SqliteOAuthStore {
    async fn claim_replay_id(&self, id: &str, expires_at: SystemTime) -> Result<bool> {
        self.write(|c| {
            c.execute("DELETE FROM oauth_as_records WHERE kind='assertion_jti' AND expires_ns <= ?1", [nanos(SystemTime::now())?]).map_err(db_error)?;
            Ok(c.execute("INSERT OR IGNORE INTO oauth_as_records(kind,id,client_id,expires_ns,payload) VALUES('assertion_jti',?1,'',?2,'null')",params![id,nanos(expires_at)?]).map_err(db_error)? == 1)
        })
    }

    async fn get_client(&self, id: &ClientId) -> Result<Option<Arc<Client>>> {
        let mut client: Option<Client> = self.read(|c| get(c, "client", id.as_str()))?;
        if PUBLIC_CIMD_ID
            .try_with(|selected| selected == id.as_str())
            .unwrap_or(false)
        {
            if let Some(c) = client.as_mut() {
                if c.registration.is_none()
                    && matches!(c.auth, oauth_as::ClientAuth::ConfidentialAssertion { .. })
                {
                    c.auth = oauth_as::ClientAuth::Public;
                }
            }
        }
        Ok(client.map(Arc::new))
    }
    async fn put_client(&self, v: Client) -> Result<()> {
        self.write(|c| put_client(c, &v))
    }
    async fn compare_and_swap_client(&self, expected: &Client, v: Client) -> Result<bool> {
        self.write(|c| {
            if get::<Client>(c, "client", v.client_id.as_str())?.as_ref() != Some(expected) {
                return Ok(false);
            }
            put_client(c, &v)?;
            Ok(true)
        })
    }
    async fn delete_client(&self, id: &ClientId, w: RevocationWindow) -> Result<bool> {
        self.write(|c| {
            record_barrier(c, "client", id.as_str(), "", w)?;
            c.execute(
                "DELETE FROM oauth_as_usage WHERE client_id=?1",
                [id.as_str()],
            )
            .map_err(db_error)?;
            c.execute(
                "DELETE FROM oauth_as_cimd_public WHERE client_id=?1",
                [id.as_str()],
            )
            .map_err(db_error)?;
            let existed = remove(c, "client", id.as_str())? > 0;
            c.execute(
                "DELETE FROM oauth_as_records WHERE client_id=?1",
                [id.as_str()],
            )
            .map_err(db_error)?;
            Ok(existed)
        })
    }
    async fn put_device_grant(&self, v: DeviceGrant) -> Result<()> {
        self.write(|c| put_device(c, &v))
    }
    async fn get_device_grant(&self, id: &str) -> Result<Option<DeviceGrant>> {
        self.read(|c| get(c, "device", id))
    }
    async fn find_device_grant_by_user_code(&self, code: &str) -> Result<Option<DeviceGrant>> {
        self.read(|c| {
            let raw: Option<String> = c
                .query_row(
                    "SELECT payload FROM oauth_as_records WHERE kind='device' AND user_code=?1",
                    [code],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_error)?;
            raw.map(|p| serde_json::from_str(&p).map_err(json_error))
                .transpose()
        })
    }
    async fn take_device_grant(&self, id: &str) -> Result<Option<DeviceGrant>> {
        self.write(|c| take(c, "device", id))
    }
    async fn compare_and_swap_device_grant(
        &self,
        expected: &DeviceGrantState,
        v: DeviceGrant,
    ) -> Result<bool> {
        self.write(|c| {
            if get::<DeviceGrant>(c, "device", &v.device_code)?
                .as_ref()
                .map(|x| &x.state)
                != Some(expected)
            {
                return Ok(false);
            }
            put_device(c, &v)?;
            Ok(true)
        })
    }
    async fn put_authorization_code(&self, v: AuthorizationCodeRecord) -> Result<()> {
        self.write(|c| put_code(c, &v))
    }
    async fn compare_and_swap_authorization_code(
        &self,
        expected: &AuthorizationCodeState,
        v: AuthorizationCodeRecord,
    ) -> Result<bool> {
        self.write(|c| {
            if get::<AuthorizationCodeRecord>(c, "code", &v.code)?
                .as_ref()
                .map(|x| &x.state)
                != Some(expected)
            {
                return Ok(false);
            }
            put_code(c, &v)?;
            Ok(true)
        })
    }
    async fn take_authorization_code(&self, id: &str) -> Result<Option<AuthorizationCodeRecord>> {
        self.write(|c| take(c, "code", id))
    }
    async fn put_token(&self, v: IssuedToken) -> Result<WriteOutcome> {
        self.write(|c| {
            if revoked(
                c,
                &v.client_id,
                v.family_id.as_deref(),
                v.subject.as_deref(),
                v.grant_established_at,
            )? {
                return Ok(WriteOutcome::RefusedRevoked);
            }
            put_token(c, &v)?;
            Ok(WriteOutcome::Applied)
        })
    }
    async fn get_token(&self, id: &str) -> Result<Option<Arc<IssuedToken>>> {
        self.read(|c| Ok(get(c, "token", id)?.map(Arc::new)))
    }
    async fn delete_token(&self, id: &str) -> Result<()> {
        self.write(|c| {
            remove(c, "token", id)?;
            Ok(())
        })
    }
    async fn put_refresh_token(&self, v: RefreshTokenRecord) -> Result<WriteOutcome> {
        self.write(|c| {
            if revoked(
                c,
                &v.client_id,
                Some(&v.family_id),
                v.subject.as_deref(),
                v.grant_established_at,
            )? {
                return Ok(WriteOutcome::RefusedRevoked);
            }
            put_refresh(c, &v)?;
            Ok(WriteOutcome::Applied)
        })
    }
    async fn get_refresh_token(&self, id: &str) -> Result<Option<Arc<RefreshTokenRecord>>> {
        self.read(|c| Ok(get(c, "refresh", id)?.map(Arc::new)))
    }
    async fn rotate_refresh_token(
        &self,
        expected: &RefreshTokenRecord,
        spent: &RefreshTokenRecord,
        access: &IssuedToken,
        next: Option<&RefreshTokenRecord>,
    ) -> Result<bool> {
        self.write(|c| {
            if get::<RefreshTokenRecord>(c, "refresh", &expected.refresh_token)?.as_ref()
                != Some(expected)
                || revoked(
                    c,
                    &expected.client_id,
                    Some(&expected.family_id),
                    expected.subject.as_deref(),
                    expected.grant_established_at,
                )?
            {
                return Ok(false);
            }
            put_refresh(c, spent)?;
            put_token(c, access)?;
            if let Some(next) = next {
                put_refresh(c, next)?;
            }
            Ok(true)
        })
    }
    async fn take_refresh_token(&self, id: &str) -> Result<Option<RefreshTokenRecord>> {
        self.write(|c| take(c, "refresh", id))
    }
    async fn revoke_token_family(&self, id: &str, w: RevocationWindow) -> Result<u64> {
        self.write(|c| {
            record_barrier(c, "family", id, "", w)?;
            Ok(c.execute(
                "DELETE FROM oauth_as_records WHERE kind IN ('token','refresh') AND family_id=?1",
                [id],
            )
            .map_err(db_error)? as u64)
        })
    }
    async fn put_consent(&self, v: ConsentRecord) -> Result<()> {
        self.write(|c| put_consent(c, &v))
    }
    async fn compare_and_swap_consent(
        &self,
        expected: Option<&ConsentRecord>,
        v: ConsentRecord,
    ) -> Result<bool> {
        self.write(|c| {
            if find_consent(c, &v.client_id, &v.subject)?.as_ref() != expected {
                return Ok(false);
            }
            put_consent(c, &v)?;
            Ok(true)
        })
    }
    async fn get_consent(&self, id: &str) -> Result<Option<Arc<ConsentRecord>>> {
        self.read(|c| Ok(get(c, "consent", id)?.map(Arc::new)))
    }
    async fn find_consent(
        &self,
        id: &ClientId,
        subject: &str,
    ) -> Result<Option<Arc<ConsentRecord>>> {
        self.read(|c| Ok(find_consent(c, id, subject)?.map(Arc::new)))
    }
    async fn consents_for_subject(&self, subject: &str) -> Result<Vec<Arc<ConsentRecord>>> {
        self.read(|c| {
            let mut stmt = c
                .prepare("SELECT payload FROM oauth_as_records WHERE kind='consent' AND subject=?1")
                .map_err(db_error)?;
            let rows = stmt
                .query_map([subject], |r| r.get::<_, String>(0))
                .map_err(db_error)?;
            rows.map(|row| {
                serde_json::from_str(&row.map_err(db_error)?)
                    .map(Arc::new)
                    .map_err(json_error)
            })
            .collect()
        })
    }
    async fn revoke_consent(&self, id: &str, w: RevocationWindow) -> Result<u64> {
        self.write(|c| {
            let Some(v) = get::<ConsentRecord>(c, "consent", id)? else {
                return Ok(0);
            };
            record_barrier(c, "consent", v.client_id.as_str(), &v.subject, w)?;
            c.execute(
                "DELETE FROM oauth_as_usage WHERE client_id=?1",
                [v.client_id.as_str()],
            )
            .map_err(db_error)?;
            remove(c, "consent", id)?;
            Ok(c.execute(
                "DELETE FROM oauth_as_records WHERE kind IN ('token','refresh','code','device')
                AND client_id=?1 AND subject=?2",
                params![v.client_id.as_str(), v.subject.as_ref()],
            )
            .map_err(db_error)? as u64)
        })
    }
    async fn sweep_expired(&self, now: SystemTime) -> Result<u64> {
        self.write(|c| {
            let now = nanos(now)?;
            let a = c
                .execute("DELETE FROM oauth_as_records WHERE expires_ns<=?1", [now])
                .map_err(db_error)?;
            let b = c
                .execute("DELETE FROM oauth_as_revocations WHERE until_ns<=?1", [now])
                .map_err(db_error)?;
            Ok((a + b) as u64)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn storage_conformance() {
        let violations = oauth_as::storage_conformance::StorageConformance::new(|| async {
            SqliteOAuthStore::new(OAuthDb::open(std::path::Path::new(":memory:")).unwrap()).unwrap()
        })
        .with_spawn(|task| {
            tokio::spawn(task);
        })
        .run()
        .await;
        assert!(violations.is_empty(), "{violations:#?}");
    }
}
