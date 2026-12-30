//! Airlock-owned single-user credentials, login throttling and browser sessions.
use crate::db::OAuthDb;
use anyhow::{anyhow, ensure, Context, Result};
use argon2::{
    password_hash::{rand_core::OsRng as PasswordRng, SaltString},
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const SESSION_TTL: i64 = 8 * 60 * 60;
const LOCK_TTL: i64 = 5 * 60;
const TX_TTL: i64 = 10 * 60;
const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS owner_credentials (
 id INTEGER PRIMARY KEY CHECK(id=1), username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, totp_secret_enc TEXT, last_totp_step INTEGER NOT NULL DEFAULT -1,
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_sessions (
 session_id_hash TEXT PRIMARY KEY, csrf_token TEXT NOT NULL, expires_at INTEGER NOT NULL,
 created_at INTEGER NOT NULL, user_agent TEXT NOT NULL, issuer TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_login_attempts (
 bucket TEXT PRIMARY KEY, failed_count INTEGER NOT NULL, locked_until INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_authorize_transactions (
 id TEXT PRIMARY KEY, session_id_hash TEXT NOT NULL, authorize_uri TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_session_consents (
 session_id_hash TEXT NOT NULL, client_id TEXT NOT NULL, PRIMARY KEY(session_id_hash, client_id)
);
CREATE TABLE IF NOT EXISTS owner_totp_pending (
 id INTEGER PRIMARY KEY CHECK(id=1), secret_enc TEXT NOT NULL, expires_at INTEGER NOT NULL
);
"#;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}
pub fn nonce() -> String {
    URL_SAFE_NO_PAD.encode(random::<32>())
}
fn hash(v: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes()))
}
fn eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
fn username(v: &str) -> Result<String> {
    let name = v.trim().to_ascii_lowercase();
    ensure!(
        (3..=64).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b)),
        "用户名需为 3–64 个英文字母、数字或 . _ - @"
    );
    Ok(name)
}
fn password_hash(v: &str) -> Result<String> {
    ensure!(
        (12..=1024).contains(&v.len()),
        "密码需至少 12 个字符（最多 1024 字节）"
    );
    Argon2::default()
        .hash_password(v.as_bytes(), &SaltString::generate(&mut PasswordRng))
        .map(|h| h.to_string())
        .map_err(|_| anyhow!("password hashing failed"))
}
fn verify_password(hash: &str, password: &str) -> bool {
    if password.len() > 1024 {
        return false;
    }
    PasswordHash::new(hash).ok().is_some_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

#[derive(Clone)]
pub struct OwnerAuth {
    db: OAuthDb,
    master: [u8; 32],
}
#[derive(Clone)]
pub struct Session {
    pub id_hash: String,
    pub csrf: String,
    pub expires_at: i64,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerStatus {
    pub configured: bool,
    pub username: Option<String>,
    pub totp_enabled: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub enum LoginFailure {
    Invalid,
    Locked,
    Unavailable,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpEnrollment {
    pub secret: String,
    pub uri: String,
}

impl OwnerAuth {
    pub fn new(db: OAuthDb, directory: &Path) -> Result<Self> {
        db.lock().execute_batch(SCHEMA)?;
        let path = directory.join("owner-auth.key");
        let master = match fs::read(&path) {
            Ok(v) => v
                .try_into()
                .map_err(|_| anyhow!("invalid owner authentication key"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = random::<32>();
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut file = opts
                    .open(&path)
                    .context("create owner authentication key")?;
                file.write_all(&key)?;
                file.sync_all()?;
                key
            }
            Err(e) => return Err(e.into()),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(Self { db, master })
    }
    fn tx<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self.db.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = f(&tx)?;
        tx.commit()?;
        Ok(result)
    }
    fn mac(&self, purpose: &str, value: &str) -> [u8; 32] {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.master).expect("32-byte HMAC key");
        mac.update(purpose.as_bytes());
        mac.update(&[0]);
        mac.update(value.as_bytes());
        mac.finalize().into_bytes().into()
    }
    fn sign(&self, purpose: &str, value: &str) -> String {
        format!(
            "{value}.{}",
            URL_SAFE_NO_PAD.encode(self.mac(purpose, value))
        )
    }
    fn unsign(&self, purpose: &str, value: &str) -> Option<String> {
        let (raw, sig) = value.rsplit_once('.')?;
        if raw.len() > 1024 || !eq(sig, &URL_SAFE_NO_PAD.encode(self.mac(purpose, raw))) {
            return None;
        }
        Some(raw.into())
    }
    fn encrypt(&self, secret: &[u8]) -> Result<String> {
        self.seal("totp-encryption", secret)
    }
    pub(crate) fn seal(&self, purpose: &str, secret: &[u8]) -> Result<String> {
        let key = self.mac(purpose, "");
        let cipher = XChaCha20Poly1305::new((&key).into());
        let n = random::<24>();
        let encrypted = cipher
            .encrypt(XNonce::from_slice(&n), secret)
            .map_err(|_| anyhow!("secret encryption failed"))?;
        let mut bytes = n.to_vec();
        bytes.extend(encrypted);
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }
    fn decrypt(&self, encrypted: &str) -> Result<Vec<u8>> {
        self.unseal("totp-encryption", encrypted)
    }
    pub(crate) fn unseal(&self, purpose: &str, encrypted: &str) -> Result<Vec<u8>> {
        let bytes = URL_SAFE_NO_PAD.decode(encrypted)?;
        ensure!(bytes.len() > 24, "invalid ciphertext");
        let key = self.mac(purpose, "");
        XChaCha20Poly1305::new((&key).into())
            .decrypt(XNonce::from_slice(&bytes[..24]), &bytes[24..])
            .map_err(|_| anyhow!("secret decryption failed"))
    }
    pub fn status(&self) -> Result<OwnerStatus> {
        let info: Option<(String, bool)> = self
            .db
            .lock()
            .query_row(
                "SELECT username,totp_secret_enc IS NOT NULL FROM owner_credentials WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(OwnerStatus {
            configured: info.is_some(),
            username: info.as_ref().map(|i| i.0.clone()),
            totp_enabled: info.is_some_and(|i| i.1),
        })
    }
    pub fn setup(&self, name: &str, password: &str) -> Result<()> {
        let name = username(name)?;
        let hash = password_hash(password)?;
        self.tx(|tx|{
            ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM owner_credentials)",[],|r|r.get::<_,bool>(0))?,"账号已设置");
            tx.execute("INSERT INTO owner_credentials(id,username,password_hash,created_at,updated_at) VALUES(1,?1,?2,?3,?3)",params![name,hash,now()])?;Ok(())
        })
    }
    fn credentials(&self) -> Result<Option<(String, String, Option<String>, i64)>> {
        Ok(self.db.lock().query_row("SELECT username,password_hash,totp_secret_enc,last_totp_step FROM owner_credentials WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?)
    }
    fn clear_sessions(tx: &Transaction<'_>) -> Result<()> {
        tx.execute_batch("DELETE FROM owner_sessions; DELETE FROM owner_authorize_transactions; DELETE FROM owner_session_consents; DELETE FROM owner_login_attempts; DELETE FROM owner_totp_pending;")?;
        Ok(())
    }
    pub fn change_password(&self, current: &str, new: &str) -> Result<()> {
        let (_, old, _, _) = self.credentials()?.context("账号尚未设置")?;
        ensure!(verify_password(&old, current), "密码错误");
        let new = password_hash(new)?;
        self.tx(|tx|{
            ensure!(tx.execute("UPDATE owner_credentials SET password_hash=?1, updated_at=?2 WHERE id=1 AND password_hash=?3",params![new,now(),old])?==1,"账号设置已变化，请重试");
            Self::clear_sessions(tx)
        })
    }
    fn verify_totp(&self, secret: &str, code: &str, last: i64, at: i64) -> Result<Option<i64>> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(None);
        }
        let secret = self.decrypt(secret)?;
        let mut matched = None;
        for step in [at / 30 - 1, at / 30, at / 30 + 1] {
            if step >= 0 {
                let expected =
                    totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &secret, (step * 30) as u64);
                if eq(&expected, code) && step > last {
                    matched = Some(step);
                }
            }
        }
        Ok(matched)
    }
    pub fn begin_totp(&self, password: &str) -> Result<TotpEnrollment> {
        let (name, hash, _, _) = self.credentials()?.context("账号尚未设置")?;
        ensure!(verify_password(&hash, password), "密码错误");
        let secret = random::<20>();
        let enc = self.encrypt(&secret)?;
        self.tx(|tx|{
            ensure!(tx.query_row("SELECT password_hash=?1 FROM owner_credentials WHERE id=1",[&hash],|r|r.get::<_,bool>(0))?,"账号设置已变化");
            tx.execute("INSERT INTO owner_totp_pending(id,secret_enc,expires_at) VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET secret_enc=excluded.secret_enc,expires_at=excluded.expires_at",params![enc,now()+TX_TTL])?;
            Ok(())
        })?;
        let encoded = data_encoding::BASE32_NOPAD.encode(&secret);
        let mut uri = url::Url::parse(&format!(
            "otpauth://totp/Airlock:{}",
            url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>()
        ))?;
        uri.query_pairs_mut()
            .append_pair("secret", &encoded)
            .append_pair("issuer", "Airlock")
            .append_pair("algorithm", "SHA1")
            .append_pair("digits", "6")
            .append_pair("period", "30");
        Ok(TotpEnrollment {
            secret: encoded,
            uri: uri.to_string(),
        })
    }
    pub fn confirm_totp(&self, code: &str) -> Result<()> {
        self.tx(|tx|{
            let enc: String=tx.query_row("SELECT secret_enc FROM owner_totp_pending WHERE id=1 AND expires_at>?1",[now()],|r|r.get(0)).optional()?.context("TOTP 绑定已过期")?;
            let step=self.verify_totp(&enc,code,-1,now())?.context("验证码错误")?;
            tx.execute("UPDATE owner_credentials SET totp_secret_enc=?1,last_totp_step=?2,updated_at=?3 WHERE id=1",params![enc,step,now()])?;
            tx.execute("DELETE FROM owner_totp_pending",[])?;Self::clear_sessions(tx)
        })
    }
    pub fn disable_totp(&self, password: &str) -> Result<()> {
        let (_, hash, _, _) = self.credentials()?.context("账号尚未设置")?;
        ensure!(verify_password(&hash, password), "密码错误");
        self.tx(|tx|{
            ensure!(tx.execute("UPDATE owner_credentials SET totp_secret_enc=NULL,last_totp_step=-1,updated_at=?1 WHERE id=1 AND password_hash=?2",params![now(),hash])?==1,"账号设置已变化");
            tx.execute("DELETE FROM owner_totp_pending",[])?;Self::clear_sessions(tx)
        })
    }
    pub fn login(
        &self,
        issuer: &str,
        ip: &str,
        name: &str,
        password: &str,
        totp: &str,
        user_agent: &str,
    ) -> std::result::Result<(String, Session), LoginFailure> {
        self.login_inner(issuer, ip, name, password, totp, user_agent)
            .map_err(|_| LoginFailure::Unavailable)?
    }
    fn login_inner(
        &self,
        issuer: &str,
        ip: &str,
        name: &str,
        password: &str,
        totp: &str,
        user_agent: &str,
    ) -> Result<std::result::Result<(String, Session), LoginFailure>> {
        let at = now();
        let Some((actual, phc, secret, last)) = self.credentials()? else {
            return Ok(Err(LoginFailure::Unavailable));
        };
        let name = username(name).unwrap_or_default();
        // Reserve attempts before expensive hashing. An IP bucket stops rotating
        // account names, and the account bucket stops distributed password guessing.
        // Use identical buckets for known and unknown names; rows are capped and expire.
        let ip_bucket = format!("ip:{}", hash(ip));
        let account_bucket = format!("account:{}", hash(&name));
        let reserved=self.tx(|tx|{
            tx.execute("DELETE FROM owner_login_attempts WHERE updated_at<=?1 AND locked_until<=?2",params![at-LOCK_TTL,at])?;
            // Bounded state; fail closed under malicious cardinality pressure.
            let count:i64=tx.query_row("SELECT count(*) FROM owner_login_attempts",[],|r|r.get(0))?;
            if count>=10000 { return Ok(false); }
            for bucket in [&ip_bucket[..],&account_bucket[..]] {
                let row:Option<(i64,i64)>=tx.query_row("SELECT failed_count,locked_until FROM owner_login_attempts WHERE bucket=?1",[bucket],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
                if row.is_some_and(|(_,until)|until>at) { return Ok(false); }
            }
            for bucket in [&ip_bucket[..],&account_bucket[..]] {
                tx.execute("INSERT INTO owner_login_attempts(bucket,failed_count,locked_until,updated_at) VALUES(?1,1,0,?2)
                    ON CONFLICT(bucket) DO UPDATE SET failed_count=CASE WHEN locked_until>0 OR updated_at<=?2-300 THEN 1 ELSE failed_count+1 END,
                    locked_until=CASE WHEN locked_until=0 AND updated_at>?2-300 AND failed_count>=4 THEN ?2+300 ELSE 0 END,updated_at=?2",params![bucket,at])?;
            }
            Ok(true)
        })?;
        if !reserved {
            return Ok(Err(LoginFailure::Locked));
        }
        let password_ok = verify_password(&phc, password);
        let totp_step = match &secret {
            Some(s) => self.verify_totp(s, totp, last, at)?,
            None => Some(-1),
        };
        if !password_ok || !eq(&actual, &name) || totp_step.is_none() {
            return Ok(Err(LoginFailure::Invalid));
        }
        let step = totp_step.unwrap();
        let raw = nonce();
        let session = Session {
            id_hash: hash(&raw),
            csrf: nonce(),
            expires_at: at + SESSION_TTL,
        };
        let issued=self.tx(|tx|{
            let unchanged:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM owner_credentials WHERE id=1 AND password_hash=?1 AND totp_secret_enc IS ?2 AND (totp_secret_enc IS NULL OR last_totp_step<?3))",params![phc,secret,step],|r|r.get(0))?;
            if !unchanged { return Ok(false); }
            if secret.is_some(){tx.execute("UPDATE owner_credentials SET last_totp_step=?1 WHERE id=1",[step])?;}
            tx.execute("DELETE FROM owner_login_attempts WHERE bucket IN (?1,?2)",params![ip_bucket,account_bucket])?;
            tx.execute("DELETE FROM owner_sessions WHERE expires_at<=?1",[at])?;
            tx.execute("DELETE FROM owner_session_consents WHERE session_id_hash NOT IN (SELECT session_id_hash FROM owner_sessions)",[])?;
            tx.execute("DELETE FROM owner_authorize_transactions WHERE expires_at<=?1 OR session_id_hash NOT IN (SELECT session_id_hash FROM owner_sessions)",[at])?;
            tx.execute("INSERT INTO owner_sessions(session_id_hash,csrf_token,expires_at,created_at,user_agent,issuer) VALUES(?1,?2,?3,?4,?5,?6)",params![session.id_hash,session.csrf,session.expires_at,at,user_agent.chars().take(256).collect::<String>(),issuer])?;
            Ok(true)
        })?;
        if !issued {
            return Ok(Err(LoginFailure::Invalid));
        }
        Ok(Ok((self.sign(&format!("session:{issuer}"), &raw), session)))
    }
    pub fn session(&self, issuer: &str, signed: &str) -> Option<Session> {
        let raw = self.unsign(&format!("session:{issuer}"), signed)?;
        let id = hash(&raw);
        self.db.lock().query_row("SELECT csrf_token,expires_at FROM owner_sessions WHERE session_id_hash=?1 AND expires_at>?2 AND issuer=?3",
            params![id,now(),issuer],|r|Ok(Session{id_hash:id.clone(),csrf:r.get(0)?,expires_at:r.get(1)?})).optional().ok().flatten()
    }
    pub fn login_challenge(&self, issuer: &str, next: &str) -> (String, String) {
        let raw = format!("{}.{}", now() + TX_TTL, nonce());
        let signed = self.sign(&format!("login:{issuer}"), &raw);
        let csrf =
            URL_SAFE_NO_PAD.encode(self.mac("login-csrf", &format!("{issuer}\n{raw}\n{next}")));
        (signed, csrf)
    }
    pub fn check_login_challenge(
        &self,
        issuer: &str,
        signed: &str,
        next: &str,
        csrf: &str,
    ) -> bool {
        let Some(raw) = self.unsign(&format!("login:{issuer}"), signed) else {
            return false;
        };
        let Some((exp, _)) = raw.split_once('.') else {
            return false;
        };
        exp.parse::<i64>().is_ok_and(|x| x >= now())
            && eq(
                csrf,
                &URL_SAFE_NO_PAD
                    .encode(self.mac("login-csrf", &format!("{issuer}\n{raw}\n{next}"))),
            )
    }
    pub fn create_transaction(&self, session: &Session, uri: &str) -> Result<String> {
        let id = nonce();
        self.tx(|tx|{
            tx.execute("DELETE FROM owner_authorize_transactions WHERE expires_at<=?1",[now()])?;
            let count:i64=tx.query_row("SELECT count(*) FROM owner_authorize_transactions WHERE session_id_hash=?1",[&session.id_hash],|r|r.get(0))?;
            ensure!(count<20,"too many pending authorization requests");
            ensure!(tx.execute("INSERT INTO owner_authorize_transactions(id,session_id_hash,authorize_uri,expires_at) SELECT ?1,?2,?3,?4 WHERE EXISTS(SELECT 1 FROM owner_sessions WHERE session_id_hash=?2 AND expires_at>?5)",params![id,session.id_hash,uri,now()+TX_TTL,now()])?==1,"session expired");
            Ok(id)
        })
    }
    pub fn consume_transaction(
        &self,
        session: &Session,
        id: &str,
        csrf: &str,
    ) -> Result<Option<String>> {
        if !eq(&session.csrf, csrf) {
            return Ok(None);
        }
        self.tx(|tx|{
            let uri:Option<String>=tx.query_row("SELECT authorize_uri FROM owner_authorize_transactions WHERE id=?1 AND session_id_hash=?2 AND expires_at>?3 AND EXISTS(SELECT 1 FROM owner_sessions WHERE session_id_hash=?2 AND expires_at>?3)",params![id,session.id_hash,now()],|r|r.get(0)).optional()?;
            if uri.is_some(){tx.execute("DELETE FROM owner_authorize_transactions WHERE id=?1",[id])?;}
            Ok(uri)
        })
    }
    pub fn approved_this_session(&self, session: &Session, client: &str) -> bool {
        self.db.lock().query_row("SELECT EXISTS(SELECT 1 FROM owner_session_consents c JOIN owner_sessions s USING(session_id_hash) WHERE c.session_id_hash=?1 AND c.client_id=?2 AND s.expires_at>CAST(strftime('%s','now') AS INTEGER))",params![session.id_hash,client],|r|r.get::<_,bool>(0)).unwrap_or(false)
    }
    pub fn remember_session_client(&self, session: &Session, client: &str) -> Result<()> {
        self.db.lock().execute("INSERT OR IGNORE INTO owner_session_consents(session_id_hash,client_id) SELECT ?1,?2 WHERE EXISTS(SELECT 1 FROM owner_sessions WHERE session_id_hash=?1 AND expires_at>?3)",params![session.id_hash,client,now()])?;
        Ok(())
    }
    pub fn forget_client(&self, client: &str) -> Result<()> {
        self.db.lock().execute(
            "DELETE FROM owner_session_consents WHERE client_id=?1",
            [client],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_sessions_lockout_and_csrf() {
        let dir = tempfile::tempdir().unwrap();
        let auth =
            OwnerAuth::new(OAuthDb::open(&dir.path().join("db")).unwrap(), dir.path()).unwrap();
        let issuer = "https://airlock.example";
        let password = "test-password-123";
        auth.setup("Owner", password).unwrap();
        assert!(auth.setup("other", password).is_err());
        let (cookie, session) = auth
            .login(issuer, "192.0.2.1", "owner", password, "", "test")
            .unwrap();
        assert!(auth.session(issuer, &cookie).is_some());
        assert!(auth.session("https://other.example", &cookie).is_none());
        let (login_cookie, csrf) = auth.login_challenge(issuer, "/oauth/authorize?x=1");
        assert!(auth.check_login_challenge(issuer, &login_cookie, "/oauth/authorize?x=1", &csrf));
        assert!(!auth.check_login_challenge(issuer, &login_cookie, "/oauth/authorize?x=2", &csrf));
        let tx = auth
            .create_transaction(&session, "/oauth/authorize?x=1")
            .unwrap();
        assert!(auth
            .consume_transaction(&session, &tx, "wrong")
            .unwrap()
            .is_none());
        assert_eq!(
            auth.consume_transaction(&session, &tx, &session.csrf)
                .unwrap()
                .as_deref(),
            Some("/oauth/authorize?x=1")
        );
        assert!(auth
            .consume_transaction(&session, &tx, &session.csrf)
            .unwrap()
            .is_none());
        for _ in 0..5 {
            assert!(matches!(
                auth.login(issuer, "192.0.2.2", "owner", "incorrect", "", "test"),
                Err(LoginFailure::Invalid)
            ));
        }
        assert!(matches!(
            auth.login(issuer, "192.0.2.2", "owner", password, "", "test"),
            Err(LoginFailure::Locked)
        ));
        auth.change_password(password, "replacement-password-321")
            .unwrap();
        assert!(auth.session(issuer, &cookie).is_none());
        assert!(auth
            .login(
                issuer,
                "192.0.2.2",
                "owner",
                "replacement-password-321",
                "",
                "test"
            )
            .is_ok());
    }
    #[test]
    fn totp_enrollment_encryption_and_replay_protection() {
        let dir = tempfile::tempdir().unwrap();
        let auth =
            OwnerAuth::new(OAuthDb::open(&dir.path().join("db")).unwrap(), dir.path()).unwrap();
        let password = "test-password-123";
        auth.setup("owner", password).unwrap();
        let enrollment = auth.begin_totp(password).unwrap();
        let raw = data_encoding::BASE32_NOPAD
            .decode(enrollment.secret.as_bytes())
            .unwrap();
        let code = totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &raw, now() as u64);
        auth.confirm_totp(&code).unwrap();
        assert!(auth.status().unwrap().totp_enabled);
        let (_, _, encrypted, _) = auth.credentials().unwrap().unwrap();
        let encrypted = encrypted.unwrap();
        assert!(!encrypted.contains(&enrollment.secret));
        assert_eq!(auth.decrypt(&encrypted).unwrap(), raw);
        let issuer = "https://airlock.example";
        assert!(matches!(
            auth.login(issuer, "192.0.2.4", "owner", password, "", "test"),
            Err(LoginFailure::Invalid)
        ));
        // Next TOTP period, within the RFC 6238 permitted clock-skew window.
        let next =
            totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &raw, ((now() / 30 + 1) * 30) as u64);
        assert!(auth
            .login(issuer, "192.0.2.4", "owner", password, &next, "test")
            .is_ok());
        assert!(matches!(
            auth.login(issuer, "192.0.2.4", "owner", password, &next, "test"),
            Err(LoginFailure::Invalid)
        ));
        auth.disable_totp(password).unwrap();
        assert!(!auth.status().unwrap().totp_enabled);
        assert!(auth
            .login(issuer, "192.0.2.4", "owner", password, "", "test")
            .is_ok());
    }
}
