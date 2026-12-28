//! OAuth 2.1 protocol engine, with authentication and consent owned by Airlock.
//! The HTTP entry point is deliberately limited to the enabled protocol surface.
use crate::oauth_storage::SqliteOAuthStore;
use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, Response, StatusCode},
};
use oauth_as::{
    http::{ApprovalDecision, ApprovalRequest, ServiceBuilder},
    rate_limit::FixedWindowRateLimiter,
    registration::{
        RegistrationAttempt, RegistrationConfig, RegistrationDecision, RegistrationPolicy,
    },
    resource_metadata::{ProtectedResourceConfig, ProtectedResourceMetadata},
    scope::ScopeSet,
    server::{AuthorizationServer, ServerConfig},
    ClientId, Storage,
};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

#[path = "chatgpt_client.rs"]
mod chatgpt_client;

pub const SCOPE: &str = "mcp:tools";
pub const OWNER_SUBJECT: &str = "airlock-owner";
pub const MAX_OAUTH_BODY: usize = 64 * 1024;

struct OpenRegistration;
impl RegistrationPolicy for OpenRegistration {
    fn authorize(&self, _: &RegistrationAttempt<'_>) -> RegistrationDecision {
        RegistrationDecision::Allow
    }
}

pub struct EmbeddedOAuth {
    chatgpt: chatgpt_client::Cache,
    pub issuer: String,
    pub resource: String,
    pub server: Arc<AuthorizationServer<SqliteOAuthStore>>,
}
impl EmbeddedOAuth {
    pub fn new(issuer: &str, storage: SqliteOAuthStore) -> anyhow::Result<Self> {
        let issuer = issuer.trim_end_matches('/');
        let parsed = url::Url::parse(issuer)?;
        anyhow::ensure!(
            parsed.host_str().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.path() == "/"
                && parsed.query().is_none()
                && parsed.fragment().is_none()
                && (parsed.scheme() == "https"
                    || (parsed.scheme() == "http" && parsed.host_str() == Some("127.0.0.1"))),
            "invalid OAuth issuer origin"
        );
        let resource = format!("{issuer}/mcp");
        let mut cfg = ServerConfig::new(issuer, format!("{issuer}/oauth/unused-device"));
        cfg.authorization_endpoint = Some(format!("{issuer}/oauth/authorize"));
        cfg.token_endpoint = Some(format!("{issuer}/oauth/token"));
        cfg.revocation_endpoint = Some(format!("{issuer}/oauth/revoke"));
        cfg.scopes_supported = Some(vec![SCOPE.into()]);
        cfg.allowed_resources = Some(vec![resource.clone().into_boxed_str()].into_boxed_slice());
        // Long-lived owner grants; refresh rotation and replay revocation remain enabled.
        cfg.access_token_ttl = Duration::from_secs(30 * 24 * 60 * 60);
        cfg.refresh_token_ttl = None;
        storage.promote_active_refresh(OWNER_SUBJECT, &resource)?;
        let mut registration = RegistrationConfig::new();
        registration.registration_endpoint = Some(format!("{issuer}/oauth/register"));
        registration.allowed_scopes = ScopeSet::parse(SCOPE)?;
        registration.management_enabled = false;
        cfg.registration = Some(Box::new(registration));
        let server = AuthorizationServer::new(cfg, storage)
            .with_jws_verifier(Arc::new(oauth_as::RsaVerifier))
            .with_registration_policy(Box::new(OpenRegistration))
            .with_rate_limiter(Box::new(FixedWindowRateLimiter::new()));
        Ok(Self {
            chatgpt: Default::default(),
            issuer: issuer.into(),
            resource,
            server: Arc::new(server),
        })
    }
    pub fn metadata(&self) -> Response<Body> {
        // The library supports other grant types internally; Airlock intentionally
        // exposes only authorization code + refresh, with no device/client-only grant.
        let mut data = serde_json::to_value(self.server.metadata()).expect("serializable metadata");
        if let Some(obj) = data.as_object_mut() {
            obj.remove("device_authorization_endpoint");
            obj.remove("introspection_endpoint");
            obj.insert(
                "grant_types_supported".into(),
                json!(["authorization_code", "refresh_token"]),
            );
            obj.insert("code_challenge_methods_supported".into(), json!(["S256"]));
            if let Some(methods) = obj
                .get_mut("token_endpoint_auth_methods_supported")
                .and_then(Value::as_array_mut)
            {
                methods.retain(|m| m != "client_secret_jwt");
            }
            obj.insert("client_id_metadata_document_supported".into(), json!(true));
            obj.insert(
                "token_endpoint_auth_signing_alg_values_supported".into(),
                json!(["RS256"]),
            );
        }
        json_response(StatusCode::OK, data)
    }
    pub fn protected_resource(&self) -> Response<Body> {
        let mut cfg = ProtectedResourceConfig::new(&self.resource, &self.issuer);
        cfg.scopes_supported = Some(vec![SCOPE.to_string()]);
        cfg.resource_name = Some("Airlock".into());
        json_response(
            StatusCode::OK,
            serde_json::to_value(ProtectedResourceMetadata::from_config(&cfg))
                .expect("serializable metadata"),
        )
    }
    pub async fn authenticated(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        matches!(self.server.introspect(token).await, Ok(Some(record))
            if record.subject.as_deref() == Some(OWNER_SUBJECT)
               && record.scope.contains(SCOPE)
               && record.resource.len() == 1 && record.resource[0] == self.resource)
    }
    pub async fn handle<F>(
        &self,
        request: Request<Body>,
        subject: Option<String>,
        approval: F,
    ) -> Response<Body>
    where
        F: Fn(&ApprovalRequest<'_>) -> ApprovalDecision + Send + Sync + 'static,
    {
        let (mut parts, body) = request.into_parts();
        let path = parts.uri.path();
        match (&parts.method, path) {
            (&Method::GET, "/.well-known/oauth-authorization-server") => return self.metadata(),
            (
                &Method::GET,
                "/.well-known/oauth-protected-resource"
                | "/.well-known/oauth-protected-resource/mcp",
            ) => return self.protected_resource(),
            (&Method::GET, "/oauth/authorize") => {
                // Require explicit resource, exact registered redirect URI, and S256.
                // The library still validates every OAuth parameter and PKCE challenge.
                let q: Vec<(String, String)> =
                    url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
                        .into_owned()
                        .collect();
                let one = |name: &str| {
                    let mut values = q.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str());
                    let first = values.next()?;
                    if values.next().is_some() {
                        None
                    } else {
                        Some(first)
                    }
                };
                if one("resource") != Some(self.resource.as_str()) {
                    return problem(StatusCode::BAD_REQUEST, "invalid_target");
                }
                if one("code_challenge_method") != Some("S256") || one("code_challenge").is_none() {
                    return problem(StatusCode::BAD_REQUEST, "invalid_request");
                }
                let (Some(id), Some(redirect)) = (one("client_id"), one("redirect_uri")) else {
                    return problem(StatusCode::BAD_REQUEST, "invalid_request");
                };
                if id.starts_with("https://") {
                    if subject.as_deref() != Some(OWNER_SUBJECT)
                        || chatgpt_client::callback(id).as_deref() != Some(redirect)
                    {
                        return problem(StatusCode::BAD_REQUEST, "invalid_client");
                    }
                    let registered = if id == chatgpt_client::DEFAULT_CLIENT_ID {
                        chatgpt_client::register_default_client(self.server.store(), redirect)
                    } else {
                        self.chatgpt
                            .ensure_client(self.server.store(), id, Some(redirect))
                            .await
                            .map(|_| ())
                    };
                    if registered.is_err() {
                        return client_verification_failed(StatusCode::BAD_REQUEST);
                    }
                }
                let registered = self.server.store().get_client(&ClientId::new(id)).await;
                if !matches!(registered, Ok(Some(client)) if client.redirect_uris.iter().any(|uri| uri == redirect))
                {
                    return problem(StatusCode::BAD_REQUEST, "invalid_request");
                }
            }
            (&Method::POST, "/oauth/register" | "/oauth/token" | "/oauth/revoke") => {}
            _ => return problem(StatusCode::NOT_FOUND, "not_found"),
        }
        let bytes = match to_bytes(body, MAX_OAUTH_BODY).await {
            Ok(b) => b,
            Err(_) => return problem(StatusCode::PAYLOAD_TOO_LARGE, "invalid_request"),
        };
        let mut public_cimd = None;
        let body = if path == "/oauth/register" {
            let mut value: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(_) => return problem(StatusCode::BAD_REQUEST, "invalid_client_metadata"),
            };
            let Some(obj) = value.as_object_mut() else {
                return problem(StatusCode::BAD_REQUEST, "invalid_client_metadata");
            };
            // Real ChatGPT DCR omits scope; only fill the fixed minimal scope.
            if obj.get("scope").is_none()
                || obj
                    .get("scope")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim().is_empty())
            {
                obj.insert("scope".into(), json!(SCOPE));
            }
            parts.headers.remove(header::CONTENT_LENGTH);
            Body::from(serde_json::to_vec(&value).expect("serializable JSON"))
        } else if path == "/oauth/token" {
            let q: Vec<_> = url::form_urlencoded::parse(&bytes).collect();
            let grants: Vec<_> = q.iter().filter(|(k, _)| k == "grant_type").collect();
            if grants.len() != 1
                || !matches!(grants[0].1.as_ref(), "authorization_code" | "refresh_token")
            {
                return problem(StatusCode::BAD_REQUEST, "unsupported_grant_type");
            }
            let client = q
                .iter()
                .find(|(k, _)| k == "client_id")
                .map(|(_, v)| v.to_string())
                .or_else(|| {
                    q.iter()
                        .find(|(k, _)| k == "client_assertion")
                        .and_then(|(_, v)| oauth_as::client_assertion::unverified_subject(v))
                });
            if let Some(id) = client.filter(|id| id.starts_with("https://")) {
                if !matches!(
                    self.server.store().get_client(&ClientId::new(&id)).await,
                    Ok(Some(_))
                ) {
                    return problem(StatusCode::UNAUTHORIZED, "invalid_client");
                }
                // Select before verification. Never retry a failed assertion as public.
                let public_request = !parts.headers.contains_key(header::AUTHORIZATION)
                    && q.iter().filter(|(k, _)| k == "client_id").count() == 1
                    && !q.iter().any(|(k, _)| {
                        matches!(
                            k.as_ref(),
                            "client_assertion" | "client_assertion_type" | "client_secret"
                        )
                    });
                // The built-in default public client uses exact callback + S256
                // for new codes. Previously verified public refresh tokens also
                // work offline. Signed exchanges are never treated as public.
                let allow_public = if public_request
                    && (id == chatgpt_client::DEFAULT_CLIENT_ID || grants[0].1 == "refresh_token")
                    && self
                        .server
                        .store()
                        .cimd_public_refresh(&id)
                        .unwrap_or(false)
                {
                    true
                } else {
                    let Ok(allow_public) = self
                        .chatgpt
                        .ensure_client(self.server.store(), &id, None)
                        .await
                    else {
                        return client_verification_failed(StatusCode::UNAUTHORIZED);
                    };
                    allow_public
                };
                if allow_public && public_request {
                    public_cimd = Some(id);
                }
            }
            Body::from(bytes)
        } else {
            Body::from(bytes)
        };
        let service = match ServiceBuilder::new(self.server.clone())
            .with_subject_resolver(move |_| subject.clone())
            .with_approval_resolver(approval)
            .build()
        {
            Ok(s) => s,
            Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
        };
        let request = service.handle(Request::from_parts(parts, body));
        let response = match public_cimd {
            Some(id) => crate::oauth_storage::with_public_cimd(id, request).await,
            None => request.await,
        };
        response.map(|b| Body::from(b.into_bytes()))
    }
}
pub fn json_response(status: StatusCode, value: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(value.to_string()))
        .expect("valid response")
}
fn client_verification_failed(status: StatusCode) -> Response<Body> {
    json_response(
        status,
        json!({
            "error": "invalid_client",
            "error_description": "Airlock could not verify or register the client; check local OAuth storage and HTTPS access to chatgpt.com."
        }),
    )
}
pub fn problem(status: StatusCode, error: &str) -> Response<Body> {
    json_response(status, json!({"error":error}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::OAuthDb;
    use axum::http::header::LOCATION;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    async fn json_body(resp: Response<Body>) -> Value {
        serde_json::from_slice(&to_bytes(resp.into_body(), MAX_OAUTH_BODY).await.unwrap()).unwrap()
    }
    fn req(method: &str, uri: &str, content_type: &str, body: String) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap()
    }
    #[tokio::test]
    async fn protocol_round_trip_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oauth.sqlite");
        let create = || {
            EmbeddedOAuth::new(
                "https://airlock.example",
                SqliteOAuthStore::new(OAuthDb::open(&path).unwrap()).unwrap(),
            )
            .unwrap()
        };
        let oauth = create();
        let registration = oauth.handle(req("POST","/oauth/register","application/json",json!({
            "redirect_uris":["https://client.example/callback"],
            "token_endpoint_auth_method":"none", "grant_types":["authorization_code","refresh_token"],
            "response_types":["code"],"client_name":"Probe"
        }).to_string()),None,|_| ApprovalDecision::Deny).await;
        assert_eq!(registration.status(), 201);
        let client = json_body(registration).await;
        let id = client["client_id"].as_str().unwrap();
        let verifier = "x".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let uri = format!("/oauth/authorize?response_type=code&client_id={id}&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&code_challenge_method=S256&code_challenge={challenge}&scope=mcp%3Atools&resource=https%3A%2F%2Fairlock.example%2Fmcp&state=test");
        let resp = oauth
            .handle(
                req("GET", &uri, "text/plain", String::new()),
                Some(OWNER_SUBJECT.into()),
                |_| ApprovalDecision::ApproveAndRemember,
            )
            .await;
        assert!(resp.status().is_redirection(), "{}", resp.status());
        let callback = url::Url::parse(resp.headers()[LOCATION].to_str().unwrap()).unwrap();
        let code = callback
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", id)
            .append_pair("code", &code)
            .append_pair("redirect_uri", "https://client.example/callback")
            .append_pair("code_verifier", &verifier)
            .append_pair("resource", &oauth.resource)
            .finish();
        let token_resp = oauth
            .handle(
                req(
                    "POST",
                    "/oauth/token",
                    "application/x-www-form-urlencoded",
                    form.clone(),
                ),
                None,
                |_| ApprovalDecision::Deny,
            )
            .await;
        assert_eq!(token_resp.status(), 200);
        let token_json = json_body(token_resp).await;
        let access = token_json["access_token"].as_str().unwrap();
        let refresh = token_json["refresh_token"].as_str().unwrap();
        assert_eq!(token_json["expires_in"], 30 * 24 * 60 * 60);
        assert!(oauth.authenticated(access).await);
        let store = oauth.server.store();
        let record = store.get_refresh_token(refresh).await.unwrap().unwrap();
        assert_eq!(record.expires_at, None);
        assert!(store.authorized_clients().unwrap()[0].refresh_permanent);
        // Simulate pre-upgrade finite, expired and spent grants in the
        // isolated test database. Only the live grant is promoted.
        let mut finite = (*record).clone();
        let now = std::time::SystemTime::now();
        finite.expires_at = Some(now + Duration::from_secs(60));
        store.put_refresh_token(finite.clone()).await.unwrap();
        let mut expired = finite.clone();
        expired.refresh_token = "expired-fixture".into();
        expired.expires_at = Some(now - Duration::from_secs(60));
        store.put_refresh_token(expired.clone()).await.unwrap();
        let mut spent = finite.clone();
        spent.refresh_token = "spent-fixture".into();
        spent.state = oauth_as::token::RefreshTokenState::Spent;
        store.put_refresh_token(spent.clone()).await.unwrap();
        assert!(!store.authorized_clients().unwrap()[0].refresh_permanent);
        assert_eq!(
            store
                .promote_active_refresh(OWNER_SUBJECT, "https://other.example/mcp")
                .unwrap(),
            0
        );
        drop(oauth);
        let oauth = create();
        assert!(
            oauth.authenticated(access).await,
            "must survive database reopen"
        );
        let store = oauth.server.store();
        assert_eq!(
            store
                .get_refresh_token(refresh)
                .await
                .unwrap()
                .unwrap()
                .expires_at,
            None
        );
        assert_eq!(
            *store
                .get_refresh_token("expired-fixture")
                .await
                .unwrap()
                .unwrap(),
            expired
        );
        assert_eq!(
            *store
                .get_refresh_token("spent-fixture")
                .await
                .unwrap()
                .unwrap(),
            spent
        );
        assert!(store.authorized_clients().unwrap()[0].refresh_permanent);
        assert_eq!(
            store
                .promote_active_refresh(OWNER_SUBJECT, &oauth.resource)
                .unwrap(),
            0
        );
        let refresh_form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "refresh_token"),
                ("client_id", id),
                ("refresh_token", refresh),
                ("resource", oauth.resource.as_str()),
            ])
            .finish();
        let refresh_resp = oauth
            .handle(
                req(
                    "POST",
                    "/oauth/token",
                    "application/x-www-form-urlencoded",
                    refresh_form.clone(),
                ),
                None,
                |_| ApprovalDecision::Deny,
            )
            .await;
        assert_eq!(refresh_resp.status(), 200);
        let refreshed = json_body(refresh_resp).await;
        assert_eq!(refreshed["expires_in"], 30 * 24 * 60 * 60);
        assert_ne!(refreshed["refresh_token"], refresh);
        assert_eq!(
            store
                .get_refresh_token(refreshed["refresh_token"].as_str().unwrap())
                .await
                .unwrap()
                .unwrap()
                .expires_at,
            None
        );
        let renewed_access = refreshed["access_token"].as_str().unwrap();
        assert!(oauth.authenticated(renewed_access).await);
        // A replay still revokes the whole family and both access tokens.
        let replay = oauth
            .handle(
                req(
                    "POST",
                    "/oauth/token",
                    "application/x-www-form-urlencoded",
                    refresh_form,
                ),
                None,
                |_| ApprovalDecision::Deny,
            )
            .await;
        assert_eq!(replay.status(), 400);
        assert!(!oauth.authenticated(renewed_access).await);
        let reuse = oauth
            .handle(
                req(
                    "POST",
                    "/oauth/token",
                    "application/x-www-form-urlencoded",
                    form,
                ),
                None,
                |_| ApprovalDecision::Deny,
            )
            .await;
        assert_eq!(reuse.status(), 400);
        assert!(
            !oauth.authenticated(access).await,
            "replayed code revokes issued access"
        );
        let consents = oauth
            .server
            .consents_for_subject(OWNER_SUBJECT)
            .await
            .unwrap();
        assert_eq!(consents.len(), 1);
        oauth
            .server
            .withdraw_consent(&consents[0].consent_id)
            .await
            .unwrap();
        assert!(!oauth.authenticated(access).await);
    }
}
