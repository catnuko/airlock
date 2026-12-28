//! Restricted CIMD profile. Only the two documented ChatGPT URL shapes can
//! trigger a fetch. Neither the callback nor a document can select a key host.
use super::*;
use anyhow::{ensure, Result};
use oauth_as::{AssertionKeys, Client, ClientAuth, GrantType, Jwk, JwsAlg};
use std::{io::Read, time::Instant};

const ROOT: &str = "https://chatgpt.com/oauth/";
pub(super) const DEFAULT_CLIENT_ID: &str = "https://chatgpt.com/oauth/client.json";
const DEFAULT_REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
const KEYS: &str = "https://chatgpt.com/oauth/jwks.json";

/// The default ChatGPT client document explicitly supports public ("none")
/// authentication in addition to private_key_jwt. Pin only its exact client ID
/// and callback as a built-in public registration, so a fresh installation
/// does not need outbound access to ChatGPT for the PKCE public flow.
/// Signed exchanges still require live, verified metadata and signing keys.
pub(super) fn register_default_client(store: &SqliteOAuthStore, redirect: &str) -> Result<()> {
    ensure!(redirect == DEFAULT_REDIRECT, "redirect URI mismatch");
    let scope = ScopeSet::parse(SCOPE)?;
    store.put_builtin_public_cimd(Client {
        client_id: ClientId::new(DEFAULT_CLIENT_ID),
        auth: ClientAuth::Public,
        grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        redirect_uris: vec![DEFAULT_REDIRECT.into()],
        allowed_scopes: scope.clone(),
        default_scopes: scope,
        name: Some("ChatGPT".into()),
        registration: None,
    })?;
    Ok(())
}

pub(super) fn callback(id: &str) -> Option<String> {
    let path = id.strip_prefix(ROOT)?;
    if path == "client.json" {
        return Some(DEFAULT_REDIRECT.into());
    }
    let tag = path.strip_suffix("/client.json")?;
    if !(1..=128).contains(&tag.len())
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(format!("https://chatgpt.com/connector/oauth/{tag}"))
}

fn fetch(agent: &ureq::Agent, url: &str) -> Result<Value> {
    let res = agent.get(url).set("Accept", "application/json").call()?;
    ensure!(res.status() == 200);
    let mut body = Vec::new();
    res.into_reader().take(65537).read_to_end(&mut body)?;
    ensure!(body.len() <= 65536);
    Ok(serde_json::from_slice(&body)?)
}
fn parse(id: &str, doc: Value, jwks: Value) -> Result<Client> {
    let redirect = callback(id).ok_or_else(|| anyhow::anyhow!("unknown client"))?;
    ensure!(doc["client_id"] == id && doc["redirect_uris"] == json!([redirect]));
    ensure!(
        doc["token_endpoint_auth_method"] == "private_key_jwt"
            && doc["token_endpoint_auth_signing_alg"] == "RS256"
            && doc["jwks_uri"] == KEYS
    );
    ensure!(
        doc["grant_types"].as_array().is_some_and(
            |g| g.contains(&json!("authorization_code")) && g.contains(&json!("refresh_token"))
        ) && doc["response_types"] == json!(["code"])
    );
    let mut keys = Vec::new();
    for k in jwks["keys"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing keys"))?
    {
        if k["kty"] == "RSA"
            && k["alg"] == "RS256"
            && (k["use"].is_null() || k["use"] == "sig")
            && k["kid"].as_str().is_some_and(|v| !v.is_empty())
        {
            keys.push(serde_json::from_value::<Jwk>(k.clone())?);
        }
    }
    ensure!(!keys.is_empty());
    Ok(Client {
        client_id: ClientId::new(id),
        auth: ClientAuth::ConfidentialAssertion {
            keys: AssertionKeys::PublicKeys {
                alg: JwsAlg::Rs256,
                keys,
            },
        },
        grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        redirect_uris: vec![redirect],
        allowed_scopes: ScopeSet::parse(SCOPE)?,
        default_scopes: ScopeSet::parse(SCOPE)?,
        name: Some("ChatGPT".into()),
        registration: None,
    })
}

fn supports_public(doc: &Value) -> bool {
    doc["token_endpoint_auth_methods_supported"]
        .as_array()
        .is_some_and(|methods| {
            methods.contains(&json!("none")) && methods.contains(&json!("private_key_jwt"))
        })
}

#[derive(Default)]
pub(super) struct Cache(tokio::sync::Mutex<std::collections::HashMap<String, (Instant, bool)>>);
impl Cache {
    pub(super) async fn ensure_client(
        &self,
        store: &SqliteOAuthStore,
        id: &str,
        redirect: Option<&str>,
    ) -> Result<bool> {
        let expected = callback(id).ok_or_else(|| anyhow::anyhow!("unsupported client"))?;
        ensure!(redirect.is_none() || redirect == Some(expected.as_str()));
        let mut seen = self.0.lock().await;
        seen.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(300));
        if let Some((_, public)) = seen.get(id) {
            return Ok(*public);
        }
        let url = id.to_owned();
        let (client, public) = tokio::task::spawn_blocking(move || -> Result<(Client, bool)> {
            let agent = ureq::AgentBuilder::new()
                .redirects(0)
                .timeout(Duration::from_secs(8))
                .build();
            let doc = fetch(&agent, &url)?;
            let public = supports_public(&doc);
            Ok((parse(&url, doc, fetch(&agent, KEYS)?)?, public))
        })
        .await??;
        store.put_verified_cimd(client, public)?;
        seen.insert(id.to_owned(), (Instant::now(), public));
        Ok(public)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires public ChatGPT metadata network access"]
    async fn live_chatgpt_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            SqliteOAuthStore::new(crate::db::OAuthDb::open(&dir.path().join("test.db")).unwrap())
                .unwrap();
        let id = std::env::var("AIRLOCK_TEST_CLIENT").unwrap();
        let origin = std::env::var("AIRLOCK_TEST_ORIGIN")
            .unwrap_or_else(|_| "https://airlock.example".into());
        let oauth = EmbeddedOAuth::new(&origin, store).unwrap();
        assert!(oauth
            .chatgpt
            .ensure_client(oauth.server.store(), &id, None)
            .await
            .unwrap());
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use sha2::{Digest, Sha256};
        let verifier = "x".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let meta: Value = serde_json::from_slice(
            &to_bytes(oauth.metadata().into_body(), MAX_OAUTH_BODY)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(meta["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("private_key_jwt")));
        let redirect = callback(&id).unwrap();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", id.as_str()),
                ("redirect_uri", redirect.as_str()),
                ("scope", SCOPE),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("resource", oauth.resource.as_str()),
                ("state", "local-test"),
                ("ui_locales", "zh-CN"),
            ])
            .finish();
        let req = Request::builder()
            .uri(format!("/oauth/authorize?{query}"))
            .body(Body::empty())
            .unwrap();
        let resp = oauth
            .handle(req, Some(OWNER_SUBJECT.into()), |_| {
                ApprovalDecision::ApproveAndRemember
            })
            .await;
        assert!(resp.status().is_redirection(), "{}", resp.status());
        let url = url::Url::parse(resp.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        assert!(url.query_pairs().any(|(k, _)| k == "code"));
        assert!(url.as_str().starts_with(&format!("{redirect}?")));
        println!(
            "local authorize: {}, callback exact, code issued (not followed)",
            resp.status()
        );
        let code = url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", id.as_str()),
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", redirect.as_str()),
                ("code_verifier", verifier.as_str()),
                ("resource", oauth.resource.as_str()),
            ])
            .finish();
        let exchange = |body: String| {
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap()
        };
        let length = form.len();
        let resp = oauth
            .handle(exchange(form.clone()), None, |_| ApprovalDecision::Deny)
            .await;
        println!("public token: {length} bytes -> {}", resp.status());
        assert_eq!(resp.status(), 200);
        let result: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), MAX_OAUTH_BODY).await.unwrap())
                .unwrap();
        assert!(
            oauth
                .authenticated(result["access_token"].as_str().unwrap())
                .await
        );
        let refresh = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", id.as_str()),
                ("grant_type", "refresh_token"),
                ("refresh_token", result["refresh_token"].as_str().unwrap()),
                ("resource", oauth.resource.as_str()),
            ])
            .finish();
        let refreshed = oauth
            .handle(exchange(refresh), None, |_| ApprovalDecision::Deny)
            .await;
        println!("public refresh: {}", refreshed.status());
        assert_eq!(refreshed.status(), 200);
        assert!(!oauth
            .handle(exchange(form), None, |_| ApprovalDecision::Deny)
            .await
            .status()
            .is_success());
    }
    #[tokio::test]
    async fn default_client_fresh_install_offline_roundtrip() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oauth.db");
        let create = || {
            EmbeddedOAuth::new(
                "https://airlock.example",
                SqliteOAuthStore::new(crate::db::OAuthDb::open(&path).unwrap()).unwrap(),
            )
            .unwrap()
        };
        let oauth = create();
        assert!(oauth
            .server
            .store()
            .get_client(&ClientId::new(DEFAULT_CLIENT_ID))
            .await
            .unwrap()
            .is_none());
        let verifier = "v".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let authorize = |redirect: &str, method: &str| {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("response_type", "code"),
                    ("client_id", DEFAULT_CLIENT_ID),
                    ("redirect_uri", redirect),
                    ("scope", SCOPE),
                    ("code_challenge", challenge.as_str()),
                    ("code_challenge_method", method),
                    ("resource", "https://airlock.example/mcp"),
                    ("state", "fresh-install"),
                    ("ui_locales", "zh-CN"),
                ])
                .finish();
            Request::builder()
                .uri(format!("/oauth/authorize?{query}"))
                .body(Body::empty())
                .unwrap()
        };
        // Reject missing owner login, a lookalike callback and weaker PKCE
        // before creating any registration.
        for (redirect, method, subject) in [
            (DEFAULT_REDIRECT, "S256", None),
            (
                "https://chatgpt.com.evil.test/connector_platform_oauth_redirect",
                "S256",
                Some(OWNER_SUBJECT.into()),
            ),
            (DEFAULT_REDIRECT, "plain", Some(OWNER_SUBJECT.into())),
        ] {
            let res = oauth
                .handle(authorize(redirect, method), subject, |_| {
                    ApprovalDecision::ApproveAndRemember
                })
                .await;
            assert_eq!(res.status(), 400);
        }
        assert!(oauth
            .server
            .store()
            .get_client(&ClientId::new(DEFAULT_CLIENT_ID))
            .await
            .unwrap()
            .is_none());
        let issue = || async {
            let res = oauth
                .handle(
                    authorize(DEFAULT_REDIRECT, "S256"),
                    Some(OWNER_SUBJECT.into()),
                    |_| ApprovalDecision::ApproveAndRemember,
                )
                .await;
            assert!(res.status().is_redirection(), "{}", res.status());
            let callback =
                url::Url::parse(res.headers()[header::LOCATION].to_str().unwrap()).unwrap();
            assert_eq!(
                callback.origin().ascii_serialization(),
                "https://chatgpt.com"
            );
            assert_eq!(callback.path(), "/connector_platform_oauth_redirect");
            assert!(callback
                .query_pairs()
                .any(|(k, v)| k == "state" && v == "fresh-install"));
            callback
                .query_pairs()
                .find(|(k, _)| k == "code")
                .unwrap()
                .1
                .into_owned()
        };
        let token_request = |body: String| {
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap()
        };
        let exchange = |code: &str, proof: &str| {
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "authorization_code"),
                    ("client_id", DEFAULT_CLIENT_ID),
                    ("redirect_uri", DEFAULT_REDIRECT),
                    ("code", code),
                    ("code_verifier", proof),
                    ("resource", "https://airlock.example/mcp"),
                ])
                .finish()
        };
        let code = issue().await;
        let res = oauth
            .handle(
                token_request(exchange(&code, &"z".repeat(43))),
                None,
                |_| ApprovalDecision::Deny,
            )
            .await;
        assert!(!res.status().is_success());
        let code = issue().await;
        let form = exchange(&code, &verifier);
        let res = oauth
            .handle(token_request(form.clone()), None, |_| {
                ApprovalDecision::Deny
            })
            .await;
        assert_eq!(res.status(), 200);
        let tokens: Value =
            serde_json::from_slice(&to_bytes(res.into_body(), MAX_OAUTH_BODY).await.unwrap())
                .unwrap();
        assert!(
            oauth
                .authenticated(tokens["access_token"].as_str().unwrap())
                .await
        );
        // No network metadata cache was ever populated, even with a new client.
        assert!(oauth.chatgpt.0.lock().await.is_empty());
        assert!(matches!(
            oauth
                .server
                .store()
                .get_client(&ClientId::new(DEFAULT_CLIENT_ID))
                .await
                .unwrap()
                .unwrap()
                .auth,
            ClientAuth::Public
        ));
        drop(oauth);
        let oauth = create();
        let refresh = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "refresh_token"),
                ("client_id", DEFAULT_CLIENT_ID),
                ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                ("resource", "https://airlock.example/mcp"),
            ])
            .finish();
        let res = oauth
            .handle(token_request(refresh), None, |_| ApprovalDecision::Deny)
            .await;
        assert_eq!(res.status(), 200);
        assert!(oauth.chatgpt.0.lock().await.is_empty());
        // A replay is rejected (and deliberately revokes the token family).
        let replay = oauth
            .handle(token_request(form), None, |_| ApprovalDecision::Deny)
            .await;
        assert!(!replay.status().is_success());
    }

    #[test]
    fn public_requires_explicit_metadata() {
        assert!(!supports_public(
            &json!({"token_endpoint_auth_method":"private_key_jwt"})
        ));
        assert!(!supports_public(
            &json!({"token_endpoint_auth_methods_supported":["private_key_jwt"]})
        ));
        assert!(supports_public(
            &json!({"token_endpoint_auth_methods_supported":["private_key_jwt","none"]})
        ));
    }
    #[test]
    fn strict_chatgpt_origins() {
        for i in [
            "https://chatgpt.com.evil.test/oauth/a/client.json",
            "https://chatgpt.com/oauth/../client.json",
            "https://chatgpt.com/oauth/a/client.json?x",
            "https://chatgpt.com/oauth/x%2Fy/client.json",
        ] {
            assert!(callback(i).is_none());
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn signed_chatgpt_roundtrip() {
    signed_roundtrip("https://chatgpt.com/oauth/demo123/client.json").await;
}

#[cfg(test)]
#[tokio::test]
async fn signed_default_chatgpt_roundtrip() {
    signed_roundtrip(DEFAULT_CLIENT_ID).await;
}

#[cfg(test)]
async fn signed_roundtrip(id: &str) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as b64, Engine};
    use oauth_as::{JwsSignature, JwsSigner};
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let store =
        SqliteOAuthStore::new(crate::db::OAuthDb::open(&dir.path().join("test.db")).unwrap())
            .unwrap();
    let oauth = EmbeddedOAuth::new("https://airlock.example", store).unwrap();
    let redirect = callback(id).unwrap();
    let signer = oauth_as::RsaSigner::generate("test", 2048, &mut rand::rngs::OsRng).unwrap();
    let mut key = json!(signer.public_jwk());
    key["alg"] = json!("RS256");
    let doc = json!({"client_id":id,"redirect_uris":[redirect],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"RS256","jwks_uri":KEYS,"grant_types":["authorization_code","refresh_token"],"response_types":["code"]});
    let client = parse(id, doc, json!({"keys":[key]})).unwrap();
    oauth
        .server
        .store()
        .put_verified_cimd(client, true)
        .unwrap();
    oauth
        .chatgpt
        .0
        .lock()
        .await
        .insert(id.into(), (Instant::now(), true));
    let verifier = "y".repeat(43);
    let challenge = b64.encode(Sha256::digest(verifier.as_bytes()));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", id),
            ("redirect_uri", redirect.as_str()),
            ("scope", SCOPE),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("resource", oauth.resource.as_str()),
            ("state", "demo"),
            ("ui_locales", "zh-CN"),
        ])
        .finish();
    let req = |q: &str| {
        Request::builder()
            .uri(format!("/oauth/authorize?{q}"))
            .body(Body::empty())
            .unwrap()
    };
    let bad = oauth
        .handle(
            req(&query.replace("connector", "other")),
            Some(OWNER_SUBJECT.into()),
            |_| ApprovalDecision::ApproveAndRemember,
        )
        .await;
    assert_eq!(bad.status(), 400);
    let resp = oauth
        .handle(req(&query), Some(OWNER_SUBJECT.into()), |_| {
            ApprovalDecision::ApproveAndRemember
        })
        .await;
    let location = resp
        .headers()
        .get(header::LOCATION)
        .expect("callback")
        .to_str()
        .unwrap();
    let url = url::Url::parse(location).unwrap();
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .expect("authorization code")
        .1
        .into_owned();
    // Use independent codes so rejection of a bad verifier cannot affect
    // the signed assertion test or the successful public exchange.
    for valid in [false, true] {
        let auth = oauth
            .handle(req(&query), Some(OWNER_SUBJECT.into()), |_| {
                ApprovalDecision::ApproveAndRemember
            })
            .await;
        let callback = url::Url::parse(auth.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let fresh = callback
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let proof = if valid {
            verifier.clone()
        } else {
            "z".repeat(43)
        };
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", id),
                ("grant_type", "authorization_code"),
                ("code", fresh.as_str()),
                ("redirect_uri", redirect.as_str()),
                ("code_verifier", proof.as_str()),
                ("resource", oauth.resource.as_str()),
            ])
            .finish();
        let request = || {
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form.clone()))
                .unwrap()
        };
        let response = oauth
            .handle(request(), None, |_| ApprovalDecision::Deny)
            .await;
        assert_eq!(response.status().is_success(), valid);
        assert!(matches!(
            oauth
                .server
                .store()
                .get_client(&ClientId::new(id))
                .await
                .unwrap()
                .unwrap()
                .auth,
            ClientAuth::ConfidentialAssertion { .. }
        ));
        if valid {
            assert!(!oauth
                .handle(request(), None, |_| ApprovalDecision::Deny)
                .await
                .status()
                .is_success());
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let input=format!("{}.{}",b64.encode(json!({"alg":"RS256","kid":"test","typ":"JWT"}).to_string()),b64.encode(json!({"iss":id,"sub":id,"aud":"https://airlock.example/oauth/token","iat":now,"exp":now+120,"jti":"demo-unique-assertion"}).to_string()));
    let JwsSignature::Rs256(sig) = signer.sign(input.as_bytes()).await.unwrap() else {
        panic!()
    };
    let jwt = format!("{input}.{}", b64.encode(sig));
    let exchange = |assertion: &str| {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "authorization_code"),
                ("client_id", id),
                ("redirect_uri", redirect.as_str()),
                ("code", code.as_str()),
                ("code_verifier", verifier.as_str()),
                ("resource", oauth.resource.as_str()),
                ("client_assertion_type", oauth_as::CLIENT_ASSERTION_TYPE),
                ("client_assertion", assertion),
            ])
            .finish();
        Request::builder()
            .method("POST")
            .uri("/oauth/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap()
    };
    let bad = oauth
        .handle(exchange("invalid"), None, |_| ApprovalDecision::Deny)
        .await;
    assert!(!bad.status().is_success());
    let resp = oauth
        .handle(exchange(&jwt), None, |_| ApprovalDecision::Deny)
        .await;
    let status = resp.status();
    let data: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), MAX_OAUTH_BODY).await.unwrap()).unwrap();
    assert_eq!(
        status, 200,
        "{:?} {:?}",
        data["error"], data["error_description"]
    );
    assert!(
        oauth
            .authenticated(data["access_token"].as_str().unwrap())
            .await
    );
    let replay = oauth
        .handle(exchange(&jwt), None, |_| ApprovalDecision::Deny)
        .await;
    let error: Value =
        serde_json::from_slice(&to_bytes(replay.into_body(), MAX_OAUTH_BODY).await.unwrap())
            .unwrap();
    assert_eq!(error["error"], "invalid_client");
    // Restart with an empty in-memory cache. The deliberately fictitious
    // CIMD ID cannot be resolved, yet a verified public refresh can succeed.
    let oauth = EmbeddedOAuth::new(
        "https://airlock.example",
        SqliteOAuthStore::new(crate::db::OAuthDb::open(&dir.path().join("test.db")).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert!(oauth.chatgpt.0.lock().await.is_empty());
    assert!(oauth.server.store().cimd_public_refresh(id).unwrap());
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "refresh_token"),
            ("client_id", id),
            ("refresh_token", data["refresh_token"].as_str().unwrap()),
            ("resource", oauth.resource.as_str()),
        ])
        .finish();
    let response = oauth
        .handle(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
            None,
            |_| ApprovalDecision::Deny,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert!(
        oauth.chatgpt.0.lock().await.is_empty(),
        "refresh must not fetch CIMD metadata"
    );
    let renewed: Value = serde_json::from_slice(
        &to_bytes(response.into_body(), MAX_OAUTH_BODY)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(renewed["expires_in"], 30 * 24 * 60 * 60);
    let consents = oauth
        .server
        .consents_for_subject(OWNER_SUBJECT)
        .await
        .unwrap();
    oauth
        .server
        .withdraw_consent(&consents[0].consent_id)
        .await
        .unwrap();
    assert!(
        !oauth
            .authenticated(renewed["access_token"].as_str().unwrap())
            .await
    );
    assert!(oauth
        .server
        .store()
        .get_refresh_token(renewed["refresh_token"].as_str().unwrap())
        .await
        .unwrap()
        .is_none());
}
