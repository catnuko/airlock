//! Remote OAuth browser entry points. Only mounted on the fixed HTTPS issuer.
use crate::{
    embedded_oauth::{problem, EmbeddedOAuth, MAX_OAUTH_BODY, OWNER_SUBJECT},
    owner_auth::{nonce, LoginFailure, OwnerAuth, Session},
};
use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, Method, Request, Response, StatusCode, Uri},
};
use oauth_as::{
    consent::RequestedDetails,
    http::{ApprovalDecision, Body as OAuthBody, Bytes},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const SESSION_COOKIE: &str = "__Host-airlock-session";
const LOGIN_COOKIE: &str = "__Host-airlock-login";
pub struct OwnerWeb {
    pub oauth: EmbeddedOAuth,
    pub auth: OwnerAuth,
    limits: Mutex<HashMap<String, (Instant, u32)>>,
    login_slots: Arc<tokio::sync::Semaphore>,
    last_sweep: Mutex<Option<Instant>>,
}
impl OwnerWeb {
    pub fn new(oauth: EmbeddedOAuth, auth: OwnerAuth) -> Self {
        Self {
            oauth,
            auth,
            limits: Mutex::new(HashMap::new()),
            login_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            last_sweep: Mutex::new(None),
        }
    }
    fn limit(&self, ip: &str, path: &str) -> bool {
        let now = Instant::now();
        let mut map = self.limits.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        if map.len() >= 4096 {
            return false;
        }
        let key = format!("{ip}:{path}");
        let row = map.entry(key).or_insert((now, 0));
        row.1 += 1;
        row.1 <= 60
    }
    fn session(&self, headers: &HeaderMap) -> Option<Session> {
        self.auth
            .session(&self.oauth.issuer, &cookie(headers, SESSION_COOKIE)?)
    }
    pub async fn route(self: &Arc<Self>, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path();
        let ip = req
            .headers()
            .get("cf-connecting-ip")
            .and_then(|s| s.to_str().ok())
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".into());
        if path.starts_with("/oauth/") && !self.limit(&ip, path) {
            return problem(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        }
        let sweep = {
            let mut last = self.last_sweep.lock().unwrap_or_else(|e| e.into_inner());
            if last.map_or(true, |at| at.elapsed() >= Duration::from_secs(60)) {
                *last = Some(Instant::now());
                true
            } else {
                false
            }
        };
        if sweep {
            use oauth_as::Storage;
            let _ = self
                .oauth
                .server
                .store()
                .sweep_expired(std::time::SystemTime::now())
                .await;
        }
        match (req.method(), path) {
            (&Method::GET, "/oauth/login") => self.login_get(req),
            (&Method::POST, "/oauth/login") => self.login_post(req, ip).await,
            (&Method::GET, "/oauth/authorize") => self.authorize(req).await,
            (&Method::POST, "/oauth/decision") => self.decision(req).await,
            (&Method::POST, "/oauth/authorize") => {
                problem(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
            }
            _ => {
                self.oauth
                    .handle(req, None, |_| ApprovalDecision::Deny)
                    .await
            }
        }
    }
    fn login_get(&self, req: Request<Body>) -> Response<Body> {
        let Some(next) = req
            .uri()
            .query()
            .and_then(|q| parse_form(q.as_bytes()))
            .and_then(|mut f| f.remove("next"))
            .filter(|v| valid_next(v))
        else {
            return problem(StatusCode::BAD_REQUEST, "invalid_request");
        };
        if self.session(req.headers()).is_some() {
            return redirect(StatusCode::SEE_OTHER, &next);
        }
        let (signed, csrf) = self.auth.login_challenge(&self.oauth.issuer, &next);
        let mut response = login_page(
            &next,
            &csrf,
            "",
            StatusCode::OK,
            self.auth.status().map(|s| s.configured).unwrap_or(false),
        );
        set_cookie(&mut response, LOGIN_COOKIE, &signed, 600);
        response
    }
    async fn login_post(&self, req: Request<Body>, ip: String) -> Response<Body> {
        let signed = cookie(req.headers(), LOGIN_COOKIE).unwrap_or_default();
        let ua = req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|u| u.to_str().ok())
            .unwrap_or("")
            .to_string();
        let Some(form) = form_request(req).await else {
            return problem(StatusCode::BAD_REQUEST, "invalid_request");
        };
        let next = get(&form, "next");
        let csrf = get(&form, "csrf");
        if !valid_next(next)
            || !self
                .auth
                .check_login_challenge(&self.oauth.issuer, &signed, next, csrf)
        {
            return html(
                StatusCode::BAD_REQUEST,
                "登录事务已经失效。请从 ChatGPT 重新发起授权。",
                "",
                None,
            );
        }
        let (name, password, totp) = (
            get(&form, "username").to_string(),
            get(&form, "password").to_string(),
            get(&form, "totp").to_string(),
        );
        let permit = match self.login_slots.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                return login_page(
                    next,
                    csrf,
                    "登录服务繁忙，请稍后重试。",
                    StatusCode::TOO_MANY_REQUESTS,
                    true,
                )
            }
        };
        let auth = self.auth.clone();
        let issuer = self.oauth.issuer.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            auth.login(&issuer, &ip, &name, &password, &totp, &ua)
        })
        .await;
        match result {
            Ok(Ok((signed, _))) => {
                let mut result = redirect(StatusCode::SEE_OTHER, next);
                set_cookie(&mut result, SESSION_COOKIE, &signed, 8 * 60 * 60);
                set_cookie(&mut result, LOGIN_COOKIE, "", 0);
                result
            }
            Ok(Err(LoginFailure::Locked)) => {
                let mut result = login_page(
                    next,
                    csrf,
                    "登录失败或尝试次数过多，请五分钟后再试。",
                    StatusCode::TOO_MANY_REQUESTS,
                    true,
                );
                result
                    .headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("300"));
                result
            }
            Ok(Err(LoginFailure::Invalid)) => login_page(
                next,
                csrf,
                "登录失败或尝试次数过多，请检查凭证后重试。",
                StatusCode::UNAUTHORIZED,
                true,
            ),
            _ => login_page(
                next,
                csrf,
                "登录暂时不可用。请检查 Airlock 桌面端设置。",
                StatusCode::SERVICE_UNAVAILABLE,
                false,
            ),
        }
    }
    async fn authorize(&self, req: Request<Body>) -> Response<Body> {
        let uri = req.uri().to_string();
        if !valid_next(&uri) {
            return problem(StatusCode::BAD_REQUEST, "invalid_request");
        }
        let Some(session) = self.session(req.headers()) else {
            let next = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("next", &uri)
                .finish();
            return redirect(StatusCode::FOUND, &format!("/oauth/login?{next}"));
        };
        use oauth_as::Storage;
        let client_label = if let Some(id) = req.uri().query().and_then(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .find(|(k, _)| k == "client_id")
                .map(|(_, v)| v.into_owned())
        }) {
            match self
                .oauth
                .server
                .store()
                .get_client(&oauth_as::ClientId::new(id.as_str()))
                .await
            {
                Ok(Some(client)) => client.name.as_ref().cloned().unwrap_or(id),
                _ => id,
            }
        } else {
            "MCP Client".into()
        };
        let auth = self.auth.clone();
        self.oauth
            .handle(req, Some(OWNER_SUBJECT.into()), move |r| {
                if r.remembered
                    .is_some_and(|c| c.covers(r.scope, r.resource, RequestedDetails::none()))
                    && auth.approved_this_session(&session, r.client_id.as_str())
                {
                    return ApprovalDecision::Approve;
                }
                let id = match auth.create_transaction(&session, &r.uri.to_string()) {
                    Ok(id) => id,
                    Err(_) => {
                        return ApprovalDecision::Respond(Box::new(
                            Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(OAuthBody::from(Bytes::from_static(
                                    b"Authorization transaction unavailable",
                                )))
                                .unwrap(),
                        ))
                    }
                };
                let response = consent_page(
                    &id,
                    &session.csrf,
                    &client_label,
                    r.client_id.as_str(),
                    r.redirect_uri,
                );
                let (parts, _) = response.into_parts();
                let content = consent_content(
                    &id,
                    &session.csrf,
                    &client_label,
                    r.client_id.as_str(),
                    r.redirect_uri,
                );
                ApprovalDecision::Respond(Box::new(Response::from_parts(
                    parts,
                    OAuthBody::from(Bytes::from(page("授权连接", &content, ""))),
                )))
            })
            .await
    }
    async fn decision(&self, req: Request<Body>) -> Response<Body> {
        let Some(session) = self.session(req.headers()) else {
            return html(
                StatusCode::UNAUTHORIZED,
                "登录已失效，请重新发起授权。",
                "",
                None,
            );
        };
        let Some(form) = form_request(req).await else {
            return problem(StatusCode::BAD_REQUEST, "invalid_request");
        };
        let approve = match get(&form, "decision") {
            "approve" => true,
            "deny" => false,
            _ => return problem(StatusCode::BAD_REQUEST, "invalid_request"),
        };
        let uri = match self.auth.consume_transaction(
            &session,
            get(&form, "transaction"),
            get(&form, "csrf"),
        ) {
            Ok(Some(u)) if valid_next(&u) => u,
            _ => {
                return html(
                    StatusCode::BAD_REQUEST,
                    "授权事务已失效，请重新开始。",
                    "",
                    None,
                )
            }
        };
        let client = url::form_urlencoded::parse(
            uri.split_once('?').map(|(_, q)| q).unwrap_or("").as_bytes(),
        )
        .find(|(k, _)| k == "client_id")
        .map(|(_, v)| v.into_owned());
        let request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let response = self
            .oauth
            .handle(request, Some(OWNER_SUBJECT.into()), move |_| {
                if approve {
                    ApprovalDecision::ApproveAndRemember
                } else {
                    ApprovalDecision::Deny
                }
            })
            .await;
        if response.status().is_redirection() {
            // Browser CSP form-action must stay self-only. Navigate from a fresh
            // no-referrer document to the library-validated callback instead.
            if let Some(location) = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                if approve
                    && url::Url::parse(location)
                        .is_ok_and(|u| u.query_pairs().any(|(k, _)| k == "code"))
                {
                    if let Some(client) = client {
                        let _ = self.auth.remember_session_client(&session, &client);
                    }
                }
                return callback_page(location);
            }
        }
        response
    }
}
fn valid_next(next: &str) -> bool {
    next.len() <= 8192
        && (next == "/oauth/authorize" || next.starts_with("/oauth/authorize?"))
        && next.parse::<Uri>().is_ok_and(|u| {
            u.scheme().is_none() && u.authority().is_none() && u.path() == "/oauth/authorize"
        })
}
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .filter(|(n, _)| *n == name)
        .map(|(_, v)| v.to_string());
    let value = matches.next()?;
    if matches.next().is_some() {
        None
    } else {
        Some(value)
    }
}
fn set_cookie(resp: &mut Response<Body>, name: &str, value: &str, age: i64) {
    if let Ok(v) = header::HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}"
    )) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}
fn parse_form(raw: &[u8]) -> Option<HashMap<String, String>> {
    let mut map = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw) {
        if map.insert(k.into_owned(), v.into_owned()).is_some() {
            return None;
        }
    }
    Some(map)
}
async fn form_request(req: Request<Body>) -> Option<HashMap<String, String>> {
    if !req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|s| s.split(';').next() == Some("application/x-www-form-urlencoded"))
    {
        return None;
    }
    let body = to_bytes(req.into_body(), MAX_OAUTH_BODY).await.ok()?;
    parse_form(&body)
}
fn get<'a>(form: &'a HashMap<String, String>, key: &str) -> &'a str {
    form.get(key).map(String::as_str).unwrap_or("")
}
fn escape(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn page(title: &str, content: &str, script: &str) -> String {
    const CSS: &str = include_str!("owner_web.css");
    format!(
        r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark"><title>Airlock — {title}</title><style>{CSS}</style></head>
<body><div class="shell"><header class="brand"><span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><rect x="3.2" y="3.2" width="17.6" height="17.6" rx="5.2" stroke="currentColor" stroke-width="1.6"/><rect x="8.1" y="8.1" width="7.8" height="7.8" rx="2.1" fill="currentColor"/></svg></span><span class="brand-name">Airlock</span></header><main class="card" aria-labelledby="page-title"><h1 id="page-title">{title}</h1>{content}</main><footer class="foot"><span class="dot" aria-hidden="true"></span>由此 Airlock 主机管理的登录与授权</footer></div>{script}</body></html>"#,
        title = escape(title)
    )
}
fn html(
    status: StatusCode,
    title: &str,
    content: &str,
    script_nonce: Option<&str>,
) -> Response<Body> {
    let csp = match script_nonce {
        Some(n) => format!("default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{n}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
        None => "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'".into(),
    };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("Referrer-Policy", "no-referrer")
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "DENY")
        .header("Content-Security-Policy", csp)
        .body(Body::from(page(title, content, "")))
        .unwrap()
}

fn redirect(status: StatusCode, location: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .header("Referrer-Policy", "no-referrer")
        .body(Body::empty())
        .unwrap_or_else(|_| problem(StatusCode::BAD_REQUEST, "invalid_request"))
}
fn login_page(
    next: &str,
    csrf: &str,
    error: &str,
    status: StatusCode,
    configured: bool,
) -> Response<Body> {
    if !configured {
        let (title, detail) = if error.is_empty() {
            (
                "尚未设置远程账号",
                "请先在 Airlock 桌面应用中设置远程账号和密码，然后从客户端重新发起授权。",
            )
        } else {
            ("暂时无法登录", error)
        };
        return html(
            StatusCode::SERVICE_UNAVAILABLE,
            title,
            &format!(r#"<p class="info-text">{}</p>"#, escape(detail)),
            None,
        );
    }
    let warning = if error.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="notice error" role="alert">{}</div>"#,
            escape(error)
        )
    };
    let content = format!(
        r#"<p class="lead">使用在 Airlock 桌面端设置的账号登录，继续授权 MCP 客户端。</p>
{warning}
<form method="post" action="/oauth/login">
<input type="hidden" name="next" value="{next}"><input type="hidden" name="csrf" value="{csrf}">
<div class="field"><label for="username">账号</label><input id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required maxlength="64" placeholder="输入账号"></div>
<div class="field"><label for="password">密码</label><input id="password" name="password" autocomplete="current-password" type="password" required maxlength="1024" placeholder="输入密码"></div>
<div class="field"><label for="totp">两步验证码 <span class="field-note">启用后必填</span></label><input id="totp" name="totp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{{6}}" placeholder="6 位数字"></div>
<button type="submit">登录并继续 <span class="arrow" aria-hidden="true">→</span></button>
</form>"#,
        next = escape(next),
        csrf = escape(csrf),
    );
    html(status, "登录 Airlock", &content, None)
}
fn consent_content(id: &str, csrf: &str, client: &str, client_id: &str, redirect: &str) -> String {
    let origin = url::Url::parse(redirect)
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default();
    format!(
        r#"<p class="lead">此客户端正在请求连接你的 Airlock。请确认应用及回调来源。</p>
<div class="request"><span class="client-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4.5" width="18" height="15" rx="3"/><path d="m8 9 3 3-3 3m6 .1h3"/></svg></span><div><div class="client-name">{client}</div><span class="origin-label">回调来源</span><div class="origin">{origin}</div><span class="origin-label">客户端 ID</span><div class="client-id">{client_id}</div></div></div>
<div class="permission"><span class="permission-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3.5 5 6.1v5.7c0 4.2 2.9 7.4 7 8.7 4.1-1.3 7-4.5 7-8.7V6.1z"/><path d="m9.2 11.9 2 2 3.7-3.8"/></svg></span><div><strong>调用 Airlock MCP 工具</strong><p>使用已开放的工具与主机交互。</p></div></div>
<div class="notice warning"><strong>请仅授权你信任的客户端。</strong> MCP 工具可能允许在主机上执行命令。</div>
<form method="post" action="/oauth/decision"><input type="hidden" name="transaction" value="{id}"><input type="hidden" name="csrf" value="{csrf}"><div class="button-row"><button class="secondary" name="decision" value="deny">拒绝</button><button name="decision" value="approve">允许连接 <span class="arrow" aria-hidden="true">→</span></button></div></form>
<p class="consent-note">你可以随时在 Airlock 桌面端吊销此授权。</p>"#,
        client = escape(client),
        origin = escape(&origin),
        client_id = escape(client_id),
        id = escape(id),
        csrf = escape(csrf)
    )
}
fn consent_page(
    id: &str,
    csrf: &str,
    client: &str,
    client_id: &str,
    redirect: &str,
) -> Response<Body> {
    html(
        StatusCode::OK,
        "授权连接",
        &consent_content(id, csrf, client, client_id, redirect),
        None,
    )
}
fn callback_page(location: &str) -> Response<Body> {
    let n = nonce();
    let parsed = url::Url::parse(location).ok();
    let approved = parsed
        .as_ref()
        .is_some_and(|url| url.query_pairs().any(|(k, _)| k == "code"));
    let (title, message, color, mark) = if approved {
        (
            "授权完成",
            "即将返回客户端，你可以继续使用 Airlock。",
            "",
            r#"<path d="m5.5 12 4.2 4.2L18.5 7.4"/>"#,
        )
    } else {
        (
            "授权已结束",
            "即将返回客户端。如果需要，可从客户端重新发起授权。",
            " neutral",
            r#"<path d="M6 12h12m-5-5 5 5-5 5"/>"#,
        )
    };
    let content = format!(
        r#"<div class="result"><div class="result-icon{color}" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">{mark}</svg></div><p class="lead">{message}</p><a class="action" id="return-client" href="{location}">返回客户端 <span class="arrow" aria-hidden="true">→</span></a><p class="consent-note">如果没有自动跳转，请点击上面的按钮。</p></div>"#,
        location = escape(location)
    );
    let script = format!(
        r#"<script nonce="{}">location.replace(document.getElementById('return-client').href);</script>"#,
        n
    );
    let mut resp = html(StatusCode::OK, title, "", Some(&n));
    *resp.body_mut() = Body::from(page(title, &content, &script));
    resp
}

#[cfg(test)]
mod page_tests {
    use super::*;

    async fn body(response: Response<Body>) -> String {
        String::from_utf8(
            to_bytes(response.into_body(), MAX_OAUTH_BODY)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn owner_pages_preserve_forms_and_security_headers() {
        let login = login_page(
            "/oauth/authorize?state=a&b=1",
            "test<&csrf",
            "<invalid>",
            StatusCode::UNAUTHORIZED,
            true,
        );
        assert_eq!(login.status(), StatusCode::UNAUTHORIZED);
        let csp = login.headers()["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("form-action 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(!csp.contains("script-src"));
        assert_eq!(login.headers()["cache-control"], "no-store");
        assert_eq!(login.headers()["referrer-policy"], "no-referrer");
        let text = body(login).await;
        assert!(text.contains(r#"action="/oauth/login""#));
        assert!(text.contains(r#"name="csrf" value="test&lt;&amp;csrf""#));
        assert!(text.contains(r#"name="next" value="/oauth/authorize?state=a&amp;b=1""#));
        assert!(text.contains("&lt;invalid&gt;"));
        assert!(!text.contains("<invalid>"));
        assert!(!text.contains("<script"));
        assert!(!text.contains("http://"));

        let consent = body(consent_page(
            "test-id",
            "test-csrf",
            "<client>",
            "abc<&",
            "https://example.com/private/path?foo=bar",
        ))
        .await;
        assert!(consent.contains(r#"action="/oauth/decision""#));
        assert!(consent.contains(r#"name="decision" value="approve""#));
        assert!(consent.contains(r#"name="decision" value="deny""#));
        assert!(consent.contains("&lt;client&gt;"));
        assert!(consent.contains("abc&lt;&amp;"));
        assert!(consent.contains("https://example.com"));
        assert!(!consent.contains("/private/path"));
        assert!(!consent.contains("<script"));

        let unconfigured = login_page("/oauth/authorize", "csrf", "", StatusCode::OK, false);
        assert_eq!(unconfigured.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!body(unconfigured).await.contains("<form"));

        let callback = callback_page("https://example.com/callback?code=sample&state=preview");
        let policy = callback.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .to_string();
        let callback = body(callback).await;
        let nonce = regex::Regex::new(r#"<script nonce="([^"]+)""#)
            .unwrap()
            .captures(&callback)
            .unwrap()[1]
            .to_string();
        assert!(policy.contains(&format!("script-src 'nonce-{nonce}'")));
        assert!(policy.contains("form-action 'self'"));
        assert!(callback.contains("授权完成"));
        assert!(callback.contains(r#"id="return-client" href="https://example.com/callback?code=sample&amp;state=preview""#));
        let denied = body(callback_page(
            "https://example.com/callback?error=access_denied",
        ))
        .await;
        assert!(!denied.contains("授权完成"));
    }

    /// Export fake-data pages for visual QA; never uses the real owner DB.
    #[tokio::test]
    #[ignore = "visual QA fixture export, set AIRLOCK_AUTH_PREVIEW_DIR"]
    async fn export_owner_page_previews() {
        let dir = std::path::PathBuf::from(std::env::var("AIRLOCK_AUTH_PREVIEW_DIR").unwrap());
        std::fs::create_dir_all(&dir).unwrap();
        let login = body(login_page(
            "/oauth/authorize?state=demo",
            "fake-preview-csrf",
            "",
            StatusCode::OK,
            true,
        ))
        .await;
        let consent = body(consent_page(
            "fake-preview-id",
            "fake-preview-csrf",
            "ChatGPT",
            "demo-mcp-client-7d6b8ac4",
            "https://chatgpt.com/connector/callback",
        ))
        .await;
        let error = body(login_page(
            "/oauth/authorize",
            "fake-preview-csrf",
            "登录失败或尝试次数过多，请检查凭证后重试。",
            StatusCode::UNAUTHORIZED,
            true,
        ))
        .await;
        let callback = body(callback_page(
            "https://example.com/callback?code=demo&state=demo",
        ))
        .await;
        // The actual callback navigates immediately. Suppress the nonce script
        // only in the screenshot copy so the result state can be inspected.
        let callback = regex::Regex::new(r#"<script nonce="[^"]+">[^<]*</script>"#)
            .unwrap()
            .replace(&callback, "")
            .into_owned();
        for (name, text) in [
            ("login.html", login),
            ("consent.html", consent),
            ("error.html", error),
            ("callback.html", callback),
        ] {
            std::fs::write(dir.join(name), text).unwrap();
        }
    }
}
