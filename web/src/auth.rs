//! 可选的访问密码（`AIRHAND_WEB_PASSWORD`）。
//!
//! 未登录时显示登录页面，验证通过后设置 HttpOnly、SameSite=Strict 的 Cookie。
//! Cookie 的值由密码推导而来，所以服务重启后不用重新登录；改密码后旧的 Cookie 立即失效。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::http::{App, Conn};

const COOKIE_NAME: &str = "airhand_auth";

const LOGIN_HTML: &str = include_str!("assets/login.html");
const LOGIN_CSS: &str = include_str!("assets/login.css");
const LOGIN_JS: &str = include_str!("assets/login.js");

pub struct Auth {
    password: String,
    token: String,
}

impl Auth {
    pub fn new(password: String) -> Self {
        let token = hex(&Sha256::digest(
            [b"airhand-web-session\0".as_slice(), password.as_bytes()].concat(),
        ));
        Self { password, token }
    }

    /// 请求带着有效的 Cookie
    pub fn cookie_ok(&self, headers: &HeaderMap) -> bool {
        headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|kv| kv.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('='))
            .any(|v| same(v, &self.token))
    }

    /// `None`：没有提供密码；`Some(ok)`：提供了，是否正确
    pub fn basic(&self, headers: &HeaderMap) -> Option<bool> {
        let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
        let (scheme, encoded) = value.trim().split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .ok()?;
        let decoded = String::from_utf8_lossy(&decoded);
        // 用户名随意，只看密码
        let password = decoded.split_once(':').map_or("", |(_, p)| p);
        Some(self.verify_password(password))
    }

    pub fn verify_password(&self, password: &str) -> bool {
        same(password, &self.password)
    }

    pub fn set_cookie(&self, secure: bool) -> HeaderValue {
        let secure = if secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Strict{secure}",
            self.token
        ))
        .expect("valid cookie")
    }

    pub fn clear_cookie(secure: bool) -> HeaderValue {
        let secure = if secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{secure}"
        ))
        .expect("valid cookie")
    }
}

/// 中间件：检查登录状态与路由访问权限
pub async fn check(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let Some(auth) = &app.auth else {
        if req.uri().path() == "/login" || req.uri().path() == "/login/" {
            return Redirect::to("/").into_response();
        }
        return next.run(req).await;
    };

    let path = req.uri().path();

    // 已登录状态访问 /login 则直接跳回控制台
    if auth.cookie_ok(req.headers()) {
        if (path == "/login" || path == "/login/") && req.method() == axum::http::Method::GET {
            return Redirect::to("/").into_response();
        }
        return next.run(req).await;
    }

    // 兼容 Authorization: Basic 头（API / 脚本），成功时发放 Cookie，但不返回 WWW-Authenticate 头
    if let Some(true) = auth.basic(req.headers()) {
        let secure = req.extensions().get::<Conn>().is_some_and(|c| c.tls);
        let mut res = next.run(req).await;
        res.headers_mut()
            .append(SET_COOKIE, auth.set_cookie(secure));
        return res;
    }

    // 公开资源路径放行
    if is_public_path(path) {
        return next.run(req).await;
    }

    // WebSocket 与静态文件请求在未授权时返回 401（不带 Basic 提示）
    if path == "/ws" || path.starts_with("/assets/") {
        return unauthorized();
    }

    // 浏览器普通页面请求，重定向至登录页面
    if req.method() == axum::http::Method::GET {
        return Redirect::to("/login").into_response();
    }

    unauthorized()
}

pub async fn login_page(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if let Some(auth) = &app.auth {
        if auth.cookie_ok(&headers) {
            return Redirect::to("/").into_response();
        }
    } else {
        return Redirect::to("/").into_response();
    }

    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
        render_login_html(None, None),
    )
        .into_response()
}

pub async fn login_css() -> Response {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("text/css; charset=utf-8"))],
        LOGIN_CSS,
    )
        .into_response()
}

pub async fn login_js() -> Response {
    (
        StatusCode::OK,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        LOGIN_JS,
    )
        .into_response()
}

pub async fn login_submit(State(app): State<Arc<App>>, req: Request) -> Response {
    let Some(auth) = &app.auth else {
        return Redirect::to("/").into_response();
    };

    let secure = req.extensions().get::<Conn>().is_some_and(|c| c.tls);
    let accepts_json = req
        .headers()
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map_or(false, |v| v.contains("application/json"))
        || req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map_or(false, |v| v.contains("application/json"));

    let body = match axum::body::to_bytes(req.into_body(), 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };

    let (password, redirect) = parse_login_payload(&body);

    if auth.verify_password(&password) {
        let cookie = auth.set_cookie(secure);
        if accepts_json {
            (
                StatusCode::OK,
                [
                    (SET_COOKIE, cookie),
                    (CONTENT_TYPE, HeaderValue::from_static("application/json")),
                ],
                r#"{"ok":true}"#,
            )
                .into_response()
        } else {
            let target = safe_redirect(redirect.as_deref());
            (
                StatusCode::SEE_OTHER,
                [
                    (SET_COOKIE, cookie),
                    (
                        LOCATION,
                        HeaderValue::from_str(target).unwrap_or(HeaderValue::from_static("/")),
                    ),
                ],
                "",
            )
                .into_response()
        }
    } else {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if accepts_json {
            (
                StatusCode::UNAUTHORIZED,
                [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                r#"{"ok":false,"error":"incorrect password"}"#,
            )
                .into_response()
        } else {
            (
                StatusCode::UNAUTHORIZED,
                [(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
                render_login_html(Some("密码错误，请重新输入"), redirect.as_deref()),
            )
                .into_response()
        }
    }
}

pub async fn logout(req: Request) -> Response {
    let secure = req.extensions().get::<Conn>().is_some_and(|c| c.tls);
    let cookie = Auth::clear_cookie(secure);
    let accepts_json = req
        .headers()
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map_or(false, |v| v.contains("application/json"));

    if accepts_json {
        (
            StatusCode::OK,
            [
                (SET_COOKIE, cookie),
                (CONTENT_TYPE, HeaderValue::from_static("application/json")),
            ],
            r#"{"ok":true}"#,
        )
            .into_response()
    } else {
        (
            StatusCode::SEE_OTHER,
            [(SET_COOKIE, cookie), (LOCATION, HeaderValue::from_static("/login"))],
            "",
        )
            .into_response()
    }
}

fn is_public_path(path: &str) -> bool {
    matches!(
        path,
        "/login"
            | "/login/"
            | "/login.css"
            | "/login.js"
            | "/logout"
            | "/logout/"
            | "/icon.svg"
            | "/favicon.ico"
    )
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, "Airhand: unauthorized").into_response()
}

#[derive(serde::Deserialize)]
struct JsonPayload {
    password: Option<String>,
    redirect: Option<String>,
}

fn parse_login_payload(bytes: &[u8]) -> (String, Option<String>) {
    if let Ok(json) = serde_json::from_slice::<JsonPayload>(bytes) {
        if let Some(pwd) = json.password {
            return (pwd, json.redirect);
        }
    }
    let mut form = decode_form(bytes);
    let pwd = form.remove("password").unwrap_or_default();
    let redirect = form.remove("redirect");
    (pwd, redirect)
}

fn decode_form(bytes: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let s = String::from_utf8_lossy(bytes);
    for part in s.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(urldecode(k), urldecode(v));
        }
    }
    map
}

fn urldecode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let mut chars = input.bytes();
    while let Some(b) = chars.next() {
        if b == b'+' {
            bytes.push(b' ');
        } else if b == b'%' {
            let h1 = chars.next();
            let h2 = chars.next();
            if let (Some(h1), Some(h2)) = (h1, h2) {
                if let Ok(val) = u8::from_str_radix(std::str::from_utf8(&[h1, h2]).unwrap_or(""), 16) {
                    bytes.push(val);
                    continue;
                }
            }
            bytes.push(b'%');
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn safe_redirect(target: Option<&str>) -> &str {
    match target {
        Some(t) if t.starts_with('/') && !t.starts_with("//") && !t.starts_with("/\\") => t,
        _ => "/",
    }
}

fn render_login_html(error: Option<&str>, redirect: Option<&str>) -> String {
    let mut html = LOGIN_HTML.to_string();
    if let Some(err) = error {
        let escaped = html_escape(err);
        let error_html = format!(
            r#"<div id="error-box" class="error-box" role="alert"><svg class="error-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg><span id="error-msg">{escaped}</span></div>"#
        );
        html = html.replace(
            r#"<!-- ERROR_BOX_PLACEHOLDER -->
      <div id="error-box" class="error-box hidden" role="alert">
        <svg class="error-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="12" r="10"></circle>
          <line x1="12" y1="8" x2="12" y2="12"></line>
          <line x1="12" y1="16" x2="12.01" y2="16"></line>
        </svg>
        <span id="error-msg"></span>
      </div>"#,
            &error_html,
        );
    }
    if let Some(red) = redirect {
        let safe = safe_redirect(Some(red));
        let escaped = html_escape(safe);
        let redirect_html = format!(r#"<input type="hidden" name="redirect" value="{escaped}">"#);
        html = html.replace("<!-- REDIRECT_INPUT_PLACEHOLDER -->", &redirect_html);
    }
    html
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// 比较时间与内容无关（先各自取哈希，再逐字节比较）
fn same(a: &str, b: &str) -> bool {
    let (a, b) = (Sha256::digest(a.as_bytes()), Sha256::digest(b.as_bytes()));
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(axum::http::HeaderName, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(k.clone(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn basic_and_cookie() {
        let auth = Auth::new("s3cret:x".into());
        let basic = |user_pass: &str| {
            let enc = base64::engine::general_purpose::STANDARD.encode(user_pass);
            auth.basic(&headers(&[(AUTHORIZATION, &format!("Basic {enc}"))]))
        };
        assert_eq!(basic("anyone:s3cret:x"), Some(true));
        assert_eq!(basic(":s3cret:x"), Some(true));
        assert_eq!(basic("anyone:wrong"), Some(false));
        assert_eq!(basic("no-colon"), Some(false));
        assert_eq!(auth.basic(&headers(&[(AUTHORIZATION, "Bearer x")])), None);
        assert_eq!(auth.basic(&HeaderMap::new()), None);

        let cookie = auth.set_cookie(true);
        let cookie = cookie.to_str().unwrap();
        assert!(cookie.ends_with("; Secure"), "{cookie}");
        let pair = cookie.split(';').next().unwrap();
        assert!(auth.cookie_ok(&headers(&[(COOKIE, &format!("a=b; {pair}; c=d"))])));
        assert!(!auth.cookie_ok(&headers(&[(COOKIE, "airhand_auth=nope")])));
        assert!(!auth.cookie_ok(&HeaderMap::new()));
        // 换了密码，旧 Cookie 失效
        assert!(!Auth::new("other".into()).cookie_ok(&headers(&[(COOKIE, pair)])));

        let clear = Auth::clear_cookie(false);
        assert!(clear.to_str().unwrap().contains("Max-Age=0"));
    }

    #[test]
    fn password_verification() {
        let auth = Auth::new("my-password".into());
        assert!(auth.verify_password("my-password"));
        assert!(!auth.verify_password("wrong"));
        assert!(!auth.verify_password(""));
    }

    #[test]
    fn form_decoding() {
        let decoded = decode_form(b"password=hello+world%21&redirect=%2Fapp%3Fa%3D1");
        assert_eq!(decoded.get("password").unwrap(), "hello world!");
        assert_eq!(decoded.get("redirect").unwrap(), "/app?a=1");
    }

    #[test]
    fn safe_redirects() {
        assert_eq!(safe_redirect(Some("/dashboard")), "/dashboard");
        assert_eq!(safe_redirect(Some("//evil.com")), "/");
        assert_eq!(safe_redirect(Some("/\\evil.com")), "/");
        assert_eq!(safe_redirect(Some("https://evil.com")), "/");
        assert_eq!(safe_redirect(None), "/");
    }

    #[test]
    fn render_html() {
        let normal = render_login_html(None, None);
        assert!(normal.contains("Airhand"));
        assert!(normal.contains("class=\"error-box hidden\""));

        let with_err = render_login_html(Some("密码错误"), Some("/test"));
        assert!(with_err.contains("class=\"error-box\""));
        assert!(with_err.contains("密码错误"));
        assert!(with_err.contains("value=\"/test\""));
    }

    #[tokio::test]
    async fn router_auth_flow() {
        use tower::ServiceExt;
        use axum::body::Body;

        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("airhand-test-{time}"));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("index.html"), "<html><body>Airhand Console</body></html>").unwrap();

        let link = airhand_link::LinkConfig::new("127.0.0.1:4433", "", "Airhand Web", "linux").unwrap();
        let app = Arc::new(App {
            link: Arc::new(link),
            auth: Some(Auth::new("supersecret".into())),
            identity: airhand_link::secure::Identity::generate(),
        });
        let router = crate::http::router(app.clone(), &tmp);

        // 1. 未登录访问 /，应该 303 重定向到 /login
        let res = router.clone().oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers().get(LOCATION).unwrap(), "/login");
        // 且绝不应该返回 WWW-Authenticate 头
        assert!(res.headers().get("www-authenticate").is_none());

        // 2. 未登录访问 /login，应该返回 200 及 HTML 登录页
        let res = router.clone().oneshot(Request::builder().uri("/login").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap().contains("text/html"));

        // 3. 访问 /login.css 与 /login.js
        let res = router.clone().oneshot(Request::builder().uri("/login.css").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let res = router.clone().oneshot(Request::builder().uri("/login.js").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 4. 提交错误密码（JSON）
        let res = router.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"wrong"}"#))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(res.headers().get("www-authenticate").is_none());

        // 5. 提交正确密码（JSON）
        let res = router.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"supersecret"}"#))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let cookie_header = res.headers().get(SET_COOKIE).unwrap().to_str().unwrap().to_string();
        assert!(cookie_header.contains("airhand_auth="));

        // 6. 带 Cookie 访问 /
        let cookie_val = cookie_header.split(';').next().unwrap();
        let res = router.clone().oneshot(
            Request::builder()
                .uri("/")
                .header(COOKIE, cookie_val)
                .body(Body::empty())
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 7. 带 Cookie 访问 /login，应该重定向到 /
        let res = router.clone().oneshot(
            Request::builder()
                .uri("/login")
                .header(COOKIE, cookie_val)
                .body(Body::empty())
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers().get(LOCATION).unwrap(), "/");

        // 8. 退出登录 /logout
        let res = router.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri("/logout")
                .header(COOKIE, cookie_val)
                .body(Body::empty())
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers().get(LOCATION).unwrap(), "/login");
        let cleared = res.headers().get(SET_COOKIE).unwrap().to_str().unwrap();
        assert!(cleared.contains("Max-Age=0"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
