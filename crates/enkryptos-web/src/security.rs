use axum::{
    extract::Request,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use rand::RngCore;

pub const COOKIE_NAME_PLAIN: &str = "enkryptos_session";
pub const COOKIE_NAME_HOST: &str = "__Host-enkryptos_session";

pub fn random_hex_token(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time equality check to avoid timing side channels on CSRF tokens.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Strict validator for external links rendered in templates.
/// Rejects `javascript:`, `data:`, `vbscript:`, control chars, and whitespace.
pub fn safe_http_url(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some(trimmed)
}

/// Validate that a `return_to` redirect target stays strictly on this origin.
pub fn safe_relative_path(raw: Option<&str>, fallback: &str) -> String {
    match raw {
        Some(p) if p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') && !p.chars().any(|c| c.is_control()) => {
            p.to_string()
        }
        _ => fallback.to_string(),
    }
}

pub fn is_https_request(headers: &HeaderMap, config_secure_cookies: bool) -> bool {
    if config_secure_cookies {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or("").trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{COOKIE_NAME_HOST}=")) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
        if let Some(val) = trimmed.strip_prefix(&format!("{COOKIE_NAME_PLAIN}=")) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

pub fn build_session_cookie(token: &str, max_age_secs: u64, secure: bool) -> HeaderValue {
    let value = if secure {
        format!(
            "{COOKIE_NAME_HOST}={token}; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age={max_age_secs}"
        )
    } else {
        format!("{COOKIE_NAME_PLAIN}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}")
    };
    HeaderValue::from_str(&value).expect("valid cookie header")
}

pub fn clear_session_cookie(secure: bool) -> HeaderValue {
    let value = if secure {
        format!("{COOKIE_NAME_HOST}=; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age=0")
    } else {
        format!("{COOKIE_NAME_PLAIN}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
    };
    HeaderValue::from_str(&value).expect("valid clear-cookie header")
}

/// Fetch Metadata resource-isolation check + hardened security response headers.
/// Runs BEFORE authentication handlers so cross-site POST/subresource probes are rejected early.
pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_asset = req.uri().path().starts_with("/assets/");
    let method = req.method().clone();
    let fetch_site = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);
    let fetch_mode = req
        .headers()
        .get("sec-fetch-mode")
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);
    let fetch_dest = req
        .headers()
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);

    if let Some(site) = fetch_site.as_deref() {
        let allowed_site = matches!(site, "same-origin" | "same-site" | "none");
        let is_safe_cross_site_nav = site == "cross-site"
            && matches!(method, Method::GET | Method::HEAD)
            && fetch_mode.as_deref() == Some("navigate")
            && !matches!(fetch_dest.as_deref(), Some("object" | "embed"));

        if !allowed_site && !is_safe_cross_site_nav {
            let mut resp = (StatusCode::FORBIDDEN, "Forbidden (cross-site request blocked)").into_response();
            attach_security_headers(resp.headers_mut(), is_asset);
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    attach_security_headers(resp.headers_mut(), is_asset);
    resp
}

fn attach_security_headers(headers: &mut HeaderMap, is_asset: bool) {
    headers.insert(
        header::VARY,
        HeaderValue::from_static("Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin-allow-popups"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if !is_asset {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// Exponential backoff throttle for repeated failed `/unlock` passphrase attempts.
#[derive(Debug, Default)]
pub struct UnlockThrottle {
    failed_attempts: u32,
    locked_until: Option<tokio::time::Instant>,
}

impl UnlockThrottle {
    /// Returns `Some(retry_after_secs)` if unlock attempts are currently throttled.
    pub fn check(&self, now: tokio::time::Instant) -> Option<u64> {
        let until = self.locked_until?;
        if now < until {
            let secs = until.duration_since(now).as_secs();
            Some(secs.max(1))
        } else {
            None
        }
    }

    /// Record a failed passphrase attempt; triggers 2s, 4s, 8s, 16s, 30s backoff at >= 3 failures.
    pub fn record_failure(&mut self, now: tokio::time::Instant) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= 3 {
            let shift = (self.failed_attempts - 3).min(4);
            let secs = (2u64 << shift).min(30);
            self.locked_until = Some(now + std::time::Duration::from_secs(secs));
        }
    }

    /// Clear backoff state after a successful unlock.
    pub fn reset(&mut self) {
        self.failed_attempts = 0;
        self.locked_until = None;
    }
}
