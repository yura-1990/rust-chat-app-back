//! Security notices posted into the user's read-only Notifications chat
//! (App Lock force-logouts and tamper reports): who/where/when text plus
//! delivery over the same NATS fan-out as any other message.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header;
use axum::http::request::Parts;

use crate::state::AppState;

/// Where a request came from, for a notice. Never fails to extract: no
/// connect info (e.g. a router served without it) just means "unknown".
/// The peer address is used as-is — the gateway does not trust
/// `X-Forwarded-For` anywhere, so neither does this.
pub struct RequestMeta {
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for RequestMeta {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip().to_canonical());
        let user_agent = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        Ok(Self { ip, user_agent })
    }
}

impl RequestMeta {
    fn ip_text(&self) -> String {
        self.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".to_string())
    }
}

/// "Chrome on Windows", "Safari on iOS", "Firefox", or "an unknown device".
pub fn device_summary(user_agent: Option<&str>) -> String {
    let Some(ua) = user_agent.filter(|ua| !ua.trim().is_empty()) else {
        return "an unknown device".to_string();
    };
    let browser = if ua.contains("Edg/") || ua.contains("EdgA/") || ua.contains("EdgiOS/") {
        "Edge"
    } else if ua.contains("OPR/") || ua.contains("Opera") {
        "Opera"
    } else if ua.contains("Firefox/") || ua.contains("FxiOS/") {
        "Firefox"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else {
        "an unknown browser"
    };
    let os = if ua.contains("Windows") {
        Some("Windows")
    } else if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod") {
        Some("iOS")
    } else if ua.contains("Android") {
        Some("Android")
    } else if ua.contains("CrOS") {
        Some("ChromeOS")
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        Some("macOS")
    } else if ua.contains("Linux") {
        Some("Linux")
    } else {
        None
    };
    match os {
        Some(os) => format!("{browser} on {os}"),
        None => browser.to_string(),
    }
}

/// Epoch ms -> "2026-12-15T09:30:05Z" (ISO 8601, UTC, whole seconds).
pub fn iso_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Which credential was wrong 3 times.
#[derive(Clone, Copy)]
pub enum Credential {
    Passcode,
    Password,
}

pub fn force_logout_text(credential: Credential, meta: &RequestMeta, now_ms: i64) -> String {
    let what = match credential {
        Credential::Passcode => "passcode",
        Credential::Password => "password",
    };
    format!(
        "⚠️ Someone entered a wrong {what} 3 times on {} (IP {}) at {}. That device was signed out. If it wasn't you, change your password.",
        device_summary(meta.user_agent.as_deref()),
        meta.ip_text(),
        iso_utc(now_ms)
    )
}

pub fn tamper_text(kind: &str, meta: &RequestMeta, now_ms: i64) -> String {
    format!(
        "🚫 Someone tried to bypass App Lock ({kind}) on {} (IP {}) at {}. That device was signed out.",
        device_summary(meta.user_agent.as_deref()),
        meta.ip_text(),
        iso_utc(now_ms)
    )
}

pub fn new_login_text(meta: &RequestMeta, now_ms: i64) -> String {
    format!(
        "🔐 New login: {} (IP {}) at {}.",
        device_summary(meta.user_agent.as_deref()),
        meta.ip_text(),
        iso_utc(now_ms)
    )
}

/// Like `post`, but an actionable notice tied to device session `sid`.
pub async fn post_session_notice(state: &Arc<AppState>, user_id: i64, text: String, sid: &str, kind: &str) {
    match state.chat.post_session_notice(user_id, text, sid, kind).await {
        Ok((message, created)) => {
            if created {
                crate::http::notify_new_chat(state, message.chat_id, &[user_id]).await;
            }
            crate::http::broadcast_system_message(state, message).await;
        }
        Err(err) => tracing::warn!(?err, user_id, "failed to post session notice"),
    }
}

/// Posts `text` from the system user into the user's Notifications chat
/// and delivers it live. Best-effort: a failure is logged, never surfaced
/// to the request that triggered it.
pub async fn post(state: &Arc<AppState>, user_id: i64, text: String) {
    match state.chat.post_notification(user_id, text).await {
        Ok((message, created)) => {
            if created {
                crate::http::notify_new_chat(state, message.chat_id, &[user_id]).await;
            }
            crate::http::broadcast_system_message(state, message).await;
        }
        Err(err) => tracing::warn!(?err, user_id, "failed to post security notice"),
    }
}

pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_utc_formats() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(iso_utc(1_797_313_080_169), "2026-12-15T05:38:00Z");
        assert_eq!(iso_utc(1_735_689_599_999), "2024-12-31T23:59:59Z");
    }

    #[test]
    fn device_summaries() {
        let chrome_win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
        assert_eq!(device_summary(Some(chrome_win)), "Chrome on Windows");
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";
        assert_eq!(device_summary(Some(edge)), "Edge on Windows");
        let safari_ios = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1";
        assert_eq!(device_summary(Some(safari_ios)), "Safari on iOS");
        let firefox_mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0; rv:120.0) Gecko/20100101 Firefox/120.0";
        assert_eq!(device_summary(Some(firefox_mac)), "Firefox on macOS");
        let chrome_android = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";
        assert_eq!(device_summary(Some(chrome_android)), "Chrome on Android");
        assert_eq!(device_summary(Some("curl/8.0")), "an unknown browser");
        assert_eq!(device_summary(None), "an unknown device");
    }

    #[test]
    fn new_login_text_shape() {
        let meta = RequestMeta {
            ip: Some("127.0.0.1".parse().unwrap()),
            user_agent: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0; rv:120.0) Gecko/20100101 Firefox/120.0".into()),
        };
        assert_eq!(new_login_text(&meta, 0), "🔐 New login: Firefox on macOS (IP 127.0.0.1) at 1970-01-01T00:00:00Z.");
    }

    #[test]
    fn notice_texts() {
        let meta = RequestMeta {
            ip: Some("10.0.0.5".parse().unwrap()),
            user_agent: None,
        };
        assert_eq!(
            force_logout_text(Credential::Passcode, &meta, 0),
            "⚠️ Someone entered a wrong passcode 3 times on an unknown device (IP 10.0.0.5) at 1970-01-01T00:00:00Z. That device was signed out. If it wasn't you, change your password."
        );
        let no_ip = RequestMeta { ip: None, user_agent: None };
        assert_eq!(
            tamper_text("devtools", &no_ip, 0),
            "🚫 Someone tried to bypass App Lock (devtools) on an unknown device (IP unknown) at 1970-01-01T00:00:00Z. That device was signed out."
        );
    }
}
