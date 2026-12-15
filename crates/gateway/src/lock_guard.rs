//! App Lock v2 server-side enforcement (docs/superpowers/specs/
//! 2026-12-15-app-lock-v2-design.md, goal 1). Layered on the whole router:
//! a valid Bearer token whose user has the lock on may only reach the
//! allowlisted routes unless its device session is unlocked.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::state::AppState;

/// Routes a locked (or sid-less) session may still call: health, login,
/// the caller's own `GET /me` (so the client can see `session_locked`),
/// the lock endpoints used from the lock screen, and `/ws` (which runs
/// the same check itself at hello and every 15 s). `/security/lock/setup`
/// and `/security/lock/disable` are deliberately NOT here: changing or
/// removing the PIN needs an unlocked session.
pub fn is_lock_exempt(method: &Method, path: &str) -> bool {
    matches!(
        path,
        "/health"
            | "/ws"
            | "/security/lock/verify"
            | "/security/lock/lock"
            | "/security/lock/heartbeat"
            | "/security/lock/reset-with-password"
            | "/security/lock/tamper"
    ) || (path == "/me" && method == Method::GET)
        || path.starts_with("/auth/")
        || path.starts_with("/security/lock/recovery/")
}

/// What the guard does with a request, given the facts it looked up.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// 401: a pre-v2 token (no `sid`) while the lock is on — the client
    /// must log in again to get a token with a device session.
    Unauthorized,
    /// 423 Locked, empty body.
    Locked,
}

pub fn verdict(lock_enabled: bool, has_sid: bool, session_unlocked: bool) -> Verdict {
    if !lock_enabled {
        Verdict::Pass
    } else if !has_sid {
        Verdict::Unauthorized
    } else if !session_unlocked {
        Verdict::Locked
    } else {
        Verdict::Pass
    }
}

pub async fn enforce(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    if is_lock_exempt(request.method(), request.uri().path()) {
        return next.run(request).await;
    }
    // No Bearer (signed media URLs, CORS preflight) or a bad token: pass
    // through, the handler answers exactly as it did before v2.
    let Some(token) = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return next.run(request).await;
    };
    let Ok(claims) = state.auth.verify_token(token) else {
        return next.run(request).await;
    };

    let lock = match state.auth.lock_state(claims.user_id, claims.sid.as_deref()).await {
        Ok(Some(lock)) => lock,
        // User row gone: let the handler deal with it as before.
        Ok(None) => return next.run(request).await,
        Err(err) => {
            tracing::warn!(?err, "app lock lookup failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    match verdict(lock.lock_enabled, claims.sid.is_some(), lock.session_unlocked) {
        Verdict::Pass => next.run(request).await,
        Verdict::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
        Verdict::Locked => StatusCode::LOCKED.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist() {
        let get = Method::GET;
        let post = Method::POST;
        for path in [
            "/health",
            "/ws",
            "/auth/login",
            "/auth/register",
            "/security/lock/verify",
            "/security/lock/lock",
            "/security/lock/heartbeat",
            "/security/lock/reset-with-password",
            "/security/lock/tamper",
            "/security/lock/recovery/request",
            "/security/lock/recovery/confirm",
        ] {
            assert!(is_lock_exempt(&post, path), "{path} should be exempt");
        }
        assert!(is_lock_exempt(&get, "/me"));
    }

    #[test]
    fn enforced_paths() {
        let get = Method::GET;
        let post = Method::POST;
        assert!(!is_lock_exempt(&get, "/chats"));
        assert!(!is_lock_exempt(&get, "/chats/1/messages"));
        assert!(!is_lock_exempt(&get, "/secret/chats"));
        assert!(!is_lock_exempt(&post, "/me/handle"));
        assert!(!is_lock_exempt(&get, "/me/avatars"));
        assert!(!is_lock_exempt(&post, "/me"));
        assert!(!is_lock_exempt(&post, "/security/lock/setup"));
        assert!(!is_lock_exempt(&post, "/security/lock/disable"));
        assert!(!is_lock_exempt(&Method::PATCH, "/security/lock/settings"));
        assert!(!is_lock_exempt(&get, "/media/1/2"));
        assert!(!is_lock_exempt(&get, "/healthz"));
        assert!(!is_lock_exempt(&get, "/authx"));
    }

    #[test]
    fn verdicts() {
        assert_eq!(verdict(false, false, false), Verdict::Pass);
        assert_eq!(verdict(false, true, false), Verdict::Pass);
        assert_eq!(verdict(true, false, false), Verdict::Unauthorized);
        assert_eq!(verdict(true, false, true), Verdict::Unauthorized);
        assert_eq!(verdict(true, true, false), Verdict::Locked);
        assert_eq!(verdict(true, true, true), Verdict::Pass);
    }
}
