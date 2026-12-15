use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use crate::error::AuthError;
use crate::Claims;

const TOKEN_TTL_SECS: usize = 60 * 60 * 24 * 7; // 7 days

#[derive(Serialize, Deserialize)]
struct TokenClaims {
    sub: String,
    username: String,
    iat: usize,
    exp: usize,
    /// App Lock v2 device-session id. Absent on tokens issued before v2,
    /// which must still decode (they're then rejected by the lock layer
    /// only when the user has the lock on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
}

pub const TOKEN_TTL_MS: i64 = TOKEN_TTL_SECS as i64 * 1000;

pub fn issue(secret: &str, user_id: i64, username: &str, sid: Option<&str>) -> Result<String, AuthError> {
    let now = now_secs();
    let claims = TokenClaims {
        sub: user_id.to_string(),
        username: username.to_string(),
        iat: now,
        exp: now + TOKEN_TTL_SECS,
        sid: sid.map(str::to_string),
    };
    let key = EncodingKey::from_secret(secret.as_bytes())
        .map_err(|_| AuthError::Internal("failed to build signing key".into()))?;
    encode(&Header::new(Algorithm::HS256), &claims, &key)
        .map_err(|_| AuthError::Internal("failed to sign token".into()))
}

pub fn verify(secret: &str, token: &str) -> Result<Claims, AuthError> {
    let key = DecodingKey::from_secret(secret.as_bytes())
        .map_err(|_| AuthError::Internal("failed to build verification key".into()))?;
    let data = decode::<TokenClaims>(token, &key, &Validation::new(Algorithm::HS256))
        .map_err(|_| AuthError::InvalidToken)?;
    let user_id = data
        .claims
        .sub
        .parse::<i64>()
        .map_err(|_| AuthError::InvalidToken)?;
    Ok(Claims {
        user_id,
        username: data.claims.username,
        sid: data.claims.sid,
    })
}

fn now_secs() -> usize {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as usize
}

#[cfg(test)]
mod tests {
    use super::{issue, verify};

    const SECRET: &str = "test-secret";

    #[test]
    fn sid_round_trips() {
        let token = issue(SECRET, 42, "alice", Some("abcd")).unwrap();
        let claims = verify(SECRET, &token).unwrap();
        assert_eq!(claims.user_id, 42);
        assert_eq!(claims.sid.as_deref(), Some("abcd"));
    }

    #[test]
    fn token_without_sid_still_decodes() {
        let token = issue(SECRET, 7, "bob", None).unwrap();
        let claims = verify(SECRET, &token).unwrap();
        assert_eq!(claims.user_id, 7);
        assert!(claims.sid.is_none());
    }

    #[test]
    fn wrong_secret_is_rejected() {
        let token = issue(SECRET, 7, "bob", Some("x")).unwrap();
        assert!(verify("other", &token).is_err());
    }
}
