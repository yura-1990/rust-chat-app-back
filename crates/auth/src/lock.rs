use crate::error::AuthError;

pub const MAX_FAILED_ATTEMPTS: i32 = 3;
pub const LOCKOUT_MS: i64 = 30_000;

pub fn validate_passcode(passcode: &str) -> Result<(), AuthError> {
    if passcode.len() == 4 && passcode.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(AuthError::InvalidPasscode)
    }
}

pub(crate) fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

/// How long a device session stays unlocked without a heartbeat (App
/// Lock v2). The client heartbeats every 30 s only while the user is
/// active, so an idle or frozen tab locks on the server within this.
pub const SESSION_IDLE_MS: i64 = 90_000;

/// Random 128-bit device-session id, hex — the JWT `sid` claim.
pub fn generate_session_id() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub const RECOVERY_TOKEN_TTL_MS: i64 = 15 * 60 * 1000;

pub fn generate_recovery_token() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn hash_recovery_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod recovery_tests {
    use super::{generate_recovery_token, generate_session_id, hash_recovery_token};

    #[test]
    fn session_ids_are_unique_and_32_hex_chars() {
        let a = generate_session_id();
        let b = generate_session_id();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn tokens_are_unique_and_64_hex_chars() {
        let a = generate_recovery_token();
        let b = generate_recovery_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn hash_is_deterministic() {
        let token = generate_recovery_token();
        assert_eq!(hash_recovery_token(&token), hash_recovery_token(&token));
    }
}

#[cfg(test)]
mod tests {
    use super::validate_passcode;

    #[test]
    fn accepts_four_digits() {
        assert!(validate_passcode("1234").is_ok());
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(validate_passcode("123").is_err());
        assert!(validate_passcode("12345").is_err());
    }

    #[test]
    fn rejects_non_digits() {
        assert!(validate_passcode("12ab").is_err());
    }
}
