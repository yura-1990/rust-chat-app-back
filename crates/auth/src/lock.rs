use crate::error::AuthError;

pub const MAX_FAILED_ATTEMPTS: i32 = 3;
pub const LOCKOUT_MS: i64 = 30_000;

/// Legacy `{"idle_minutes": n}` range accepted by the settings endpoint.
pub const IDLE_MINUTES_RANGE: std::ops::RangeInclusive<i64> = 1..=300;
/// Per-user auto-lock time, `users.lock_idle_seconds`: 10 s .. 30 days.
pub const IDLE_SECONDS_RANGE: std::ops::RangeInclusive<i64> = 10..=2_592_000;

/// `lock_idle_minutes` as still reported by `/me` for older clients:
/// whole minutes, rounded up.
pub fn idle_minutes_for_seconds(seconds: i32) -> i32 {
    (seconds + 59) / 60
}

/// Tamper reports kept per user per rolling hour; beyond this a report
/// still ends the session but is not recorded or announced.
pub const TAMPER_REPORTS_PER_HOUR: i64 = 5;
pub const TAMPER_KIND_MAX_CHARS: usize = 64;

/// `POST /security/lock/tamper` `kind`: 1-64 characters, no control
/// characters (it is quoted into a notice).
pub fn validate_tamper_kind(kind: &str) -> Result<(), AuthError> {
    let chars = kind.chars().count();
    if (1..=TAMPER_KIND_MAX_CHARS).contains(&chars) && !kind.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(AuthError::InvalidTamperKind)
    }
}

pub const PASSCODE_MIN_CHARS: usize = 4;
pub const PASSCODE_MAX_CHARS: usize = 32;

/// Any printable characters (letters, digits, symbols, spaces), 4-32 of
/// them counted as Unicode scalar values, not bytes. Rejects whitespace-only
/// and any control character (newline, tab, NUL, DEL, ...). Old 4-digit PINs
/// remain valid.
pub fn validate_passcode(passcode: &str) -> Result<(), AuthError> {
    let chars = passcode.chars().count();
    if (PASSCODE_MIN_CHARS..=PASSCODE_MAX_CHARS).contains(&chars)
        && !passcode.chars().all(char::is_whitespace)
        && !passcode.chars().any(char::is_control)
    {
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
mod tamper_tests {
    use super::validate_tamper_kind;

    #[test]
    fn tamper_kind_rules() {
        assert!(validate_tamper_kind("devtools").is_ok());
        assert!(validate_tamper_kind(&"x".repeat(64)).is_ok());
        assert!(validate_tamper_kind(&"я".repeat(64)).is_ok());
        assert!(validate_tamper_kind(&"x".repeat(65)).is_err());
        assert!(validate_tamper_kind("").is_err());
        assert!(validate_tamper_kind("a\nb").is_err());
    }
}

#[cfg(test)]
mod idle_tests {
    use super::idle_minutes_for_seconds;

    #[test]
    fn minutes_round_up() {
        assert_eq!(idle_minutes_for_seconds(10), 1);
        assert_eq!(idle_minutes_for_seconds(60), 1);
        assert_eq!(idle_minutes_for_seconds(61), 2);
        assert_eq!(idle_minutes_for_seconds(2_592_000), 43_200);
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
    fn accepts_any_printable_characters() {
        assert!(validate_passcode("12ab").is_ok());
        assert!(validate_passcode("12345").is_ok());
        assert!(validate_passcode("correct horse").is_ok());
        assert!(validate_passcode("p@$$w0rd!").is_ok());
        assert!(validate_passcode("пароль").is_ok());
    }

    #[test]
    fn length_counts_characters_not_bytes() {
        // 4 Cyrillic letters = 8 bytes, still 4 characters.
        assert!(validate_passcode("абвг").is_ok());
        assert!(validate_passcode("абв").is_err());
        assert!(validate_passcode(&"я".repeat(32)).is_ok());
        assert!(validate_passcode(&"я".repeat(33)).is_err());
        assert!(validate_passcode("🔒🔒🔒🔒").is_ok());
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(validate_passcode("").is_err());
        assert!(validate_passcode("123").is_err());
        assert!(validate_passcode(&"a".repeat(32)).is_ok());
        assert!(validate_passcode(&"a".repeat(33)).is_err());
    }

    #[test]
    fn rejects_whitespace_only() {
        assert!(validate_passcode("    ").is_err());
        assert!(validate_passcode("\u{3000}\u{3000}\u{3000}\u{3000}").is_err());
    }

    #[test]
    fn rejects_control_characters() {
        assert!(validate_passcode("12\n34").is_err());
        assert!(validate_passcode("1234\t").is_err());
        assert!(validate_passcode("12\u{0}34").is_err());
        assert!(validate_passcode("12\u{7f}34").is_err());
    }
}
