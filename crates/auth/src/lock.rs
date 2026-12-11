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
