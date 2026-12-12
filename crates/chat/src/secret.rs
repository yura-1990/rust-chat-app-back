pub const MAX_SECRET_BODY: usize = 16384;

const IV_B64_LEN: usize = 16;

pub fn secret_pair(a: i64, b: i64) -> (i64, i64) {
    if a < b { (a, b) } else { (b, a) }
}

fn is_b64_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/'
}

/// Non-empty base64 with `=` allowed only as trailing padding.
fn is_b64(s: &str) -> bool {
    let data = s.trim_end_matches('=');
    !data.is_empty() && s.len() - data.len() <= 2 && data.bytes().all(is_b64_char)
}

/// Checks the `sc1.<b64 iv>.<b64 ct>` envelope; the server never decrypts.
pub fn is_valid_secret_body(body: &str) -> bool {
    if body.len() > MAX_SECRET_BODY {
        return false;
    }
    let mut parts = body.split('.');
    let (Some("sc1"), Some(iv), Some(ct), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    iv.len() == IV_B64_LEN && is_b64(iv) && is_b64(ct)
}

use crate::{now_ms, ChatError, ChatService};

#[derive(Debug, Clone)]
pub struct SecretKeyBundle {
    pub public_key: String,
    pub secret_wrap: String,
    pub secret_salt: String,
    pub account_wrap: String,
    pub account_salt: String,
    pub kdf_iterations: i32,
}

impl ChatService {
    pub async fn get_secret_keys(&self, user_id: i64) -> Result<Option<SecretKeyBundle>, ChatError> {
        let row: Option<(String, String, String, String, String, i32)> = sqlx::query_as(
            "select public_key, secret_wrap, secret_salt, account_wrap, account_salt, kdf_iterations \
             from user_secret_keys where user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(
            |(public_key, secret_wrap, secret_salt, account_wrap, account_salt, kdf_iterations)| SecretKeyBundle {
                public_key,
                secret_wrap,
                secret_salt,
                account_wrap,
                account_salt,
                kdf_iterations,
            },
        ))
    }

    /// Returns `false` when the user already has a bundle.
    pub async fn create_secret_keys(&self, user_id: i64, b: &SecretKeyBundle) -> Result<bool, ChatError> {
        let res = sqlx::query(
            "insert into user_secret_keys \
             (user_id, public_key, secret_wrap, secret_salt, account_wrap, account_salt, kdf_iterations, created_at_ms, updated_at_ms) \
             values ($1, $2, $3, $4, $5, $6, $7, $8, $8) on conflict (user_id) do nothing",
        )
        .bind(user_id)
        .bind(&b.public_key)
        .bind(&b.secret_wrap)
        .bind(&b.secret_salt)
        .bind(&b.account_wrap)
        .bind(&b.account_salt)
        .bind(b.kdf_iterations)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Returns `false` when the user has no bundle.
    pub async fn rewrap_secret_keys(&self, user_id: i64, secret_wrap: &str, secret_salt: &str) -> Result<bool, ChatError> {
        let res = sqlx::query(
            "update user_secret_keys set secret_wrap = $2, secret_salt = $3, updated_at_ms = $4 where user_id = $1",
        )
        .bind(user_id)
        .bind(secret_wrap)
        .bind(secret_salt)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn secret_public_key(&self, user_id: i64) -> Result<Option<String>, ChatError> {
        let row: Option<(String,)> = sqlx::query_as("select public_key from user_secret_keys where user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_well_formed_body() {
        assert!(is_valid_secret_body("sc1.AAAAAAAAAAAAAAAA.QUJD"));
    }
    #[test]
    fn rejects_missing_prefix() {
        assert!(!is_valid_secret_body("AAAAAAAAAAAAAAAA.QUJD"));
    }
    #[test]
    fn rejects_wrong_iv_length() {
        assert!(!is_valid_secret_body("sc1.AAAA.QUJD"));
    }
    #[test]
    fn rejects_empty_ciphertext() {
        assert!(!is_valid_secret_body("sc1.AAAAAAAAAAAAAAAA."));
    }
    #[test]
    fn rejects_extra_part() {
        assert!(!is_valid_secret_body("sc1.AAAAAAAAAAAAAAAA.QUJD.QUJD"));
    }
    #[test]
    fn rejects_non_base64() {
        assert!(!is_valid_secret_body("sc1.AAAAAAAAAAAAAAAA.hello world"));
    }
    #[test]
    fn rejects_plaintext() {
        assert!(!is_valid_secret_body("hi there"));
    }
    #[test]
    fn rejects_oversize() {
        let body = format!("sc1.AAAAAAAAAAAAAAAA.{}", "A".repeat(MAX_SECRET_BODY));
        assert!(!is_valid_secret_body(&body));
    }
    #[test]
    fn pair_is_order_independent() {
        assert_eq!(secret_pair(9, 3), (3, 9));
        assert_eq!(secret_pair(3, 9), (3, 9));
    }
}
