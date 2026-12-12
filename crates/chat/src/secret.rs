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
