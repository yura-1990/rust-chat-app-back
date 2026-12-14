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

use crate::{now_ms, ChatError, ChatService, ReplyPreviewRef};

/// `media_kind` of a reply preview whose quoted message the other member
/// withheld from the viewer. Lets the WS `ReplyPreview` (no `hidden` field)
/// carry the redaction without a proto change.
pub const HIDDEN_REPLY_KIND: &str = "hidden";

/// A reply quote with the quoted message's content withheld.
pub(crate) fn hidden_reply(message_id: i64, author_id: i64, deleted: bool) -> ReplyPreviewRef {
    ReplyPreviewRef {
        message_id,
        author_id,
        text: String::new(),
        media_kind: Some(HIDDEN_REPLY_KIND.to_string()),
        deleted,
        hidden: true,
        self_hidden: false,
    }
}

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

#[derive(Debug, Clone)]
pub struct SecretChatSummary {
    pub chat_id: i64,
    pub partner_id: i64,
    pub partner_username: String,
    pub partner_avatar_media_id: Option<i64>,
    pub unread_count: i64,
    pub last_body: Option<String>,
    pub last_author_id: Option<i64>,
    pub last_created_at_ms: Option<i64>,
}

impl ChatService {
    async fn find_secret_chat(&self, low: i64, high: i64) -> Result<Option<i64>, ChatError> {
        let row: Option<(i64,)> =
            sqlx::query_as("select chat_id from secret_pairs where user_low = $1 and user_high = $2")
                .bind(low)
                .bind(high)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|r| r.0))
    }

    /// Returns `(chat_id, created)`; one secret chat per user pair.
    pub async fn get_or_create_secret_chat(
        &self,
        me: i64,
        partner: i64,
        my_wrap: &str,
        partner_wrap: &str,
    ) -> Result<(i64, bool), ChatError> {
        let (low, high) = secret_pair(me, partner);
        if let Some(id) = self.find_secret_chat(low, high).await? {
            return Ok((id, false));
        }
        let chat_id = self.ids.next_id();
        let mut tx = self.pool.begin().await?;
        sqlx::query("insert into chats (id, kind) values ($1, 'secret')")
            .bind(chat_id)
            .execute(&mut *tx)
            .await?;
        for uid in [me, partner] {
            sqlx::query("insert into chat_members (chat_id, user_id) values ($1, $2)")
                .bind(chat_id)
                .bind(uid)
                .execute(&mut *tx)
                .await?;
        }
        let res = sqlx::query(
            "insert into secret_pairs (user_low, user_high, chat_id) values ($1, $2, $3) \
             on conflict (user_low, user_high) do nothing",
        )
        .bind(low)
        .bind(high)
        .bind(chat_id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            // Lost a race; dropping tx rolls back our chat rows.
            drop(tx);
            return match self.find_secret_chat(low, high).await? {
                Some(id) => Ok((id, false)),
                None => Err(ChatError::Database(sqlx::Error::RowNotFound)),
            };
        }
        for (uid, wrap) in [(me, my_wrap), (partner, partner_wrap)] {
            sqlx::query("insert into secret_chat_keys (chat_id, user_id, wrapped_key) values ($1, $2, $3)")
                .bind(chat_id)
                .bind(uid)
                .bind(wrap)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok((chat_id, true))
    }

    pub async fn list_secret_chats(&self, user_id: i64) -> Result<Vec<SecretChatSummary>, ChatError> {
        #[derive(sqlx::FromRow)]
        struct Row {
            chat_id: i64,
            partner_id: i64,
            partner_username: String,
            partner_avatar_media_id: Option<i64>,
            unread_count: i64,
            last_body: Option<String>,
            last_author_id: Option<i64>,
            last_created_at_ms: Option<i64>,
        }
        let rows: Vec<Row> = sqlx::query_as(
            "select c.id as chat_id, u.id as partner_id, u.username as partner_username,
                    u.active_avatar_media_id as partner_avatar_media_id,
                    (select count(*) from messages um where um.chat_id = c.id and um.author_id <> $1 and um.deleted_at_ms is null
                     and um.id > greatest(coalesce(me.last_read_message_id, 0), coalesce(me.cleared_before_id, 0))
                     and not exists (select 1 from hidden_messages hm where hm.user_id = $1 and hm.message_id = um.id)
                     and not exists (select 1 from secret_partner_hidden ph where ph.message_id = um.id and ph.hidden_by <> $1)) as unread_count,
                    lm.body as last_body, lm.author_id as last_author_id, lm.created_at_ms as last_created_at_ms
             from chats c
             join chat_members me on me.chat_id = c.id and me.user_id = $1 and me.left_at_ms is null
             join chat_members other on other.chat_id = c.id and other.user_id <> $1
             join users u on u.id = other.user_id
             left join lateral (
                 select body, author_id, created_at_ms from messages m
                 where m.chat_id = c.id and m.deleted_at_ms is null and m.id > coalesce(me.cleared_before_id, 0)
                   and not exists (select 1 from hidden_messages hm where hm.user_id = $1 and hm.message_id = m.id)
                   and not exists (select 1 from secret_partner_hidden ph where ph.message_id = m.id and ph.hidden_by <> $1)
                 order by m.id desc limit 1
             ) lm on true
             where c.kind = 'secret'
             order by coalesce(lm.created_at_ms, 0) desc, c.id desc",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| SecretChatSummary {
                chat_id: r.chat_id,
                partner_id: r.partner_id,
                partner_username: r.partner_username,
                partner_avatar_media_id: r.partner_avatar_media_id,
                unread_count: r.unread_count,
                last_body: r.last_body,
                last_author_id: r.last_author_id,
                last_created_at_ms: r.last_created_at_ms,
            })
            .collect())
    }

    pub async fn secret_chat_key(&self, chat_id: i64, user_id: i64) -> Result<Option<String>, ChatError> {
        let row: Option<(String,)> =
            sqlx::query_as("select wrapped_key from secret_chat_keys where chat_id = $1 and user_id = $2")
                .bind(chat_id)
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|r| r.0))
    }

    /// Deletes the secret chat for both sides (FKs cascade); returns the former member ids.
    pub async fn delete_secret_chat(&self, chat_id: i64, user_id: i64) -> Result<Option<Vec<i64>>, ChatError> {
        let mut tx = self.pool.begin().await?;
        let members: Vec<(i64,)> = sqlx::query_as(
            "select cm.user_id from chat_members cm join chats c on c.id = cm.chat_id
             where cm.chat_id = $1 and c.kind = 'secret'",
        )
        .bind(chat_id)
        .fetch_all(&mut *tx)
        .await?;
        let ids: Vec<i64> = members.into_iter().map(|r| r.0).collect();
        if !ids.contains(&user_id) {
            return Ok(None);
        }
        sqlx::query("delete from chats where id = $1 and kind = 'secret'")
            .bind(chat_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(ids))
    }
}

/// Reversible per-message visibility in secret chats. Callers must check
/// membership and that the chat is secret.
impl ChatService {
    /// The author of `message_id` if it is in `chat_id` and `viewer` may see
    /// it (the other member hasn't withheld it from them). `None` otherwise,
    /// so a member can't probe for messages withheld from them.
    pub async fn secret_visible_message_author(
        &self,
        chat_id: i64,
        message_id: i64,
        viewer: i64,
    ) -> Result<Option<i64>, ChatError> {
        let row: Option<(i64,)> = sqlx::query_as(
            "select m.author_id from messages m
             where m.id = $1 and m.chat_id = $2
               and not exists (select 1 from secret_partner_hidden ph where ph.message_id = m.id and ph.hidden_by <> $3)",
        )
        .bind(message_id)
        .bind(chat_id)
        .bind(viewer)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.0))
    }

    /// `hider` withholds (`true`) a message from the other member, or shows
    /// it to them again (`false`). Any member may do this to any message
    /// they can see. Idempotent; returns whether the state changed. Callers
    /// must check membership and visibility (`secret_visible_message_author`):
    /// a message withheld from `hider` has no row they can add or remove.
    pub async fn set_partner_hidden(
        &self,
        hider: i64,
        chat_id: i64,
        message_id: i64,
        hidden: bool,
    ) -> Result<bool, ChatError> {
        let res = if hidden {
            sqlx::query(
                "insert into secret_partner_hidden (message_id, chat_id, hidden_by, hidden_at_ms) values ($1, $2, $3, $4)
                 on conflict (message_id) do nothing",
            )
            .bind(message_id)
            .bind(chat_id)
            .bind(hider)
            .bind(now_ms())
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query("delete from secret_partner_hidden where message_id = $1 and chat_id = $2 and hidden_by = $3")
                .bind(message_id)
                .bind(chat_id)
                .bind(hider)
                .execute(&self.pool)
                .await?
        };
        Ok(res.rows_affected() > 0)
    }

    /// Who withheld this message from the other member, if anyone.
    pub async fn partner_hidden_by(&self, message_id: i64) -> Result<Option<i64>, ChatError> {
        let row: Option<(i64,)> = sqlx::query_as("select hidden_by from secret_partner_hidden where message_id = $1")
            .bind(message_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.0))
    }

    /// The other member withheld this message from `user_id`.
    pub async fn is_withheld_from(&self, message_id: i64, user_id: i64) -> Result<bool, ChatError> {
        let row: Option<(i32,)> =
            sqlx::query_as("select 1 from secret_partner_hidden where message_id = $1 and hidden_by <> $2")
                .bind(message_id)
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.is_some())
    }

    /// Collapses (`true`) or expands (`false`) a message in `user_id`'s own
    /// view. Idempotent; returns whether the state changed.
    pub async fn set_self_hidden(&self, user_id: i64, chat_id: i64, message_id: i64, hidden: bool) -> Result<bool, ChatError> {
        let res = if hidden {
            sqlx::query(
                "insert into secret_self_hidden (user_id, chat_id, message_id, hidden_at_ms) values ($1, $2, $3, $4)
                 on conflict (user_id, message_id) do nothing",
            )
            .bind(user_id)
            .bind(chat_id)
            .bind(message_id)
            .bind(now_ms())
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query("delete from secret_self_hidden where user_id = $1 and chat_id = $2 and message_id = $3")
                .bind(user_id)
                .bind(chat_id)
                .bind(message_id)
                .execute(&self.pool)
                .await?
        };
        Ok(res.rows_affected() > 0)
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
    fn hidden_reply_withholds_content() {
        let r = hidden_reply(5, 7, false);
        assert!(r.hidden && r.text.is_empty());
        assert_eq!(r.media_kind.as_deref(), Some(HIDDEN_REPLY_KIND));
        assert_eq!((r.message_id, r.author_id), (5, 7));
    }
    #[test]
    fn pair_is_order_independent() {
        assert_eq!(secret_pair(9, 3), (3, 9));
        assert_eq!(secret_pair(3, 9), (3, 9));
    }
}
