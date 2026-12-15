mod error;
mod jwt;
pub mod lock;
mod password;

pub use error::AuthError;

use chat_common::snowflake::SnowflakeGenerator;
use sqlx::PgPool;

pub struct Claims {
    pub user_id: i64,
    pub username: String,
    /// App Lock v2 device-session id; `None` on tokens issued before v2.
    pub sid: Option<String>,
}

/// The per-request lock lookup (one indexed query): whether the user has
/// the App Lock on, and whether this token's device session is unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockState {
    pub lock_enabled: bool,
    /// The token's `sid` has a `lock_sessions` row. False for a sid-less
    /// token, and for a session that was terminated or force-logged-out —
    /// such a token is dead regardless of `lock_enabled`.
    pub session_exists: bool,
    pub session_unlocked: bool,
}

impl LockState {
    /// True when the lock is on and this device session may not read
    /// chat data (no `sid`, unknown `sid`, or idle past `unlocked_until`).
    pub fn is_locked(&self) -> bool {
        self.lock_enabled && !self.session_unlocked
    }
}

pub struct UserSummary {
    pub user_id: i64,
    pub username: String,
    pub handle: Option<String>,
    pub bio: Option<String>,
    pub active_avatar_media_id: Option<i64>,
}

pub struct AvatarSummary {
    pub media_id: i64,
    pub is_active: bool,
    pub created_at_ms: i64,
}

pub struct SecurityInfo {
    pub lock_enabled: bool,
    pub email: Option<String>,
    /// Client-side auto-lock time in seconds; the server only stores it.
    pub lock_idle_seconds: i32,
}

pub enum PasscodeVerifyOutcome {
    Ok,
    WrongPasscode { attempts_remaining: u32 },
    ForceLogout,
    LockedOut { retry_after_ms: i64 },
}

pub struct AuthService {
    pool: PgPool,
    ids: SnowflakeGenerator,
    jwt_secret: String,
}

impl AuthService {
    pub fn new(pool: PgPool, ids: SnowflakeGenerator, jwt_secret: String) -> Self {
        Self {
            pool,
            ids,
            jwt_secret,
        }
    }

    pub async fn register(&self, username: &str, password: &str) -> Result<(i64, String), AuthError> {
        password::validate_strength(password)?;
        let password_hash = password::hash(password)?;
        let user_id = self.ids.next_id();

        sqlx::query("insert into users (id, username, password_hash) values ($1, $2, $3)")
            .bind(user_id)
            .bind(username)
            .bind(&password_hash)
            .execute(&self.pool)
            .await
            .map_err(|err| {
                if is_unique_violation(&err) {
                    AuthError::UsernameTaken
                } else {
                    AuthError::Database(err)
                }
            })?;

        let sid = self.create_session(user_id).await?;
        let token = jwt::issue(&self.jwt_secret, user_id, username, Some(&sid))?;
        Ok((user_id, token))
    }

    /// Returns `(user_id, token, sid)` — the new device session's id, so
    /// the caller can post the "New login" notice for it.
    pub async fn login(&self, username: &str, password: &str) -> Result<(i64, String, String), AuthError> {
        let row: Option<(i64, String)> =
            sqlx::query_as("select id, password_hash from users where username = $1 and not is_system")
                .bind(username)
                .fetch_optional(&self.pool)
                .await?;
        let (user_id, password_hash) = row.ok_or(AuthError::InvalidCredentials)?;
        password::verify(password, &password_hash)?;

        let sid = self.create_session(user_id).await?;
        let token = jwt::issue(&self.jwt_secret, user_id, username, Some(&sid))?;
        Ok((user_id, token, sid))
    }

    /// "It's me" on a New-login notice. `Err(SessionNotFound)` if this user
    /// has no notice for `sid`; a notice already terminated stays so.
    pub async fn confirm_session_notice(&self, user_id: i64, sid: &str) -> Result<(), AuthError> {
        let (exists,): (bool,) =
            sqlx::query_as("select exists(select 1 from session_notices where user_id = $1 and sid = $2)")
                .bind(user_id)
                .bind(sid)
                .fetch_one(&self.pool)
                .await?;
        if !exists {
            return Err(AuthError::SessionNotFound);
        }
        sqlx::query("update session_notices set status = 'confirmed' where user_id = $1 and sid = $2 and status = 'pending'")
            .bind(user_id)
            .bind(sid)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// "Terminate" on a New-login notice: ends another (or this) device
    /// session of the caller after re-checking the account password.
    /// `target_sid` must be one of the user's sessions or notices
    /// (`Err(SessionNotFound)` first, counter untouched). The password
    /// check shares `lock_failed_attempts` with the PIN and reset-with-
    /// password: 3 misses force-log-out the *caller* (`ForceLogout`), and a
    /// running lockout answers `LockedOut`. Success deletes the target's
    /// session row and marks its notices terminated.
    pub async fn terminate_session(
        &self,
        user_id: i64,
        caller_sid: &str,
        target_sid: &str,
        password: &str,
    ) -> Result<PasscodeVerifyOutcome, AuthError> {
        let (owned,): (bool,) = sqlx::query_as(
            "select exists(select 1 from lock_sessions where sid = $1 and user_id = $2)
                 or exists(select 1 from session_notices where sid = $1 and user_id = $2)",
        )
        .bind(target_sid)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;
        if !owned {
            return Err(AuthError::SessionNotFound);
        }

        let mut tx = self.pool.begin().await?;
        let row: Option<(String, i32, Option<i64>)> = sqlx::query_as(
            "select password_hash, lock_failed_attempts, lock_locked_until from users where id = $1 for update",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((password_hash, failed_attempts, locked_until)) = row else {
            return Err(AuthError::InvalidToken);
        };
        lock_live_session(&mut tx, user_id, caller_sid).await?;

        if let Some(ms) = locked_until
            && ms > lock::now_ms()
        {
            return Ok(PasscodeVerifyOutcome::LockedOut { retry_after_ms: ms - lock::now_ms() });
        }

        if password::verify(password, &password_hash).is_err() {
            let outcome = record_failed_attempt(&mut tx, user_id, caller_sid, failed_attempts).await?;
            tx.commit().await?;
            return Ok(outcome);
        }

        sqlx::query("update users set lock_failed_attempts = 0, lock_locked_until = null where id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from lock_sessions where sid = $1 and user_id = $2")
            .bind(target_sid)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("update session_notices set status = 'terminated' where sid = $1 and user_id = $2")
            .bind(target_sid)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(PasscodeVerifyOutcome::Ok)
    }

    /// New device session for a fresh login/register, unlocked for
    /// `SESSION_IDLE_MS` (the user just typed the account password). Also
    /// prunes this user's sessions older than the token lifetime — their
    /// tokens have expired, so the rows can never be used again.
    async fn create_session(&self, user_id: i64) -> Result<String, AuthError> {
        let sid = lock::generate_session_id();
        let now = now_ms();
        sqlx::query("delete from lock_sessions where user_id = $1 and created_at_ms < $2")
            .bind(user_id)
            .bind(now - jwt::TOKEN_TTL_MS)
            .execute(&self.pool)
            .await?;
        sqlx::query("insert into lock_sessions (sid, user_id, unlocked_until_ms, created_at_ms) values ($1, $2, $3, $4)")
            .bind(&sid)
            .bind(user_id)
            .bind(now + lock::SESSION_IDLE_MS)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(sid)
    }

    /// One indexed query (users pk + lock_sessions pk). `None` if the user
    /// row is gone. A missing or foreign `sid` counts as not unlocked.
    pub async fn lock_state(&self, user_id: i64, sid: Option<&str>) -> Result<Option<LockState>, AuthError> {
        let row: Option<(bool, bool, bool)> = sqlx::query_as(
            "select u.lock_enabled, s.sid is not null, coalesce(s.unlocked_until_ms > $3, false)
             from users u
             left join lock_sessions s on s.sid = $2 and s.user_id = u.id
             where u.id = $1",
        )
        .bind(user_id)
        .bind(sid)
        .bind(now_ms())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(lock_enabled, session_exists, session_unlocked)| LockState {
            lock_enabled,
            session_exists,
            session_unlocked,
        }))
    }

    /// Locks this device session now. `Ok(false)` if the session row
    /// doesn't exist (e.g. force-logged-out).
    pub async fn lock_session(&self, user_id: i64, sid: &str) -> Result<bool, AuthError> {
        let result = sqlx::query("update lock_sessions set unlocked_until_ms = 0 where sid = $1 and user_id = $2")
            .bind(sid)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Extends the session by `SESSION_IDLE_MS`, but only while it's still
    /// unlocked (or the lock is off) — a heartbeat can never revive a
    /// session that already went idle. `Ok(false)` means locked.
    pub async fn heartbeat(&self, user_id: i64, sid: &str) -> Result<bool, AuthError> {
        let now = now_ms();
        let result = sqlx::query(
            "update lock_sessions s set unlocked_until_ms = $3
             from users u
             where s.sid = $1 and s.user_id = $2 and u.id = s.user_id
               and (s.unlocked_until_ms > $4 or not u.lock_enabled)",
        )
        .bind(sid)
        .bind(user_id)
        .bind(now + lock::SESSION_IDLE_MS)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Forgot-PIN with the account login + password (App Lock v2). Allowed
    /// while locked. A wrong username and a wrong password are the same
    /// failure (`WrongPasscode`), counted on the same `lock_failed_attempts`
    /// counter as the PIN — 3 wrong -> `ForceLogout` + `LOCKOUT_MS`. The
    /// password hash is always checked, even on a username mismatch, so
    /// timing doesn't tell the two apart either. Success resets the counter;
    /// with `new_passcode` it also sets the new passcode and unlocks this
    /// device session, without it (credential check only) nothing else
    /// changes.
    pub async fn reset_passcode_with_password(
        &self,
        user_id: i64,
        sid: &str,
        username: &str,
        password: &str,
        new_passcode: Option<&str>,
    ) -> Result<PasscodeVerifyOutcome, AuthError> {
        if let Some(new_passcode) = new_passcode {
            lock::validate_passcode(new_passcode)?;
        }

        let mut tx = self.pool.begin().await?;
        let row: Option<(String, String, bool, i32, Option<i64>)> = sqlx::query_as(
            "select username, password_hash, lock_enabled, lock_failed_attempts, lock_locked_until from users where id = $1 for update",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((real_username, password_hash, true, failed_attempts, locked_until)) = row else {
            return Err(AuthError::LockNotEnabled);
        };
        // Before any lockout/credential check, so a dead session learns
        // nothing and can't move the counter.
        lock_live_session(&mut tx, user_id, sid).await?;

        if let Some(ms) = locked_until
            && ms > lock::now_ms()
        {
            return Ok(PasscodeVerifyOutcome::LockedOut { retry_after_ms: ms - lock::now_ms() });
        }

        let password_ok = password::verify(password, &password_hash).is_ok();
        if password_ok && real_username == username {
            match new_passcode {
                Some(new_passcode) => {
                    let hash = password::hash(new_passcode)?;
                    sqlx::query(
                        "update users set lock_passcode_hash = $1, lock_failed_attempts = 0, lock_locked_until = null where id = $2",
                    )
                    .bind(&hash)
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await?;
                    unlock_session(&mut tx, user_id, sid).await?;
                }
                // Credential check only (the client asks for the new
                // passcode next): reset the counter like a correct PIN,
                // but leave the passcode and the session lock alone.
                None => {
                    sqlx::query("update users set lock_failed_attempts = 0, lock_locked_until = null where id = $1")
                        .bind(user_id)
                        .execute(&mut *tx)
                        .await?;
                }
            }
            tx.commit().await?;
            return Ok(PasscodeVerifyOutcome::Ok);
        }

        let outcome = record_failed_attempt(&mut tx, user_id, sid, failed_attempts).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    /// `POST /security/lock/tamper`: the client caught an attempt to get
    /// past the lock screen. Ends this device session (like `ForceLogout`)
    /// and starts the `LOCKOUT_MS` lockout. Returns whether the report is
    /// within `TAMPER_REPORTS_PER_HOUR` for this user (then it is recorded
    /// and should be announced); beyond the cap it is dropped silently, but
    /// the session is still ended. A gone session is `Err(SessionInvalid)`,
    /// so one session reports at most once.
    pub async fn report_tamper(&self, user_id: i64, sid: &str, kind: &str) -> Result<bool, AuthError> {
        lock::validate_tamper_kind(kind)?;
        let now = now_ms();
        let mut tx = self.pool.begin().await?;
        let row: Option<(bool,)> = sqlx::query_as("select lock_enabled from users where id = $1 for update")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some((true,)) = row else {
            return Err(AuthError::LockNotEnabled);
        };
        lock_live_session(&mut tx, user_id, sid).await?;

        sqlx::query("update users set lock_failed_attempts = 0, lock_locked_until = $1 where id = $2")
            .bind(now + lock::LOCKOUT_MS)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from lock_sessions where sid = $1 and user_id = $2")
            .bind(sid)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

        let (recent,): (i64,) =
            sqlx::query_as("select count(*) from lock_tamper_events where user_id = $1 and created_at_ms > $2")
                .bind(user_id)
                .bind(now - 3_600_000)
                .fetch_one(&mut *tx)
                .await?;
        let report = recent < lock::TAMPER_REPORTS_PER_HOUR;
        if report {
            sqlx::query("insert into lock_tamper_events (id, user_id, kind, created_at_ms) values ($1, $2, $3, $4)")
                .bind(self.ids.next_id())
                .bind(user_id)
                .bind(kind)
                .bind(now)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(report)
    }

    pub async fn verify_account_password(&self, user_id: i64, password: &str) -> Result<(), AuthError> {
        let row: Option<(String,)> = sqlx::query_as("select password_hash from users where id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        let (hash,) = row.ok_or(AuthError::InvalidCredentials)?;
        password::verify(password, &hash)?;
        Ok(())
    }

    pub fn verify_token(&self, token: &str) -> Result<Claims, AuthError> {
        jwt::verify(&self.jwt_secret, token)
    }

    pub async fn find_by_username(&self, username: &str) -> Result<Option<UserSummary>, AuthError> {
        let row: Option<UserRow> = sqlx::query_as(
            "select id, username, handle, bio, active_avatar_media_id from users where username = $1 and not is_system",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(UserRow::into_summary))
    }

    pub async fn find_by_id(&self, user_id: i64) -> Result<Option<UserSummary>, AuthError> {
        let row: Option<UserRow> = sqlx::query_as(
            "select id, username, handle, bio, active_avatar_media_id from users where id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(UserRow::into_summary))
    }

    /// Matches on `username` OR the public `handle` — a caller typing
    /// "@alice" should find the same person as typing "alice" (stripping
    /// the leading `@`, if any, is the HTTP layer's job, not this query's).
    pub async fn search_users(&self, query: &str, exclude_user_id: i64, limit: i64) -> Result<Vec<UserSummary>, AuthError> {
        // Escape ILIKE wildcards so a literal `%`/`_` in the query doesn't act as one.
        let escaped = query.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
        let pattern = format!("{escaped}%");
        let rows: Vec<UserRow> = sqlx::query_as(
            "select id, username, handle, bio, active_avatar_media_id from users
             where (username ilike $1 or handle ilike $1) and id != $2 and not is_system
             order by username limit $3",
        )
        .bind(pattern)
        .bind(exclude_user_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(UserRow::into_summary).collect())
    }

    /// Batch username lookup by id — used to compose group system-message
    /// text ("Alice added Bob and Carol") server-side from ids the caller
    /// already validated as real members, rather than trusting any
    /// client-supplied display name.
    pub async fn usernames_for_ids(&self, ids: &[i64]) -> Result<Vec<UserSummary>, AuthError> {
        let rows: Vec<UserRow> = sqlx::query_as(
            "select id, username, handle, bio, active_avatar_media_id from users where id = any($1)",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(UserRow::into_summary).collect())
    }

    /// Sets (or, with `None`, clears) the caller's bio. Length is validated
    /// here (≤500 chars, same cap the client-side composer enforces) rather
    /// than left to a DB constraint.
    pub async fn set_bio(&self, user_id: i64, bio: Option<&str>) -> Result<(), AuthError> {
        if let Some(bio) = bio
            && bio.chars().count() > 500
        {
            return Err(AuthError::BioTooLong);
        }
        sqlx::query("update users set bio = $1 where id = $2")
            .bind(bio)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Sets (or, with `None`, clears) the caller's public `@handle`.
    /// Format is validated here rather than left to a DB constraint: 3-32
    /// chars, lowercase ascii letters/digits/underscore, must start with a
    /// letter — the same shape Telegram-style handles use.
    pub async fn set_handle(&self, user_id: i64, handle: Option<&str>) -> Result<(), AuthError> {
        if let Some(handle) = handle
            && !is_valid_handle(handle)
        {
            return Err(AuthError::InvalidHandle);
        }
        sqlx::query("update users set handle = $1 where id = $2")
            .bind(handle)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|err| {
                if is_unique_violation(&err) {
                    AuthError::HandleTaken
                } else {
                    AuthError::Database(err)
                }
            })?;
        Ok(())
    }

    /// Adds a photo to the caller's gallery and makes it the active one —
    /// uploading a new photo is the common "I want this to be my avatar
    /// now" action; switching back to an older one is a separate explicit
    /// `set_active_avatar` call.
    pub async fn add_avatar(&self, user_id: i64, media_id: i64) -> Result<(), AuthError> {
        let id = self.ids.next_id();
        let created_at_ms = now_ms();
        let mut tx = self.pool.begin().await?;
        sqlx::query("insert into user_avatars (id, user_id, media_id, created_at_ms) values ($1, $2, $3, $4)")
            .bind(id)
            .bind(user_id)
            .bind(media_id)
            .bind(created_at_ms)
            .execute(&mut *tx)
            .await?;
        sqlx::query("update users set active_avatar_media_id = $1 where id = $2")
            .bind(media_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_avatars(&self, user_id: i64) -> Result<Vec<AvatarSummary>, AuthError> {
        let rows: Vec<(i64, i64, Option<i64>)> = sqlx::query_as(
            "select ua.media_id, ua.created_at_ms, u.active_avatar_media_id
             from user_avatars ua
             join users u on u.id = ua.user_id
             where ua.user_id = $1
             order by ua.id desc",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(media_id, created_at_ms, active_media_id)| AvatarSummary {
                media_id,
                is_active: active_media_id == Some(media_id),
                created_at_ms,
            })
            .collect())
    }

    /// `Ok(false)` if `media_id` isn't actually one of this user's own
    /// gallery photos — callers should treat that the same as "not found".
    pub async fn set_active_avatar(&self, user_id: i64, media_id: i64) -> Result<bool, AuthError> {
        let owns: Option<(i32,)> =
            sqlx::query_as("select 1 from user_avatars where user_id = $1 and media_id = $2")
                .bind(user_id)
                .bind(media_id)
                .fetch_optional(&self.pool)
                .await?;
        if owns.is_none() {
            return Ok(false);
        }
        sqlx::query("update users set active_avatar_media_id = $1 where id = $2")
            .bind(media_id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(true)
    }

    /// Removes a photo from the gallery. If it was the active one, the
    /// next-most-recent remaining photo (if any) becomes active instead —
    /// deleting your current avatar shouldn't silently leave you with a
    /// broken reference, nor should it require a separate follow-up call.
    pub async fn delete_avatar(&self, user_id: i64, media_id: i64) -> Result<(), AuthError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("delete from user_avatars where user_id = $1 and media_id = $2")
            .bind(user_id)
            .bind(media_id)
            .execute(&mut *tx)
            .await?;

        let was_active: Option<(i64,)> =
            sqlx::query_as("select active_avatar_media_id from users where id = $1 and active_avatar_media_id = $2")
                .bind(user_id)
                .bind(media_id)
                .fetch_optional(&mut *tx)
                .await?;
        if was_active.is_some() {
            let fallback: Option<(i64,)> = sqlx::query_as(
                "select media_id from user_avatars where user_id = $1 order by id desc limit 1",
            )
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
            sqlx::query("update users set active_avatar_media_id = $1 where id = $2")
                .bind(fallback.map(|(id,)| id))
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Kept separate from `UserSummary`/`UserView` so `lock_enabled` is
    /// never exposed by a lookup of another user (`/users/lookup`,
    /// `/users/search`) — only the caller's own `/me` response may see it.
    pub async fn find_security_info(&self, user_id: i64) -> Result<Option<SecurityInfo>, AuthError> {
        let row: Option<(bool, Option<String>, i32)> =
            sqlx::query_as("select lock_enabled, email, lock_idle_seconds from users where id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(lock_enabled, email, lock_idle_seconds)| SecurityInfo {
            lock_enabled,
            email,
            lock_idle_seconds,
        }))
    }

    /// Per-user auto-lock time in seconds, `IDLE_SECONDS_RANGE`
    /// (10 s .. 30 days). Allowed whether or not the lock is on.
    pub async fn set_lock_idle_seconds(&self, user_id: i64, seconds: i64) -> Result<(), AuthError> {
        if !lock::IDLE_SECONDS_RANGE.contains(&seconds) {
            return Err(AuthError::InvalidIdleSeconds);
        }
        sqlx::query("update users set lock_idle_seconds = $1 where id = $2")
            .bind(seconds as i32)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Legacy form: minutes in `IDLE_MINUTES_RANGE` (1..=300), stored as
    /// seconds. The old `lock_idle_minutes` column is no longer written.
    pub async fn set_lock_idle_minutes(&self, user_id: i64, minutes: i64) -> Result<(), AuthError> {
        if !lock::IDLE_MINUTES_RANGE.contains(&minutes) {
            return Err(AuthError::InvalidIdleMinutes);
        }
        self.set_lock_idle_seconds(user_id, minutes * 60).await
    }

    /// Minimal shape-only validation (non-empty, has `@` and `.`, ≤254
    /// chars) — this app never sends real email, so there's no delivery
    /// feedback loop to catch a malformed address anyway.
    ///
    /// When the lock is on, pointing the recovery email at an address the
    /// bearer token holder controls is equivalent to resetting the PIN
    /// without ever guessing it — so changing it then requires the current
    /// passcode, verified through the same shared attempt counter
    /// `verify_passcode` already enforces for `/verify`/`/disable`.
    /// `sid` is required only when the lock is on (the PIN check needs a
    /// live device session); `Err(SessionInvalid)` otherwise.
    pub async fn set_email(
        &self,
        user_id: i64,
        sid: Option<&str>,
        email: Option<&str>,
        current_passcode: Option<&str>,
    ) -> Result<PasscodeVerifyOutcome, AuthError> {
        if let Some(email) = email
            && !is_valid_email(email)
        {
            return Err(AuthError::InvalidEmail);
        }

        let lock_enabled = self
            .find_security_info(user_id)
            .await?
            .map(|security| security.lock_enabled)
            .unwrap_or(false);
        if lock_enabled {
            let Some(current_passcode) = current_passcode else {
                return Err(AuthError::PasscodeRequired);
            };
            let sid = sid.ok_or(AuthError::SessionInvalid)?;
            match self.verify_passcode(user_id, sid, current_passcode).await? {
                PasscodeVerifyOutcome::Ok => {}
                other => return Ok(other),
            }
        }

        sqlx::query("update users set email = $1 where id = $2")
            .bind(email)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|err| {
                if is_unique_violation(&err) {
                    AuthError::EmailTaken
                } else {
                    AuthError::Database(err)
                }
            })?;
        Ok(PasscodeVerifyOutcome::Ok)
    }

    /// Always `Ok(())` whether or not `email` matches a user — the HTTP
    /// layer reports the same `{"sent": true}` either way, so there's no
    /// enumeration signal for an attacker probing which emails are
    /// registered.
    pub async fn request_passcode_recovery(&self, email: &str) -> Result<(), AuthError> {
        let row: Option<(i64,)> = sqlx::query_as("select id from users where email = $1")
            .bind(email)
            .fetch_optional(&self.pool)
            .await?;
        if let Some((user_id,)) = row {
            let token = lock::generate_recovery_token();
            let id = self.ids.next_id();
            let created_at_ms = now_ms();
            sqlx::query(
                "insert into lock_reset_tokens (id, user_id, token_hash, expires_at_ms, used_at_ms, created_at_ms) values ($1, $2, $3, $4, null, $5)",
            )
            .bind(id)
            .bind(user_id)
            .bind(lock::hash_recovery_token(&token))
            .bind(created_at_ms + lock::RECOVERY_TOKEN_TTL_MS)
            .bind(created_at_ms)
            .execute(&self.pool)
            .await?;
            tracing::info!(%email, %token, "passcode recovery token (stand-in for emailing it)");
        }
        Ok(())
    }

    pub async fn confirm_passcode_recovery(&self, token: &str, new_passcode: &str) -> Result<(), AuthError> {
        lock::validate_passcode(new_passcode)?;
        let token_hash = lock::hash_recovery_token(token);
        let row: Option<(i64, i64, i64)> = sqlx::query_as(
            "select id, user_id, expires_at_ms from lock_reset_tokens where token_hash = $1 and used_at_ms is null",
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some((token_id, user_id, expires_at_ms)) = row else {
            return Err(AuthError::RecoveryTokenInvalid);
        };
        if expires_at_ms <= lock::now_ms() {
            return Err(AuthError::RecoveryTokenInvalid);
        }

        let hash = password::hash(new_passcode)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "update users set lock_passcode_hash = $1, lock_enabled = true, lock_failed_attempts = 0, lock_locked_until = null where id = $2",
        )
        .bind(&hash)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("update lock_reset_tokens set used_at_ms = $1 where id = $2")
            .bind(lock::now_ms())
            .bind(token_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Every PIN check goes through here, always on behalf of one device
    /// session (`sid`). Locks the user's row for the duration of the
    /// check-then-update (`for update` inside a transaction) so concurrent
    /// calls serialize instead of racing the read-then-write on
    /// `lock_failed_attempts` — without this, N parallel requests can each
    /// read the same pre-increment count and all slip past the lockout.
    ///
    /// A missing session row is `Err(SessionInvalid)` before any lockout or
    /// PIN check (no oracle, counter untouched). Success resets the counter
    /// and unlocks the session for `SESSION_IDLE_MS`; the `MAX_FAILED_
    /// ATTEMPTS`th miss deletes the session row (`ForceLogout`).
    pub async fn verify_passcode(
        &self,
        user_id: i64,
        sid: &str,
        passcode: &str,
    ) -> Result<PasscodeVerifyOutcome, AuthError> {
        lock::validate_passcode(passcode)?;

        let mut tx = self.pool.begin().await?;
        let row: Option<(Option<String>, bool, i32, Option<i64>)> = sqlx::query_as(
            "select lock_passcode_hash, lock_enabled, lock_failed_attempts, lock_locked_until from users where id = $1 for update",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((Some(hash), true, failed_attempts, locked_until)) = row else {
            return Err(AuthError::LockNotEnabled);
        };
        lock_live_session(&mut tx, user_id, sid).await?;

        if let Some(ms) = locked_until
            && ms > lock::now_ms()
        {
            return Ok(PasscodeVerifyOutcome::LockedOut { retry_after_ms: ms - lock::now_ms() });
        }

        if password::verify(passcode, &hash).is_ok() {
            sqlx::query("update users set lock_failed_attempts = 0, lock_locked_until = null where id = $1")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
            unlock_session(&mut tx, user_id, sid).await?;
            tx.commit().await?;
            return Ok(PasscodeVerifyOutcome::Ok);
        }

        let outcome = record_failed_attempt(&mut tx, user_id, sid, failed_attempts).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    /// Turns the lock on or changes the PIN. Needs a live device session
    /// (`Err(SessionInvalid)` otherwise), which is unlocked on success so
    /// the device that just typed the PIN isn't locked on the spot.
    pub async fn setup_passcode(
        &self,
        user_id: i64,
        sid: &str,
        new_passcode: &str,
        current_passcode: Option<&str>,
    ) -> Result<PasscodeVerifyOutcome, AuthError> {
        lock::validate_passcode(new_passcode)?;

        let already_enabled: Option<(bool,)> =
            sqlx::query_as("select lock_enabled from users where id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        if already_enabled.map(|(enabled,)| enabled).unwrap_or(false) {
            let Some(current_passcode) = current_passcode else {
                return Err(AuthError::PasscodeRequired);
            };
            match self.verify_passcode(user_id, sid, current_passcode).await? {
                PasscodeVerifyOutcome::Ok => {}
                other => return Ok(other),
            }
        }

        let hash = password::hash(new_passcode)?;
        let mut tx = self.pool.begin().await?;
        lock_live_session(&mut tx, user_id, sid).await?;
        sqlx::query(
            "update users set lock_passcode_hash = $1, lock_enabled = true, lock_failed_attempts = 0, lock_locked_until = null where id = $2",
        )
        .bind(&hash)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        unlock_session(&mut tx, user_id, sid).await?;
        tx.commit().await?;
        Ok(PasscodeVerifyOutcome::Ok)
    }

    pub async fn disable_passcode(
        &self,
        user_id: i64,
        sid: &str,
        current_passcode: &str,
    ) -> Result<PasscodeVerifyOutcome, AuthError> {
        match self.verify_passcode(user_id, sid, current_passcode).await? {
            PasscodeVerifyOutcome::Ok => {}
            other => return Ok(other),
        }
        sqlx::query(
            "update users set lock_passcode_hash = null, lock_enabled = false, lock_failed_attempts = 0, lock_locked_until = null where id = $1",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(PasscodeVerifyOutcome::Ok)
    }
}

/// Row-locks the caller's device session inside `tx`, or
/// `Err(SessionInvalid)` if it no longer exists (force-logged-out).
async fn lock_live_session(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: i64,
    sid: &str,
) -> Result<(), AuthError> {
    let row: Option<(i32,)> = sqlx::query_as("select 1 from lock_sessions where sid = $1 and user_id = $2 for update")
        .bind(sid)
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?;
    row.map(|_| ()).ok_or(AuthError::SessionInvalid)
}

async fn unlock_session(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: i64,
    sid: &str,
) -> Result<(), AuthError> {
    sqlx::query("update lock_sessions set unlocked_until_ms = $3 where sid = $1 and user_id = $2")
        .bind(sid)
        .bind(user_id)
        .bind(now_ms() + lock::SESSION_IDLE_MS)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Shared failure path for every lock credential check (PIN or account
/// password), always for one device session: bumps `lock_failed_attempts`;
/// on the `MAX_FAILED_ATTEMPTS`th miss resets it, starts a `LOCKOUT_MS`
/// lockout and deletes the session row -> `ForceLogout` (that token can
/// never be unlocked again). Runs inside the caller's `for update` tx.
async fn record_failed_attempt(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: i64,
    sid: &str,
    failed_attempts: i32,
) -> Result<PasscodeVerifyOutcome, AuthError> {
    let new_attempts = failed_attempts + 1;
    if new_attempts >= lock::MAX_FAILED_ATTEMPTS {
        let locked_until = lock::now_ms() + lock::LOCKOUT_MS;
        sqlx::query("update users set lock_failed_attempts = 0, lock_locked_until = $1 where id = $2")
            .bind(locked_until)
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
        sqlx::query("delete from lock_sessions where sid = $1 and user_id = $2")
            .bind(sid)
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
        Ok(PasscodeVerifyOutcome::ForceLogout)
    } else {
        sqlx::query("update users set lock_failed_attempts = $1 where id = $2")
            .bind(new_attempts)
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
        Ok(PasscodeVerifyOutcome::WrongPasscode {
            attempts_remaining: (lock::MAX_FAILED_ATTEMPTS - new_attempts) as u32,
        })
    }
}

type UserRow = (i64, String, Option<String>, Option<String>, Option<i64>);

trait IntoUserSummary {
    fn into_summary(self) -> UserSummary;
}

impl IntoUserSummary for UserRow {
    fn into_summary(self) -> UserSummary {
        let (user_id, username, handle, bio, active_avatar_media_id) = self;
        UserSummary {
            user_id,
            username,
            handle,
            bio,
            active_avatar_media_id,
        }
    }
}

fn is_valid_handle(handle: &str) -> bool {
    let mut chars = handle.chars();
    let Some(first) = chars.next() else { return false };
    if !first.is_ascii_lowercase() {
        return false;
    }
    (3..=32).contains(&handle.len())
        && handle.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_valid_email(email: &str) -> bool {
    !email.is_empty() && email.chars().count() <= 254 && email.contains('@') && email.contains('.')
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(
        err.as_database_error().and_then(|db_err| db_err.code()),
        Some(code) if code == "23505"
    )
}
