#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("username already taken")]
    UsernameTaken,
    #[error("handle already taken")]
    HandleTaken,
    #[error("invalid handle")]
    InvalidHandle,
    #[error("bio must be 500 characters or fewer")]
    BioTooLong,
    #[error("invalid username or password")]
    InvalidCredentials,
    #[error("invalid or expired token")]
    InvalidToken,
    #[error("password must be at least 8 characters")]
    WeakPassword,
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("internal error: {0}")]
    Internal(String),
    #[error("passcode must be 4-32 characters, not only spaces, with no control characters")]
    InvalidPasscode,
    #[error("current passcode required")]
    PasscodeRequired,
    #[error("passcode lock is not enabled")]
    LockNotEnabled,
    #[error("invalid email address")]
    InvalidEmail,
    #[error("email already in use")]
    EmailTaken,
    #[error("recovery token is invalid or expired")]
    RecoveryTokenInvalid,
    #[error("idle_minutes must be between 1 and 300")]
    InvalidIdleMinutes,
    #[error("idle_seconds must be between 10 and 2592000")]
    InvalidIdleSeconds,
    #[error("kind must be 1-64 characters with no control characters")]
    InvalidTamperKind,
    #[error("no such session")]
    SessionNotFound,
    #[error("device session is no longer valid; log in again")]
    SessionInvalid,
}
