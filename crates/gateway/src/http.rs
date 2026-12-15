use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Json, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chat_auth::AuthError;
use chat_proto::chat::v1::envelope::Payload;
use chat_proto::chat::v1::{Envelope, MessageCreated, Op};
use serde::{Deserialize, Serialize};

use crate::media;
use crate::security_notice::{self, Credential, RequestMeta};
use crate::state::AppState;
use crate::ws::publish_to_chat;

// Snowflake IDs are 64-bit and routinely exceed Number.MAX_SAFE_INTEGER
// (2^53). Returned as JSON numbers they'd get silently rounded by every JS
// client's JSON.parse, so every ID crossing this HTTP boundary — in either
// direction — is a string. The WS/protobuf side doesn't have this problem
// (binary varints, decoded as bigint), only this JSON surface does.

#[derive(Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub user_id: String,
    pub token: String,
}

pub async fn register(State(state): State<Arc<AppState>>, Json(body): Json<Credentials>) -> Response {
    match state.auth.register(&body.username, &body.password).await {
        Ok((user_id, token)) => (
            StatusCode::CREATED,
            Json(AuthResponse {
                user_id: user_id.to_string(),
                token,
            }),
        )
            .into_response(),
        Err(err) => auth_error_response(err),
    }
}

/// Every successful login also posts a "New login" notice, tied to the new
/// session's `sid`, into the user's Notifications chat (with "Terminate" /
/// "It's me" actions on the client). Register does not.
pub async fn login(State(state): State<Arc<AppState>>, meta: RequestMeta, Json(body): Json<Credentials>) -> Response {
    match state.auth.login(&body.username, &body.password).await {
        Ok((user_id, token, sid)) => {
            let text = security_notice::new_login_text(&meta, security_notice::now_ms());
            security_notice::post_session_notice(&state, user_id, text, &sid, "login").await;
            Json(AuthResponse {
                user_id: user_id.to_string(),
                token,
            })
            .into_response()
        }
        Err(err) => auth_error_response(err),
    }
}

pub(crate) async fn notify_new_chat(state: &Arc<AppState>, chat_id: i64, member_ids: &[i64]) {
    for member_id in member_ids {
        let subject = format!("user.{member_id}.new_chat");
        if let Err(err) = state.nats.publish(subject.clone(), chat_id.to_string().into()).await {
            tracing::warn!(?err, %subject, "failed to notify member of new chat");
        }
    }
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

pub(crate) fn auth_error_response(err: AuthError) -> Response {
    let status = match err {
        AuthError::UsernameTaken | AuthError::HandleTaken => StatusCode::CONFLICT,
        AuthError::InvalidCredentials | AuthError::InvalidToken | AuthError::SessionInvalid => StatusCode::UNAUTHORIZED,
        AuthError::WeakPassword | AuthError::InvalidHandle | AuthError::BioTooLong => StatusCode::BAD_REQUEST,
        AuthError::InvalidPasscode | AuthError::PasscodeRequired | AuthError::LockNotEnabled => StatusCode::BAD_REQUEST,
        AuthError::InvalidTamperKind => StatusCode::BAD_REQUEST,
        AuthError::SessionNotFound => StatusCode::NOT_FOUND,
        AuthError::InvalidEmail | AuthError::RecoveryTokenInvalid
        | AuthError::InvalidIdleMinutes
        | AuthError::InvalidIdleSeconds => {
            StatusCode::BAD_REQUEST
        }
        AuthError::EmailTaken => StatusCode::CONFLICT,
        AuthError::Database(_) | AuthError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, err.to_string()).into_response()
}

#[derive(Deserialize)]
pub struct CreateDirectChat {
    pub with_user_id: String,
}

#[derive(Serialize)]
pub struct ChatResponse {
    pub chat_id: String,
}

pub async fn create_direct_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateDirectChat>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    let Ok(with_user_id) = body.with_user_id.parse::<i64>() else {
        return (StatusCode::BAD_REQUEST, "with_user_id must be a numeric id").into_response();
    };
    // The system sender only ever writes into Notifications chats.
    if with_user_id == chat_service::SYSTEM_USER_ID {
        return StatusCode::FORBIDDEN.into_response();
    }

    match state.chat.is_blocked(user_id, with_user_id).await {
        Ok(true) => return (StatusCode::FORBIDDEN, "blocked").into_response(),
        Ok(false) => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }

    match state.chat.get_or_create_direct_chat(user_id, with_user_id).await {
        Ok(chat_id) => {
            // Tells any already-connected sockets for either member to
            // subscribe to this chat's NATS subject — without this, a
            // connection opened before the chat existed never learns about
            // it (it only snapshots memberships once, at `Hello`), so the
            // other side wouldn't see messages until they reconnect.
            notify_new_chat(&state, chat_id, &[user_id, with_user_id]).await;
            Json(ChatResponse {
                chat_id: chat_id.to_string(),
            })
            .into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Idempotent, like `/chats/direct` — always returns the same chat_id for
/// this caller, creating it the first time it's asked for.
pub async fn get_or_create_saved_messages(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.get_or_create_saved_messages(user_id).await {
        Ok(chat_id) => Json(ChatResponse {
            chat_id: chat_id.to_string(),
        })
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// `POST /chats/notifications` — the caller's read-only Notifications chat,
/// created on first call (idempotent, like `/chats/saved`).
pub async fn get_or_create_notifications_chat(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.get_or_create_notifications_chat(user_id).await {
        Ok((chat_id, _)) => Json(ChatResponse {
            chat_id: chat_id.to_string(),
        })
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub struct TamperBody {
    pub kind: String,
}

/// `POST /security/lock/tamper {"kind": "..."}` — the client caught an
/// attempt to get past the lock screen. Allowed while locked; needs a live
/// device session (401 otherwise, so a session reports at most once). Ends
/// the session, closes its sockets (4423), starts the 30 s lockout and
/// posts a notice (at most 5 per user per hour; beyond that dropped
/// silently). 204; 400 for a bad `kind` or the lock being off.
pub async fn report_lock_tamper(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    meta: RequestMeta,
    Json(body): Json<TamperBody>,
) -> Response {
    let (user_id, sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match state.auth.report_tamper(user_id, &sid, &body.kind).await {
        Ok(announce) => {
            crate::ws::publish_session_locked(&state, user_id, &sid).await;
            if announce {
                let text = security_notice::tamper_text(&body.kind, &meta, security_notice::now_ms());
                security_notice::post(&state, user_id, text).await;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => auth_error_response(err),
    }
}

/// `POST /security/sessions/{sid}/confirm` — "It's me" on a New-login
/// notice. 204; 404 if the caller has no notice for `sid`. A notice that
/// was already terminated stays terminated.
pub async fn confirm_session(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(sid): Path<String>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.auth.confirm_session_notice(user_id, &sid).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => auth_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct TerminateBody {
    pub password: String,
}

/// `POST /security/sessions/{sid}/terminate {"password"}` — "Terminate" on
/// a New-login notice. 200 `{"ok":true}`: that session is ended (its token
/// gets 401 everywhere, its sockets close with 4401). Wrong password:
/// `{"ok":false,"reason":"wrong_password","attempts_remaining":n}`, sharing
/// the lock failure counter; the 3rd miss force-logs-out the *caller*
/// (`force_logout`, notice posted). 404 for a sid that isn't the caller's.
pub async fn terminate_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    meta: RequestMeta,
    Path(target_sid): Path<String>,
    Json(body): Json<TerminateBody>,
) -> Response {
    let (user_id, sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match state.auth.terminate_session(user_id, &sid, &target_sid, &body.password).await {
        Ok(chat_auth::PasscodeVerifyOutcome::Ok) => {
            crate::ws::publish_session_terminated(&state, user_id, &target_sid).await;
            (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
        }
        Ok(chat_auth::PasscodeVerifyOutcome::WrongPasscode { attempts_remaining }) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": false, "reason": "wrong_password", "attempts_remaining": attempts_remaining })),
        )
            .into_response(),
        Ok(outcome) => lock_outcome_response(&state, user_id, Some(&sid), Credential::Password, &meta, outcome).await,
        Err(err) => auth_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct CreateGroupChat {
    pub title: String,
    pub description: Option<String>,
    pub avatar_media_id: Option<String>,
    pub member_user_ids: Vec<String>,
}

/// "Alice", "Alice and Bob", "Alice, Bob, and Carol" — the small
/// comma-plus-"and" join every system-message sentence below uses to list
/// the people involved.
fn join_names(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        _ => {
            let (last, rest) = names.split_last().expect("non-empty slice");
            format!("{}, and {last}", rest.join(", "))
        }
    }
}

/// Builds a `MessageCreated{ kind: "system" }` envelope from an already-
/// persisted system message and broadcasts it to the chat's NATS subject —
/// the same delivery path `ws::handle_send_message` uses, just invoked from
/// the HTTP side for group creation, where there's no open WS frame to
/// react to in the first place.
pub(crate) async fn broadcast_system_message(state: &Arc<AppState>, message: chat_service::Message) {
    let envelope = Envelope {
        op: Op::MessageCreated as i32,
        seq: 0,
        payload: Some(Payload::MessageCreated(MessageCreated {
            id: message.id as u64,
            chat_id: message.chat_id as u64,
            author_id: message.author_id as u64,
            text: message.text,
            created_at_ms: message.created_at_ms,
            client_nonce: String::new(),
            media: None,
            reply_to_id: 0,
            reply_preview: None,
            forwarded_from: None,
            kind: message.kind,
            media_group_id: 0,
        })),
    };
    if let Err(err) = publish_to_chat(state, message.chat_id, &envelope).await {
        tracing::warn!(?err, chat_id = message.chat_id, "failed to broadcast group system message");
    }
}

/// Creates a group chat: the caller becomes its owner, every id in
/// `member_user_ids` joins as a plain member. A "<creator> created the
/// group and added <names>" system message is persisted and broadcast, and
/// every member (including the creator, for consistency with how
/// `create_direct_chat` already notifies both sides) gets a `new_chat`
/// ping so an already-open session picks it up without reconnecting.
pub async fn create_group_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateGroupChat>,
) -> Response {
    let claims = match bearer_claims(&headers, &state.auth) {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    let creator_id = claims.user_id;

    let title = body.title.trim();
    if title.is_empty() {
        return (StatusCode::BAD_REQUEST, "title is required").into_response();
    }
    let description = body.description.as_deref().map(str::trim).filter(|d| !d.is_empty());

    let avatar_media_id = match body.avatar_media_id.map(|id| id.parse::<i64>()) {
        Some(Ok(id)) => Some(id),
        Some(Err(_)) => return (StatusCode::BAD_REQUEST, "avatar_media_id must be a numeric id").into_response(),
        None => None,
    };

    let mut member_ids = Vec::new();
    for raw in &body.member_user_ids {
        let Ok(id) = raw.parse::<i64>() else {
            return (StatusCode::BAD_REQUEST, "member_user_ids must be numeric ids").into_response();
        };
        if id != creator_id && !member_ids.contains(&id) {
            member_ids.push(id);
        }
    }

    for &member_id in &member_ids {
        match state.chat.is_blocked(creator_id, member_id).await {
            Ok(true) => return (StatusCode::FORBIDDEN, "blocked").into_response(),
            Ok(false) => {}
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    let chat_id = match state
        .chat
        .create_group_chat(creator_id, title, description, avatar_media_id, &member_ids)
        .await
    {
        Ok(chat_id) => chat_id,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let member_names = match state.auth.usernames_for_ids(&member_ids).await {
        Ok(users) => users.into_iter().map(|u| u.username).collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    };
    let body_text = if member_names.is_empty() {
        format!("{} created the group", claims.username)
    } else {
        format!("{} created the group and added {}", claims.username, join_names(&member_names))
    };
    match state.chat.insert_system_message(chat_id, creator_id, body_text).await {
        Ok(message) => broadcast_system_message(&state, message).await,
        Err(err) => tracing::warn!(?err, chat_id, "failed to persist group-created system message"),
    }

    let mut all_member_ids = member_ids;
    all_member_ids.push(creator_id);
    notify_new_chat(&state, chat_id, &all_member_ids).await;

    Json(ChatResponse {
        chat_id: chat_id.to_string(),
    })
    .into_response()
}

#[derive(Deserialize)]
pub struct CreateChannelChat {
    pub title: String,
    pub description: Option<String>,
    pub avatar_media_id: Option<String>,
    pub handle: Option<String>,
    #[serde(default)]
    pub member_user_ids: Vec<String>,
}

fn chat_error_response(err: chat_service::ChatError) -> Response {
    use chat_service::ChatError;
    match err {
        ChatError::HandleTaken => (StatusCode::CONFLICT, "handle already taken").into_response(),
        ChatError::InvalidHandle => (
            StatusCode::BAD_REQUEST,
            "handle must be 3-32 lowercase letters, digits, or underscores, starting with a letter",
        )
            .into_response(),
        ChatError::NotOwner => (StatusCode::FORBIDDEN, "only the owner can do that").into_response(),
        ChatError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Creates a channel: the caller becomes its owner, every id in
/// `member_user_ids` joins as a plain subscriber (`member_user_ids` may be
/// empty — unlike a group, a channel can start with zero subscribers). An
/// optional public `@handle` can be set at creation time, same validation
/// as a user's own handle. Otherwise identical to `create_group_chat`: same
/// system-message + `notify_new_chat` sequence.
pub async fn create_channel_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateChannelChat>,
) -> Response {
    let claims = match bearer_claims(&headers, &state.auth) {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    let creator_id = claims.user_id;

    let title = body.title.trim();
    if title.is_empty() {
        return (StatusCode::BAD_REQUEST, "title is required").into_response();
    }
    let description = body.description.as_deref().map(str::trim).filter(|d| !d.is_empty());
    let handle = body.handle.as_deref().map(|h| h.trim_start_matches('@')).filter(|h| !h.is_empty());

    let avatar_media_id = match body.avatar_media_id.map(|id| id.parse::<i64>()) {
        Some(Ok(id)) => Some(id),
        Some(Err(_)) => return (StatusCode::BAD_REQUEST, "avatar_media_id must be a numeric id").into_response(),
        None => None,
    };

    let mut member_ids = Vec::new();
    for raw in &body.member_user_ids {
        let Ok(id) = raw.parse::<i64>() else {
            return (StatusCode::BAD_REQUEST, "member_user_ids must be numeric ids").into_response();
        };
        if id != creator_id && !member_ids.contains(&id) {
            member_ids.push(id);
        }
    }

    for &member_id in &member_ids {
        match state.chat.is_blocked(creator_id, member_id).await {
            Ok(true) => return (StatusCode::FORBIDDEN, "blocked").into_response(),
            Ok(false) => {}
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    let chat_id = match state
        .chat
        .create_channel_chat(creator_id, title, description, avatar_media_id, handle, &member_ids)
        .await
    {
        Ok(chat_id) => chat_id,
        Err(err) => return chat_error_response(err),
    };

    let member_names = match state.auth.usernames_for_ids(&member_ids).await {
        Ok(users) => users.into_iter().map(|u| u.username).collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    };
    let body_text = if member_names.is_empty() {
        format!("{} created the channel", claims.username)
    } else {
        format!("{} created the channel and added {}", claims.username, join_names(&member_names))
    };
    match state.chat.insert_system_message(chat_id, creator_id, body_text).await {
        Ok(message) => broadcast_system_message(&state, message).await,
        Err(err) => tracing::warn!(?err, chat_id, "failed to persist channel-created system message"),
    }

    let mut all_member_ids = member_ids;
    all_member_ids.push(creator_id);
    notify_new_chat(&state, chat_id, &all_member_ids).await;

    Json(ChatResponse {
        chat_id: chat_id.to_string(),
    })
    .into_response()
}

#[derive(Deserialize)]
pub struct SetChannelHandleRequest {
    pub handle: Option<String>,
}

pub async fn set_channel_handle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(chat_id): Path<i64>,
    Json(body): Json<SetChannelHandleRequest>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    let handle = body.handle.as_deref().map(|h| h.trim_start_matches('@'));
    match state.chat.set_channel_handle(chat_id, user_id, handle.filter(|h| !h.is_empty())).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => chat_error_response(err),
    }
}

/// Owner-only. `user_id` in the path is the member being promoted to admin
/// (able to post in the channel, same as the owner) — 404 if they're not
/// currently an active member.
/// Broadcasts "<target> is now a channel admin"/"<target> is no longer a
/// channel admin" after a successful promote/demote — the same system-
/// message path group/channel creation and joining already use. This is
/// also how the *target's own* already-open session learns its role (and
/// therefore whether it can post) just changed, without it having to
/// reconnect or reload — the WS dispatcher refreshes chat summaries on any
/// system message for a chat it already knows about.
async fn broadcast_role_change(state: &Arc<AppState>, chat_id: i64, target_user_id: i64, promoted: bool) {
    let username = match state.auth.usernames_for_ids(&[target_user_id]).await {
        Ok(users) => users.into_iter().next().map(|u| u.username),
        Err(_) => None,
    };
    let Some(username) = username else { return };
    let body_text = if promoted {
        format!("{username} is now a channel admin")
    } else {
        format!("{username} is no longer a channel admin")
    };
    match state.chat.insert_system_message(chat_id, target_user_id, body_text).await {
        Ok(message) => broadcast_system_message(state, message).await,
        Err(err) => tracing::warn!(?err, chat_id, "failed to persist role-change system message"),
    }
}

pub async fn promote_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, target_user_id)): Path<(i64, i64)>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.promote_member(chat_id, user_id, target_user_id).await {
        Ok(true) => {
            broadcast_role_change(&state, chat_id, target_user_id, true).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => chat_error_response(err),
    }
}

/// Owner-only — the inverse of `promote_member`, back to a plain subscriber.
pub async fn demote_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, target_user_id)): Path<(i64, i64)>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.demote_member(chat_id, user_id, target_user_id).await {
        Ok(true) => {
            broadcast_role_change(&state, chat_id, target_user_id, false).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => chat_error_response(err),
    }
}

#[derive(Serialize)]
pub struct ChannelPreviewView {
    pub chat_id: String,
    pub title: String,
    pub description: Option<String>,
    pub avatar_url: Option<String>,
    pub member_count: i64,
    pub handle: String,
}

/// Public lookup by `@handle` — any logged-in user, no membership required.
/// Only ever finds a channel that has chosen to set a public handle (see
/// `ChatService::find_channel_by_handle`); a private/invite-only channel
/// simply isn't reachable this way.
pub async fn find_channel_by_handle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Response {
    if bearer_user(&headers, &state.auth).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let handle = handle.trim_start_matches('@');
    match state.chat.find_channel_by_handle(handle).await {
        Ok(Some(preview)) => Json(ChannelPreviewView {
            chat_id: preview.chat_id.to_string(),
            title: preview.title,
            description: preview.description,
            avatar_url: preview.avatar_media_id.map(|id| state.media.avatar_url(id)),
            member_count: preview.member_count,
            handle: preview.handle,
        })
        .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Subscribes the caller to a public channel found via `find_channel_by_handle`
/// — 404 if `chat_id` isn't actually a public (handle-having) channel.
pub async fn join_channel(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(chat_id): Path<i64>) -> Response {
    let claims = match bearer_claims(&headers, &state.auth) {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    let user_id = claims.user_id;
    match state.chat.join_channel(chat_id, user_id).await {
        Ok(true) => {
            // So an already-open session (this user's other tabs/devices)
            // picks up the new subscription without reconnecting — same
            // ping `create_group_chat`/`create_channel_chat` send every
            // member for the same reason.
            notify_new_chat(&state, chat_id, &[user_id]).await;
            // A system notice broadcast to the channel's existing
            // subscribers (the same path group/channel creation already
            // uses) — this is also how an already-open owner/admin session
            // learns the subscriber count just changed, since nothing else
            // pings them when someone joins on their own via handle.
            let body_text = format!("{} joined the channel", claims.username);
            match state.chat.insert_system_message(chat_id, user_id, body_text).await {
                Ok(message) => broadcast_system_message(&state, message).await,
                Err(err) => tracing::warn!(?err, chat_id, "failed to persist channel-joined system message"),
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Serialize)]
pub struct AvatarUploadResponse {
    pub avatar_media_id: String,
}

/// Validates (real image decode, not just a declared Content-Type) and
/// optimizes an avatar image — see `media::optimize_avatar` — then stores
/// it under its own media id. Returned `avatar_media_id` is passed into
/// `POST /chats/group`'s `avatar_media_id` field; it isn't attached to a
/// group until that call succeeds, so an avatar uploaded but never used in
/// a successful group creation is simply orphaned on disk (no cleanup job
/// exists yet — same category of simplification as this repo's other
/// Phase 1 gaps).
pub async fn upload_group_avatar(State(state): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> Response {
    if bearer_user(&headers, &state.auth).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if body.len() > media::AVATAR_MAX_UPLOAD_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "avatar exceeds the 8 MB limit").into_response();
    }

    let optimized = match media::optimize_avatar(&body) {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::BAD_REQUEST, "that doesn't look like a valid image").into_response(),
    };

    let media_id = state.media_ids.next_id();
    if let Err(err) = state.media.store_avatar(media_id, &optimized).await {
        tracing::error!(?err, "failed to store group avatar");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    Json(AvatarUploadResponse {
        avatar_media_id: media_id.to_string(),
    })
    .into_response()
}

/// Unauthenticated by design — see `MediaStore::avatar_url`'s doc comment.
pub async fn serve_avatar(State(state): State<Arc<AppState>>, Path(media_id): Path<i64>) -> Response {
    match state.media.load_avatar(media_id).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "image/webp".to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                (header::CACHE_CONTROL, "public, max-age=86400".to_string()),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Serialize)]
pub struct AvatarView {
    pub media_id: String,
    pub avatar_url: String,
    pub is_active: bool,
    pub created_at_ms: i64,
}

/// Uploads a new photo into the caller's personal gallery and makes it
/// the active avatar — same validate/resize/WebP pipeline as
/// `upload_group_avatar`, just filed under the uploader's own gallery
/// (`chat_auth::AuthService::add_avatar`) instead of a group.
pub async fn upload_my_avatar(State(state): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    if body.len() > media::AVATAR_MAX_UPLOAD_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "avatar exceeds the 8 MB limit").into_response();
    }

    let optimized = match media::optimize_avatar(&body) {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::BAD_REQUEST, "that doesn't look like a valid image").into_response(),
    };

    let media_id = state.media_ids.next_id();
    if let Err(err) = state.media.store_avatar(media_id, &optimized).await {
        tracing::error!(?err, "failed to store avatar");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if let Err(err) = state.auth.add_avatar(user_id, media_id).await {
        tracing::error!(?err, "failed to record avatar");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    Json(AvatarView {
        media_id: media_id.to_string(),
        avatar_url: state.media.avatar_url(media_id),
        is_active: true,
        created_at_ms: now_ms(),
    })
    .into_response()
}

pub async fn list_my_avatars(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.auth.list_avatars(user_id).await {
        Ok(avatars) => Json(
            avatars
                .into_iter()
                .map(|a| AvatarView {
                    media_id: a.media_id.to_string(),
                    avatar_url: state.media.avatar_url(a.media_id),
                    is_active: a.is_active,
                    created_at_ms: a.created_at_ms,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn activate_my_avatar(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(media_id): Path<i64>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.auth.set_active_avatar(user_id, media_id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn delete_my_avatar(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(media_id): Path<i64>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    if let Err(err) = state.auth.delete_avatar(user_id, media_id).await {
        tracing::error!(?err, "failed to delete avatar");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    state.media.delete_avatar(media_id).await;
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Serialize)]
pub struct GroupMemberView {
    pub user_id: String,
    pub username: String,
    pub role: String,
}

pub async fn list_group_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(chat_id): Path<i64>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    match state.chat.group_members(chat_id).await {
        Ok(members) => Json(
            members
                .into_iter()
                .map(|(id, username, role)| GroupMemberView {
                    user_id: id.to_string(),
                    username,
                    role,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Serialize)]
pub struct MediaView {
    pub media_id: String,
    pub kind: String,
    pub mime: String,
    pub name: Option<String>,
    pub size: i64,
    pub duration_ms: Option<i64>,
    pub url: String,
}

#[derive(Serialize)]
pub struct ReplyPreviewView {
    pub message_id: String,
    pub author_id: String,
    pub text: String,
    pub media_kind: Option<String>,
    pub deleted: bool,
    /// Secret chats: the quoted message is hidden from the caller by its
    /// author; `text` is empty.
    pub hidden: bool,
    /// Secret chats: the caller collapsed the quoted message.
    pub self_hidden: bool,
}

#[derive(Serialize)]
pub struct ForwardedFromView {
    pub user_id: String,
    pub username: String,
}

#[derive(Serialize)]
pub struct MessageView {
    /// Actionable security notice (Notifications chat only), else null.
    pub notice: Option<NoticeView>,
    pub id: String,
    pub chat_id: String,
    pub author_id: String,
    pub text: String,
    pub created_at_ms: i64,
    pub media: Option<MediaView>,
    pub media_group_id: Option<String>,
    pub reply_to_id: Option<String>,
    pub reply_preview: Option<ReplyPreviewView>,
    pub forwarded_from: Option<ForwardedFromView>,
    pub edited_at_ms: Option<i64>,
    pub deleted: bool,
    pub kind: String,
    pub pinned: bool,
    /// Pinned list only: a personal pin, visible to the caller alone.
    pub personal: bool,
    /// Secret chats: the caller withheld this message from the other
    /// member. (The other member never receives the message at all.)
    pub hidden_from_partner: bool,
    /// Secret chats: the caller collapsed this message ("Hide for me").
    pub self_hidden: bool,
}

// Shared by `list_messages` and `list_pinned_messages` — same shape either
// way, just a different source query.
#[derive(Serialize)]
pub struct NoticeView {
    /// "login"
    pub kind: String,
    pub sid: String,
    /// "pending" | "confirmed" | "terminated"
    pub status: String,
    /// `sid` is the caller's own current session.
    pub current: bool,
}

fn message_view(state: &AppState, chat_id: i64, m: chat_service::Message) -> MessageView {
    MessageView {
        notice: None,
        id: m.id.to_string(),
        chat_id: chat_id.to_string(),
        author_id: m.author_id.to_string(),
        text: m.text,
        created_at_ms: m.created_at_ms,
        media: m.media.map(|media| MediaView {
            media_id: media.media_id.to_string(),
            kind: media.kind,
            mime: media.mime,
            name: media.name,
            size: media.size,
            duration_ms: media.duration_ms,
            url: state.media.signed_url(chat_id, media.media_id),
        }),
        media_group_id: m.media_group_id.map(|id| id.to_string()),
        reply_to_id: m.reply_to_id.map(|id| id.to_string()),
        reply_preview: m.reply_preview.map(|r| ReplyPreviewView {
            message_id: r.message_id.to_string(),
            author_id: r.author_id.to_string(),
            text: r.text,
            media_kind: r.media_kind,
            deleted: r.deleted,
            hidden: r.hidden,
            self_hidden: r.self_hidden,
        }),
        forwarded_from: m.forwarded_from.map(|f| ForwardedFromView {
            user_id: f.user_id.to_string(),
            username: f.username,
        }),
        edited_at_ms: m.edited_at_ms,
        deleted: m.deleted_at_ms.is_some(),
        kind: m.kind,
        pinned: m.pinned_at_ms.is_some(),
        personal: false,
        hidden_from_partner: m.hidden_from_partner,
        self_hidden: m.self_hidden,
    }
}

#[derive(Deserialize, Default)]
pub struct ListMessagesQuery {
    pub limit: Option<i64>,
    /// Snowflake ID as a string (see the module-level note on IDs) — fetch
    /// the page older than this message, for infinite scroll upward.
    pub before: Option<String>,
}

pub async fn list_messages(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(chat_id): Path<i64>,
    Query(query): Query<ListMessagesQuery>,
) -> Response {
    let claims = match bearer_claims(&headers, &state.auth) {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    let user_id = claims.user_id;

    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }

    let before = match query.before.map(|b| b.parse::<i64>()) {
        Some(Ok(before)) => Some(before),
        Some(Err(_)) => return (StatusCode::BAD_REQUEST, "before must be a numeric id").into_response(),
        None => None,
    };

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let messages = match state.chat.recent_messages(chat_id, user_id, limit, before).await {
        Ok(messages) => messages,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let ids: Vec<i64> = messages.iter().map(|m| m.id).collect();
    let notices = match state.chat.session_notices_for(user_id, &ids).await {
        Ok(rows) => rows
            .into_iter()
            .map(|(message_id, kind, sid, status)| (message_id, (kind, sid, status)))
            .collect::<std::collections::HashMap<_, _>>(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut notices = notices;
    Json(
        messages
            .into_iter()
            .map(|m| {
                let notice = notices.remove(&m.id).map(|(kind, sid, status)| NoticeView {
                    current: claims.sid.as_deref() == Some(sid.as_str()),
                    kind,
                    sid,
                    status,
                });
                MessageView {
                    notice,
                    ..message_view(&state, chat_id, m)
                }
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

#[derive(Serialize)]
pub struct MeResponse {
    pub user_id: String,
    pub username: String,
    pub handle: Option<String>,
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
    pub lock_enabled: bool,
    /// App Lock v2: true when the lock is on and this token's device
    /// session isn't unlocked (including a pre-v2 token with no `sid`) —
    /// the client should show `/lock` (or, with no `sid`, log in again).
    pub session_locked: bool,
    /// Auto-lock time in minutes (1..=300, default 1); the client uses it to
    /// decide when to stop heartbeating and lock.
    pub lock_idle_minutes: i32,
    /// Auto-lock time in seconds (10..=2592000, default 60). Supersedes
    /// `lock_idle_minutes`, which is now `ceil(lock_idle_seconds / 60)`.
    pub lock_idle_seconds: i32,
    pub email: Option<String>,
}

pub async fn me(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let claims = match bearer_claims(&headers, &state.auth) {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    match state.auth.find_by_id(claims.user_id).await {
        Ok(Some(user)) => {
            let security = match state.auth.find_security_info(claims.user_id).await {
                Ok(security) => security,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            let idle_seconds = security.as_ref().map(|s| s.lock_idle_seconds).unwrap_or(60);
            let session_locked = match state.auth.lock_state(claims.user_id, claims.sid.as_deref()).await {
                Ok(lock) => lock.is_some_and(|lock| lock.is_locked()),
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            Json(MeResponse {
                user_id: user.user_id.to_string(),
                username: user.username,
                handle: user.handle,
                bio: user.bio,
                avatar_url: user.active_avatar_media_id.map(|id| state.media.avatar_url(id)),
                lock_enabled: security.as_ref().map(|s| s.lock_enabled).unwrap_or(false),
                session_locked,
                lock_idle_minutes: chat_auth::lock::idle_minutes_for_seconds(idle_seconds),
                lock_idle_seconds: idle_seconds,
                email: security.and_then(|s| s.email),
            })
            .into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub struct SetHandleRequest {
    pub handle: Option<String>,
}

pub async fn set_handle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SetHandleRequest>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    // Normalize the common "@handle" shorthand to the bare handle this is
    // actually stored as — stripping a leading "@" here means callers
    // never have to remember whether to include it.
    let handle = body.handle.as_deref().map(|h| h.trim_start_matches('@'));
    match state.auth.set_handle(user_id, handle.filter(|h| !h.is_empty())).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(AuthError::HandleTaken) => (StatusCode::CONFLICT, "handle already taken").into_response(),
        Err(AuthError::InvalidHandle) => (
            StatusCode::BAD_REQUEST,
            "handle must be 3-32 lowercase letters, digits, or underscores, starting with a letter",
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub struct SetBioRequest {
    pub bio: Option<String>,
}

pub async fn set_bio(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SetBioRequest>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    let bio = body.bio.as_deref().map(str::trim).filter(|b| !b.is_empty());
    match state.auth.set_bio(user_id, bio).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(AuthError::BioTooLong) => (StatusCode::BAD_REQUEST, "bio must be 500 characters or fewer").into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub struct SetupLockBody {
    pub passcode: String,
    pub current_passcode: Option<String>,
}

#[derive(Deserialize)]
pub struct PasscodeBody {
    pub passcode: String,
}

fn passcode_outcome_json(outcome: chat_auth::PasscodeVerifyOutcome) -> serde_json::Value {
    use chat_auth::PasscodeVerifyOutcome::*;
    match outcome {
        Ok => serde_json::json!({ "ok": true }),
        WrongPasscode { attempts_remaining } => {
            serde_json::json!({ "ok": false, "reason": "wrong_passcode", "attempts_remaining": attempts_remaining })
        }
        ForceLogout => serde_json::json!({ "ok": false, "reason": "force_logout" }),
        LockedOut { retry_after_ms } => {
            serde_json::json!({ "ok": false, "reason": "locked_out", "retry_after_ms": retry_after_ms })
        }
    }
}

/// Every handler that checks a PIN or password answers through here: on
/// `ForceLogout` the session row is already gone (deleted in the same
/// transaction as the failed attempt), and this also tells that session's
/// open sockets to close now rather than at their next re-check.
///
/// Every `ForceLogout` also posts a security notice into the user's
/// Notifications chat naming the device, IP and time.
async fn lock_outcome_response(
    state: &Arc<AppState>,
    user_id: i64,
    sid: Option<&str>,
    credential: Credential,
    meta: &RequestMeta,
    outcome: chat_auth::PasscodeVerifyOutcome,
) -> Response {
    if matches!(outcome, chat_auth::PasscodeVerifyOutcome::ForceLogout) {
        if let Some(sid) = sid {
            crate::ws::publish_session_locked(state, user_id, sid).await;
        }
        let text = security_notice::force_logout_text(credential, meta, security_notice::now_ms());
        security_notice::post(state, user_id, text).await;
    }
    (StatusCode::OK, Json(passcode_outcome_json(outcome))).into_response()
}

/// Needs a live device session (401 for a sid-less token or a session
/// row that's gone): the session is unlocked on success, so turning the
/// lock on here never locks this device on the spot.
pub async fn setup_lock(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    meta: RequestMeta,
    Json(body): Json<SetupLockBody>,
) -> Response {
    let (user_id, sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match state
        .auth
        .setup_passcode(user_id, &sid, &body.passcode, body.current_passcode.as_deref())
        .await
    {
        Ok(outcome) => lock_outcome_response(&state, user_id, Some(&sid), Credential::Passcode, &meta, outcome).await,
        Err(err) => auth_error_response(err),
    }
}

/// Bearer claims that must carry a device-session id (App Lock v2). A
/// pre-v2 token without `sid` gets 401 so the client logs in again.
fn bearer_session(headers: &HeaderMap, auth: &chat_auth::AuthService) -> Result<(i64, String), StatusCode> {
    let claims = bearer_claims(headers, auth)?;
    let sid = claims.sid.ok_or(StatusCode::UNAUTHORIZED)?;
    Ok((claims.user_id, sid))
}

pub async fn verify_lock(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    meta: RequestMeta,
    Json(body): Json<PasscodeBody>,
) -> Response {
    let (user_id, sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match state.auth.verify_passcode(user_id, &sid, &body.passcode).await {
        Ok(outcome) => lock_outcome_response(&state, user_id, Some(&sid), Credential::Passcode, &meta, outcome).await,
        Err(err) => auth_error_response(err),
    }
}

/// `POST /security/lock/lock` — locks this device session now. 204.
pub async fn lock_session(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (user_id, sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match state.auth.lock_session(user_id, &sid).await {
        Ok(true) => {
            crate::ws::publish_session_locked(&state, user_id, &sid).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => StatusCode::UNAUTHORIZED.into_response(),
        Err(err) => auth_error_response(err),
    }
}

/// `POST /security/lock/heartbeat` — extends an unlocked session by
/// `SESSION_IDLE_MS`. 204, or 423 if the session is already locked.
pub async fn lock_heartbeat(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (user_id, sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match state.auth.heartbeat(user_id, &sid).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::LOCKED.into_response(),
        Err(err) => auth_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct LockSettingsBody {
    pub idle_seconds: Option<i64>,
    /// Legacy; ignored when `idle_seconds` is present.
    pub idle_minutes: Option<i64>,
}

/// `PATCH /security/lock/settings {"idle_seconds": n}` — 204, 400 outside
/// 10..=2592000. Legacy `{"idle_minutes": n}` (1..=300) still accepted.
/// Needs a device session (401 for a sid-less token) and, when the
/// lock is on, an unlocked one (423 from the lock guard). Works with the
/// lock off too.
pub async fn set_lock_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<LockSettingsBody>,
) -> Response {
    let (user_id, _sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = match (body.idle_seconds, body.idle_minutes) {
        (Some(seconds), _) => state.auth.set_lock_idle_seconds(user_id, seconds).await,
        (None, Some(minutes)) => state.auth.set_lock_idle_minutes(user_id, minutes).await,
        (None, None) => {
            return (StatusCode::BAD_REQUEST, "idle_seconds or idle_minutes is required").into_response();
        }
    };
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => auth_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct ResetWithPasswordBody {
    pub username: String,
    pub password: String,
    /// Optional: absent = check the credentials only (same counter and
    /// outcomes), without changing the passcode or unlocking the session.
    pub new_passcode: Option<String>,
}

/// `POST /security/lock/reset-with-password` — forgot-PIN with the account
/// login + password. Same response shape as `/verify`; a wrong username or
/// password both come back as `wrong_credentials`.
pub async fn reset_lock_with_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    meta: RequestMeta,
    Json(body): Json<ResetWithPasswordBody>,
) -> Response {
    let (user_id, sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match state
        .auth
        .reset_passcode_with_password(user_id, &sid, &body.username, &body.password, body.new_passcode.as_deref())
        .await
    {
        Ok(chat_auth::PasscodeVerifyOutcome::WrongPasscode { attempts_remaining }) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": false, "reason": "wrong_credentials", "attempts_remaining": attempts_remaining })),
        )
            .into_response(),
        Ok(outcome) => lock_outcome_response(&state, user_id, Some(&sid), Credential::Password, &meta, outcome).await,
        Err(err) => auth_error_response(err),
    }
}

pub async fn disable_lock(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    meta: RequestMeta,
    Json(body): Json<PasscodeBody>,
) -> Response {
    let (user_id, sid) = match bearer_session(&headers, &state.auth) {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match state.auth.disable_passcode(user_id, &sid, &body.passcode).await {
        Ok(outcome) => lock_outcome_response(&state, user_id, Some(&sid), Credential::Passcode, &meta, outcome).await,
        Err(err) => auth_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct SetEmailBody {
    pub email: String,
    pub current_passcode: Option<String>,
}

#[derive(Deserialize)]
pub struct RequestRecoveryBody {
    pub email: String,
}

#[derive(Deserialize)]
pub struct ConfirmRecoveryBody {
    pub token: String,
    pub new_passcode: String,
}

pub async fn set_email(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    meta: RequestMeta,
    Json(body): Json<SetEmailBody>,
) -> Response {
    let claims = match bearer_claims(&headers, &state.auth) {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    let sid = claims.sid.as_deref();
    match state
        .auth
        .set_email(claims.user_id, sid, Some(body.email.as_str()), body.current_passcode.as_deref())
        .await
    {
        Ok(outcome) => lock_outcome_response(&state, claims.user_id, sid, Credential::Passcode, &meta, outcome).await,
        Err(err) => auth_error_response(err),
    }
}

pub async fn request_lock_recovery(State(state): State<Arc<AppState>>, Json(body): Json<RequestRecoveryBody>) -> Response {
    if let Err(err) = state.auth.request_passcode_recovery(&body.email).await {
        tracing::warn!(?err, "passcode recovery request failed");
    }
    (StatusCode::OK, Json(serde_json::json!({ "sent": true }))).into_response()
}

pub async fn confirm_lock_recovery(State(state): State<Arc<AppState>>, Json(body): Json<ConfirmRecoveryBody>) -> Response {
    match state.auth.confirm_passcode_recovery(&body.token, &body.new_passcode).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => auth_error_response(err),
    }
}

#[derive(Serialize)]
pub struct ChatSummaryView {
    pub chat_id: String,
    /// `null` for a group/channel chat — there's no single "other" participant.
    pub other_user_id: Option<String>,
    pub other_username: Option<String>,
    pub last_message: Option<LastMessageView>,
    pub is_self: bool,
    /// The caller's read-only Notifications chat; `other_user_id`/
    /// `other_username` are the system sender ("connect").
    pub is_notifications: bool,
    pub is_archived: bool,
    pub is_group: bool,
    pub is_channel: bool,
    pub title: Option<String>,
    pub description: Option<String>,
    pub avatar_url: Option<String>,
    pub member_count: i64,
    pub handle: Option<String>,
    pub my_role: Option<String>,
    pub unread_count: i64,
}

#[derive(Serialize)]
pub struct LastMessageView {
    pub text: String,
    pub created_at_ms: i64,
    pub media_kind: Option<String>,
    pub deleted: bool,
}

pub async fn list_chats(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };

    match state.chat.list_chats_for_user(user_id).await {
        Ok(chats) => Json(
            chats
                .into_iter()
                .map(|c| ChatSummaryView {
                    chat_id: c.chat_id.to_string(),
                    other_user_id: c.other_user_id.map(|id| id.to_string()),
                    other_username: c.other_username,
                    last_message: c.last_message.map(|m| LastMessageView {
                        text: m.text,
                        created_at_ms: m.created_at_ms,
                        media_kind: m.media_kind,
                        deleted: m.deleted,
                    }),
                    is_self: c.is_self,
                    is_notifications: c.is_notifications,
                    is_archived: c.is_archived,
                    is_group: c.is_group,
                    is_channel: c.is_channel,
                    title: c.title,
                    description: c.description,
                    avatar_url: c.avatar_media_id.map(|id| state.media.avatar_url(id)),
                    member_count: c.member_count,
                    handle: c.handle,
                    my_role: c.my_role,
                    unread_count: c.unread_count,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Secret chats: a message the other member withheld from the caller
/// doesn't exist for them, so acting on it answers 404 like an unknown id.
async fn reject_if_withheld(state: &AppState, message_id: i64, user_id: i64) -> Option<Response> {
    match state.chat.is_withheld_from(message_id, user_id).await {
        Ok(false) => None,
        Ok(true) => Some(StatusCode::NOT_FOUND.into_response()),
        Err(_) => Some(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

/// Secret chats are only removed via `DELETE /secret/chats/{id}`, so the
/// clear/archive/leave endpoints refuse them with 403. Pins are allowed: a
/// pinned secret message is still only ciphertext to the server.
pub(crate) async fn reject_if_secret(state: &AppState, chat_id: i64) -> Option<Response> {
    match state.chat.chat_kind(chat_id).await {
        Ok(Some(kind)) if kind == "secret" => Some(StatusCode::FORBIDDEN.into_response()),
        Ok(_) => None,
        Err(_) => Some(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

/// A Notifications chat is read-only: nobody can post, upload or forward
/// into it, and it can't be left (403). Clear/archive/pin/hide still work.
pub(crate) async fn reject_if_notifications(state: &AppState, chat_id: i64) -> Option<Response> {
    match state.chat.chat_kind(chat_id).await {
        Ok(Some(kind)) if kind == "notifications" => Some(StatusCode::FORBIDDEN.into_response()),
        Ok(_) => None,
        Err(_) => Some(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

/// Clears the caller's own view of this chat's history — see
/// `ChatService::clear_chat`. The other member's copy is untouched.
pub async fn clear_chat(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(chat_id): Path<i64>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    if let Some(resp) = reject_if_secret(&state, chat_id).await {
        return resp;
    }
    match state.chat.clear_chat(chat_id, user_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Optional body of `POST .../pin`. No body (older clients) means a shared
/// pin, same as before personal pins existed.
#[derive(Deserialize)]
pub struct PinBody {
    #[serde(default = "default_true")]
    pub for_both: bool,
}

fn default_true() -> bool {
    true
}

/// `true` = the shared, chat-wide pin; `false` = a personal pin.
fn pin_for_both(body: Option<&PinBody>) -> bool {
    body.is_none_or(|b| b.for_both)
}

/// Pins a message. Shared (`for_both`, the default): chat-wide — every
/// member sees it in `GET .../pinned` (unlike clearing/archiving, which
/// are per-member). No realtime push yet (see README's Known Phase 1
/// simplifications): other members pick up the change next time they open
/// or refetch the chat. Personal (`for_both: false`): only the caller ever
/// sees it, and nobody else is told.
pub async fn pin_message(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, message_id)): Path<(i64, i64)>,
    body: Option<Json<PinBody>>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    if let Some(resp) = reject_if_withheld(&state, message_id, user_id).await {
        return resp;
    }
    let result = if pin_for_both(body.as_deref()) {
        state.chat.pin_message(chat_id, message_id).await
    } else {
        state.chat.pin_message_personal(user_id, chat_id, message_id).await
    };
    // Unknown, deleted and withheld ids all answer 404 alike.
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Removes the shared pin (for everyone) and the caller's personal pin,
/// whichever exist.
pub async fn unpin_message(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, message_id)): Path<(i64, i64)>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    // The other member can't touch the hider's pin on a withheld message.
    if let Some(resp) = reject_if_withheld(&state, message_id, user_id).await {
        return resp;
    }
    let result = match state.chat.unpin_message(chat_id, message_id).await {
        Ok(()) => state.chat.unpin_message_personal(user_id, chat_id, message_id).await,
        Err(err) => Err(err),
    };
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// "Delete for me": hides one message from the caller's own views only.
/// 1:1 chats (`direct`/`secret`) only; nobody else is told.
pub async fn hide_message(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, message_id)): Path<(i64, i64)>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    match state.chat.chat_kind(chat_id).await {
        Ok(Some(kind)) if chat_service::is_one_to_one_kind(&kind) || kind == "notifications" => {}
        Ok(_) => return (StatusCode::BAD_REQUEST, "hide is only available in 1:1 chats").into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    if let Some(resp) = reject_if_withheld(&state, message_id, user_id).await {
        return resp;
    }
    match state.chat.hide_message(user_id, chat_id, message_id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The chat's shared pins plus the caller's personal ones (`personal:
/// true`), newest pin first — what the frontend's pinned-message bar
/// cycles through on repeated clicks.
pub async fn list_pinned_messages(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(chat_id): Path<i64>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    match state.chat.pinned_messages(chat_id, user_id).await {
        Ok(messages) => Json(
            messages
                .into_iter()
                .map(|(m, personal)| MessageView {
                    personal,
                    ..message_view(&state, chat_id, m)
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Marks this chat as read up to its current latest message — called when
/// the caller opens/focuses it. Affects `unread_count` in the next
/// `GET /chats`, including from another of this caller's own sessions.
pub async fn mark_chat_read(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(chat_id): Path<i64>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    match state.chat.mark_chat_read(chat_id, user_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn archive_chat(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(chat_id): Path<i64>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    if let Some(resp) = reject_if_secret(&state, chat_id).await {
        return resp;
    }
    match state.chat.archive_chat(chat_id, user_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn unarchive_chat(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(chat_id): Path<i64>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    match state.chat.unarchive_chat(chat_id, user_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// "Deletes" this chat for the caller only — see `ChatService::leave_chat`.
pub async fn leave_chat(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(chat_id): Path<i64>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    if let Some(resp) = reject_if_secret(&state, chat_id).await {
        return resp;
    }
    if let Some(resp) = reject_if_notifications(&state, chat_id).await {
        return resp;
    }
    match state.chat.leave_chat(chat_id, user_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub struct LookupUserQuery {
    pub username: String,
}

#[derive(Serialize)]
pub struct UserView {
    pub user_id: String,
    pub username: String,
    pub handle: Option<String>,
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
}

fn user_view(state: &AppState, user: chat_auth::UserSummary) -> UserView {
    UserView {
        user_id: user.user_id.to_string(),
        username: user.username,
        handle: user.handle,
        bio: user.bio,
        avatar_url: user.active_avatar_media_id.map(|id| state.media.avatar_url(id)),
    }
}

pub async fn lookup_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<LookupUserQuery>,
) -> Response {
    if bearer_user(&headers, &state.auth).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    match state.auth.find_by_username(&query.username).await {
        Ok(Some(user)) => Json(user_view(&state, user)).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub struct SearchUsersQuery {
    pub q: String,
}

pub async fn search_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<SearchUsersQuery>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    // A leading "@" is how a handle is normally shown/typed ("@alice") —
    // strip it before matching so searching "@alice" and "alice" behave
    // identically against both the username and handle columns.
    let q = query.q.trim().trim_start_matches('@');
    if q.is_empty() {
        return Json(Vec::<UserView>::new()).into_response();
    }

    match state.auth.search_users(q, user_id, 10).await {
        Ok(users) => Json(users.into_iter().map(|u| user_view(&state, u)).collect::<Vec<_>>()).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub struct LinkPreviewQuery {
    pub url: String,
}

/// Scrapes a message link's Open Graph metadata server-side (so the client
/// never makes a cross-origin fetch itself, and arbitrary target hosts
/// never see the gateway's own CORS/cookie context) and caches it by URL —
/// repeated previews of the same link (every chat member rendering the same
/// forwarded message) don't each trigger a fresh outbound fetch.
pub async fn link_preview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<LinkPreviewQuery>,
) -> Response {
    if bearer_user(&headers, &state.auth).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let url = query.url.trim().to_string();
    if url.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Some(cached) = state.link_previews.lock().unwrap().get(&url).cloned() {
        return Json(cached).into_response();
    }
    match crate::link_preview::fetch(&state.link_preview_client, &url).await {
        Some(preview) => {
            state.link_previews.lock().unwrap().insert(url, preview.clone());
            Json(preview).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn block_user(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(target_id): Path<i64>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    if target_id == user_id {
        return (StatusCode::BAD_REQUEST, "can't block yourself").into_response();
    }
    match state.chat.block_user(user_id, target_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn unblock_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(target_id): Path<i64>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.unblock_user(user_id, target_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Serialize)]
pub struct BlockedUserView {
    pub user_id: String,
    pub username: String,
}

pub async fn list_blocked(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.list_blocked(user_id).await {
        Ok(rows) => Json(
            rows.into_iter()
                .map(|(id, username)| BlockedUserView {
                    user_id: id.to_string(),
                    username,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize, Default)]
pub struct ReportSpamRequest {
    /// Optional — when given, this chat is also left for the reporter (see
    /// `ChatService::leave_chat`), matching the common "block, report, and
    /// get rid of the conversation" single action for unwanted contacts.
    pub chat_id: Option<String>,
}

/// Records a spam report and always blocks the reported user — reporting
/// someone and continuing to receive their messages isn't a real use case
/// this exposes separately.
pub async fn report_spam(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(target_id): Path<i64>,
    Json(body): Json<ReportSpamRequest>,
) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };

    let chat_id = match body.chat_id.map(|c| c.parse::<i64>()) {
        Some(Ok(chat_id)) => Some(chat_id),
        Some(Err(_)) => return (StatusCode::BAD_REQUEST, "chat_id must be a numeric id").into_response(),
        None => None,
    };

    if state.chat.report_spam(user_id, target_id, chat_id).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if state.chat.block_user(user_id, target_id).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if let Some(chat_id) = chat_id {
        // Best-effort: the report + block above already succeeded, and
        // leaving the chat is a courtesy cleanup, not the core guarantee.
        let _ = state.chat.leave_chat(chat_id, user_id).await;
    }
    StatusCode::NO_CONTENT.into_response()
}

pub fn bearer_user(headers: &HeaderMap, auth: &chat_auth::AuthService) -> Result<i64, StatusCode> {
    bearer_claims(headers, auth).map(|claims| claims.user_id)
}

pub(crate) fn bearer_claims(headers: &HeaderMap, auth: &chat_auth::AuthService) -> Result<chat_auth::Claims, StatusCode> {
    let header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let token = header.strip_prefix("Bearer ").ok_or(StatusCode::UNAUTHORIZED)?;
    auth.verify_token(token).map_err(|_| StatusCode::UNAUTHORIZED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_defaults_to_shared() {
        assert!(pin_for_both(None));
        let body: PinBody = serde_json::from_str("{}").unwrap();
        assert!(pin_for_both(Some(&body)));
    }

    #[test]
    fn pin_for_both_false_is_personal() {
        let body: PinBody = serde_json::from_str(r#"{"for_both":false}"#).unwrap();
        assert!(!pin_for_both(Some(&body)));
        let body: PinBody = serde_json::from_str(r#"{"for_both":true}"#).unwrap();
        assert!(pin_for_both(Some(&body)));
    }
}
