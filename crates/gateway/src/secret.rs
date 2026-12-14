use std::sync::Arc;

use axum::extract::{Json, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chat_service::secret::SecretKeyBundle;
use serde::{Deserialize, Serialize};

use chat_proto::chat::v1::envelope::Payload;
use chat_proto::chat::v1::{Envelope, MessageCreated, Op};

use crate::http::{auth_error_response, bearer_user, notify_new_chat};
use crate::ws::{publish_to_chat, publish_to_user};
use crate::state::AppState;

const MIN_KDF_ITERATIONS: i32 = 600_000;

#[derive(Serialize)]
struct BundleJson {
    public_key: String,
    secret_wrap: String,
    secret_salt: String,
    account_wrap: String,
    account_salt: String,
    kdf_iterations: i32,
}

#[derive(Deserialize)]
pub struct CreateKeysBody {
    pub password: String,
    pub public_key: String,
    pub secret_wrap: String,
    pub secret_salt: String,
    pub account_wrap: String,
    pub account_salt: String,
    pub kdf_iterations: i32,
}

#[derive(Deserialize)]
pub struct RewrapBody {
    pub password: String,
    pub secret_wrap: String,
    pub secret_salt: String,
}

fn internal<E: std::fmt::Display>(err: E) -> Response {
    tracing::error!(%err, "secret keys error");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

pub async fn get_my_keys(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.get_secret_keys(user_id).await {
        Ok(Some(b)) => Json(BundleJson {
            public_key: b.public_key,
            secret_wrap: b.secret_wrap,
            secret_salt: b.secret_salt,
            account_wrap: b.account_wrap,
            account_salt: b.account_salt,
            kdf_iterations: b.kdf_iterations,
        })
        .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => internal(err),
    }
}

pub async fn create_my_keys(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<CreateKeysBody>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    if body.kdf_iterations < MIN_KDF_ITERATIONS
        || [&body.public_key, &body.secret_wrap, &body.secret_salt, &body.account_wrap, &body.account_salt]
            .iter()
            .any(|s| s.is_empty())
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Err(err) = state.auth.verify_account_password(user_id, &body.password).await {
        return auth_error_response(err);
    }
    let bundle = SecretKeyBundle {
        public_key: body.public_key,
        secret_wrap: body.secret_wrap,
        secret_salt: body.secret_salt,
        account_wrap: body.account_wrap,
        account_salt: body.account_salt,
        kdf_iterations: body.kdf_iterations,
    };
    match state.chat.create_secret_keys(user_id, &bundle).await {
        Ok(true) => StatusCode::CREATED.into_response(),
        Ok(false) => StatusCode::CONFLICT.into_response(),
        Err(err) => internal(err),
    }
}

pub async fn rewrap_my_keys(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<RewrapBody>) -> Response {
    let user_id = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    if body.secret_wrap.is_empty() || body.secret_salt.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Err(err) = state.auth.verify_account_password(user_id, &body.password).await {
        return auth_error_response(err);
    }
    match state.chat.rewrap_secret_keys(user_id, &body.secret_wrap, &body.secret_salt).await {
        Ok(true) => StatusCode::OK.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => internal(err),
    }
}

pub async fn get_public_key(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(target): Path<i64>) -> Response {
    if let Err(status) = bearer_user(&headers, &state.auth) {
        return status.into_response();
    }
    match state.chat.secret_public_key(target).await {
        Ok(Some(public_key)) => Json(serde_json::json!({ "public_key": public_key })).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => internal(err),
    }
}

#[derive(Deserialize)]
pub struct CreateChatBody {
    pub partner_id: String,
    pub my_wrapped_key: String,
    pub partner_wrapped_key: String,
}

pub async fn create_chat(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<CreateChatBody>) -> Response {
    let me = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    let Ok(partner) = body.partner_id.parse::<i64>() else {
        return (StatusCode::BAD_REQUEST, "partner_id must be a numeric id").into_response();
    };
    if partner == me || body.my_wrapped_key.is_empty() || body.partner_wrapped_key.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match state.chat.is_blocked(me, partner).await {
        Ok(true) => return (StatusCode::FORBIDDEN, "blocked").into_response(),
        Ok(false) => {}
        Err(err) => return internal(err),
    }
    match state.chat.secret_public_key(me).await {
        Ok(Some(_)) => {}
        Ok(None) => return (StatusCode::CONFLICT, "keys_required").into_response(),
        Err(err) => return internal(err),
    }
    match state.chat.secret_public_key(partner).await {
        Ok(Some(_)) => {}
        Ok(None) => return (StatusCode::CONFLICT, "partner_not_ready").into_response(),
        Err(err) => return internal(err),
    }
    match state
        .chat
        .get_or_create_secret_chat(me, partner, &body.my_wrapped_key, &body.partner_wrapped_key)
        .await
    {
        Ok((chat_id, created)) => {
            if created {
                notify_new_chat(&state, chat_id, &[me, partner]).await;
            }
            Json(serde_json::json!({ "chat_id": chat_id.to_string(), "created": created })).into_response()
        }
        Err(err) => internal(err),
    }
}

pub async fn list_chats(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let me = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.list_secret_chats(me).await {
        Ok(rows) => {
            let out: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|c| {
                    let last = match (c.last_body, c.last_author_id, c.last_created_at_ms) {
                        (Some(body), Some(author), Some(ts)) => Some(serde_json::json!({
                            "body": body,
                            "author_id": author.to_string(),
                            "created_at_ms": ts,
                        })),
                        _ => None,
                    };
                    serde_json::json!({
                        "chat_id": c.chat_id.to_string(),
                        "partner_id": c.partner_id.to_string(),
                        "partner_username": c.partner_username,
                        "partner_avatar_url": c.partner_avatar_media_id.map(|id| state.media.avatar_url(id)),
                        "unread_count": c.unread_count,
                        "last_message": last,
                    })
                })
                .collect();
            Json(out).into_response()
        }
        Err(err) => internal(err),
    }
}

pub async fn get_chat_key(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(chat_id): Path<i64>) -> Response {
    let me = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.secret_chat_key(chat_id, me).await {
        Ok(Some(wrapped_key)) => Json(serde_json::json!({ "wrapped_key": wrapped_key })).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => internal(err),
    }
}

pub async fn delete_chat(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(chat_id): Path<i64>) -> Response {
    let me = match bearer_user(&headers, &state.auth) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    match state.chat.delete_secret_chat(chat_id, me).await {
        Ok(Some(_members)) => {
            let envelope = Envelope {
                op: Op::MessageCreated as i32,
                seq: 0,
                payload: Some(Payload::MessageCreated(MessageCreated {
                    id: 0,
                    chat_id: chat_id as u64,
                    author_id: me as u64,
                    text: String::new(),
                    kind: "secret_chat_deleted".to_string(),
                    ..Default::default()
                })),
            };
            if let Err(err) = publish_to_chat(&state, chat_id, &envelope).await {
                tracing::warn!(?err, chat_id, "failed to publish secret_chat_deleted");
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => internal(err),
    }
}

/// Realtime control events for per-message visibility. They ride the
/// `secret_chat_deleted` trick: a `MessageCreated` with `id: 0`, this
/// `kind`, and the affected message id (decimal) in `text`.
const KIND_PARTNER_HIDDEN: &str = "secret_msg_hidden";
const KIND_PARTNER_SHOWN: &str = "secret_msg_shown";
const KIND_SELF_HIDDEN: &str = "secret_msg_self_hidden";
const KIND_SELF_SHOWN: &str = "secret_msg_self_shown";

fn visibility_event(chat_id: i64, actor: i64, message_id: i64, kind: &str) -> Envelope {
    Envelope {
        op: Op::MessageCreated as i32,
        seq: 0,
        payload: Some(Payload::MessageCreated(MessageCreated {
            id: 0,
            chat_id: chat_id as u64,
            author_id: actor as u64,
            text: message_id.to_string(),
            kind: kind.to_string(),
            ..Default::default()
        })),
    }
}

/// Shared checks for the visibility routes. Returns `(caller, author)`:
/// 401 no/bad token, 403 not a member, 400 not a secret chat, 404 the
/// message isn't in this chat or is hidden from the caller.
async fn visibility_target(
    state: &AppState,
    headers: &HeaderMap,
    chat_id: i64,
    message_id: i64,
) -> Result<(i64, i64), Response> {
    let me = bearer_user(headers, &state.auth).map_err(|status| status.into_response())?;
    match state.chat.is_member(chat_id, me).await {
        Ok(true) => {}
        Ok(false) => return Err(StatusCode::FORBIDDEN.into_response()),
        Err(err) => return Err(internal(err)),
    }
    match state.chat.chat_kind(chat_id).await {
        Ok(Some(kind)) if kind == "secret" => {}
        Ok(_) => return Err((StatusCode::BAD_REQUEST, "not a secret chat").into_response()),
        Err(err) => return Err(internal(err)),
    }
    match state.chat.secret_visible_message_author(chat_id, message_id, me).await {
        Ok(Some(author)) => Ok((me, author)),
        Ok(None) => Err(StatusCode::NOT_FOUND.into_response()),
        Err(err) => Err(internal(err)),
    }
}

async fn set_partner_hidden(state: &AppState, headers: &HeaderMap, chat_id: i64, message_id: i64, hidden: bool) -> Response {
    // Any member, any message they can see (like delete in a 1:1 chat).
    let (me, _author) = match visibility_target(state, headers, chat_id, message_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match state.chat.set_partner_hidden(me, chat_id, message_id, hidden).await {
        Ok(changed) => {
            if changed {
                // Both members: the other member drops / refetches it, the
                // hider's other sessions update their state. Only the id is
                // sent, never content; `author_id` carries the hider.
                let kind = if hidden { KIND_PARTNER_HIDDEN } else { KIND_PARTNER_SHOWN };
                let envelope = visibility_event(chat_id, me, message_id, kind);
                if let Err(err) = publish_to_chat(state, chat_id, &envelope).await {
                    tracing::warn!(?err, chat_id, kind, "failed to publish visibility event");
                }
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => internal(err),
    }
}

async fn set_self_hidden(state: &AppState, headers: &HeaderMap, chat_id: i64, message_id: i64, hidden: bool) -> Response {
    let (me, _author) = match visibility_target(state, headers, chat_id, message_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match state.chat.set_self_hidden(me, chat_id, message_id, hidden).await {
        Ok(changed) => {
            if changed {
                // The caller's other sessions only; the partner is never told.
                let kind = if hidden { KIND_SELF_HIDDEN } else { KIND_SELF_SHOWN };
                let envelope = visibility_event(chat_id, me, message_id, kind);
                if let Err(err) = publish_to_user(state, me, &envelope).await {
                    tracing::warn!(?err, chat_id, kind, "failed to publish visibility event");
                }
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => internal(err),
    }
}

/// `PUT /secret/chats/{chat_id}/messages/{message_id}/hidden-from-partner`:
/// any member withholds a message they can see from the other member.
/// Idempotent, 204.
pub async fn hide_from_partner(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, message_id)): Path<(i64, i64)>,
) -> Response {
    set_partner_hidden(&state, &headers, chat_id, message_id, true).await
}

/// `DELETE .../hidden-from-partner`: the hider shows it to the other
/// member again. 204.
pub async fn show_to_partner(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, message_id)): Path<(i64, i64)>,
) -> Response {
    set_partner_hidden(&state, &headers, chat_id, message_id, false).await
}

/// `PUT /secret/chats/{chat_id}/messages/{message_id}/hidden-for-me`: any
/// member collapses any message they can see, in their own view. 204.
pub async fn hide_for_me(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, message_id)): Path<(i64, i64)>,
) -> Response {
    set_self_hidden(&state, &headers, chat_id, message_id, true).await
}

/// `DELETE .../hidden-for-me`: expands it again. 204.
pub async fn show_for_me(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((chat_id, message_id)): Path<(i64, i64)>,
) -> Response {
    set_self_hidden(&state, &headers, chat_id, message_id, false).await
}
