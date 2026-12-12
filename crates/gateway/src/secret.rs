use std::sync::Arc;

use axum::extract::{Json, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chat_service::secret::SecretKeyBundle;
use serde::{Deserialize, Serialize};

use chat_proto::chat::v1::envelope::Payload;
use chat_proto::chat::v1::{Envelope, MessageCreated, Op};

use crate::http::{auth_error_response, bearer_user, notify_new_chat};
use crate::ws::publish_to_chat;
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
