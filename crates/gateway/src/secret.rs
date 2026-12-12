use std::sync::Arc;

use axum::extract::{Json, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chat_service::secret::SecretKeyBundle;
use serde::{Deserialize, Serialize};

use crate::http::{auth_error_response, bearer_user};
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
