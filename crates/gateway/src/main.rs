mod config;
mod http;
mod link_preview;
mod lock_guard;
#[cfg(test)]
mod lock_tests;
mod media;
mod secret;
mod security_notice;
mod state;
mod ws;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use chat_auth::AuthService;
use chat_common::snowflake::SnowflakeGenerator;
use chat_service::ChatService;
use sqlx::postgres::PgPoolOptions;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use config::Config;
use media::MediaStore;
use state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let config = Config::from_env();

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&config.database_url)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;

    let nats = async_nats::connect(&config.nats_url).await?;

    let state = Arc::new(AppState {
        auth: AuthService::new(pool.clone(), SnowflakeGenerator::new(1), config.jwt_secret.clone()),
        chat: ChatService::new(pool, SnowflakeGenerator::new(2)),
        nats,
        media: MediaStore::new(config.media_dir.into(), config.jwt_secret),
        media_ids: SnowflakeGenerator::new(3),
        link_preview_client: link_preview::build_client(),
        link_previews: std::sync::Mutex::new(std::collections::HashMap::new()),
    });

    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(&config.addr).await?;
    tracing::info!(addr = %config.addr, "gateway listening");

    // Peer address for security notices (no X-Forwarded-For trust).
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ws", get(ws::upgrade))
        .route("/auth/register", post(http::register))
        .route("/auth/login", post(http::login))
        .route("/me", get(http::me))
        .route("/me/handle", post(http::set_handle))
        .route("/me/bio", post(http::set_bio))
        .route("/secret/keys/me", get(secret::get_my_keys).post(secret::create_my_keys))
        .route("/secret/keys/me/rewrap", post(secret::rewrap_my_keys))
        .route("/secret/keys/{user_id}", get(secret::get_public_key))
        .route("/secret/chats", get(secret::list_chats).post(secret::create_chat))
        .route("/secret/chats/{chat_id}", delete(secret::delete_chat))
        .route("/secret/chats/{chat_id}/key", get(secret::get_chat_key))
        .route(
            "/secret/chats/{chat_id}/messages/{message_id}/hidden-from-partner",
            put(secret::hide_from_partner).delete(secret::show_to_partner),
        )
        .route(
            "/secret/chats/{chat_id}/messages/{message_id}/hidden-for-me",
            put(secret::hide_for_me).delete(secret::show_for_me),
        )
        .route("/security/lock/setup", post(http::setup_lock))
        .route("/security/lock/verify", post(http::verify_lock))
        .route("/security/lock/disable", post(http::disable_lock))
        .route("/security/lock/lock", post(http::lock_session))
        .route("/security/lock/heartbeat", post(http::lock_heartbeat))
        .route("/security/lock/reset-with-password", post(http::reset_lock_with_password))
        .route("/security/lock/settings", patch(http::set_lock_settings))
        .route("/security/lock/tamper", post(http::report_lock_tamper))
        .route("/security/sessions/{sid}/confirm", post(http::confirm_session))
        .route("/security/sessions/{sid}/terminate", post(http::terminate_session))
        .route("/account/email", patch(http::set_email))
        .route("/security/lock/recovery/request", post(http::request_lock_recovery))
        .route("/security/lock/recovery/confirm", post(http::confirm_lock_recovery))
        .route(
            "/me/avatars",
            post(http::upload_my_avatar)
                .get(http::list_my_avatars)
                .route_layer(DefaultBodyLimit::max(media::AVATAR_MAX_UPLOAD_BYTES)),
        )
        .route("/me/avatars/{media_id}/activate", post(http::activate_my_avatar))
        .route("/me/avatars/{media_id}", delete(http::delete_my_avatar))
        .route("/users/lookup", get(http::lookup_user))
        .route("/users/search", get(http::search_users))
        .route("/link-preview", get(http::link_preview))
        .route("/chats", get(http::list_chats))
        .route("/chats/direct", post(http::create_direct_chat))
        .route("/chats/saved", post(http::get_or_create_saved_messages))
        .route("/chats/notifications", post(http::get_or_create_notifications_chat))
        .route("/chats/group", post(http::create_group_chat))
        .route("/chats/channel", post(http::create_channel_chat))
        .route("/chats/{chat_id}/members", get(http::list_group_members))
        .route("/chats/{chat_id}/handle", post(http::set_channel_handle))
        .route(
            "/chats/{chat_id}/admins/{user_id}",
            post(http::promote_member).delete(http::demote_member),
        )
        .route("/chats/{chat_id}/join", post(http::join_channel))
        .route("/channels/{handle}", get(http::find_channel_by_handle))
        .route(
            "/groups/avatar",
            post(http::upload_group_avatar).route_layer(DefaultBodyLimit::max(media::AVATAR_MAX_UPLOAD_BYTES)),
        )
        .route("/avatars/{media_id}", get(http::serve_avatar))
        .route("/chats/{chat_id}/messages", get(http::list_messages))
        .route("/chats/{chat_id}/pinned", get(http::list_pinned_messages))
        .route("/chats/{chat_id}/messages/{message_id}/pin", post(http::pin_message))
        .route("/chats/{chat_id}/messages/{message_id}/unpin", post(http::unpin_message))
        .route("/chats/{chat_id}/messages/{message_id}/hide", post(http::hide_message))
        .route("/chats/{chat_id}/clear", post(http::clear_chat))
        .route("/chats/{chat_id}/read", post(http::mark_chat_read))
        .route("/chats/{chat_id}/archive", post(http::archive_chat))
        .route("/chats/{chat_id}/unarchive", post(http::unarchive_chat))
        .route("/chats/{chat_id}", delete(http::leave_chat))
        .route(
            "/chats/{chat_id}/media",
            post(media::upload).route_layer(DefaultBodyLimit::max(media::MAX_UPLOAD_BYTES)),
        )
        .route("/chats/{chat_id}/media/forward", post(media::forward))
        .route("/media/{chat_id}/{media_id}", get(media::serve))
        .route("/users/{user_id}/block", post(http::block_user))
        .route("/users/{user_id}/unblock", post(http::unblock_user))
        .route("/users/{user_id}/report-spam", post(http::report_spam))
        .route("/blocks", get(http::list_blocked))
        // App Lock v2: inside CORS so a 423/401 still carries CORS headers.
        .layer(axum::middleware::from_fn_with_state(state.clone(), lock_guard::enforce))
        .layer(CorsLayer::permissive()) // dev only — scope this down before Phase 1 ships
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}
