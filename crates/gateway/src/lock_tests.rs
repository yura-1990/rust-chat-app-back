//! App Lock v2 end-to-end tests: the real router (with the lock guard)
//! served on a loopback port, against the `chat_secret_test` database
//! ONLY — never the dev DB. The URL is derived from `DATABASE_URL` the
//! same way `examples/secret_test_gateway.rs` does, and the test asserts
//! `current_database()` before touching anything. Skipped (with a note)
//! when `DATABASE_URL` isn't set at all.

use std::sync::Arc;

use chat_auth::AuthService;
use chat_common::snowflake::SnowflakeGenerator;
use chat_service::ChatService;
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use crate::media::MediaStore;
use crate::state::AppState;

const JWT_SECRET: &str = "app-lock-v2-test-secret";
const PASSWORD: &str = "correct-horse-1";

struct Harness {
    base: String,
    addr: std::net::SocketAddr,
    pool: PgPool,
    http: reqwest::Client,
}

async fn harness() -> Option<Harness> {
    dotenvy::dotenv().ok();
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL not set; skipping App Lock DB test");
        return None;
    };
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b.to_string(), format!("?{q}")),
        None => (url.clone(), String::new()),
    };
    let prefix = &base[..base.rfind('/').expect("DATABASE_URL has a db path")];
    let test_url = format!("{prefix}/chat_secret_test{query}");

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&test_url)
        .await
        .expect("connect to chat_secret_test (run examples/secret_test_gateway once to create it)");
    let (db,): (String,) = sqlx::query_as("select current_database()").fetch_one(&pool).await.unwrap();
    assert_eq!(db, "chat_secret_test", "lock tests must only ever run against chat_secret_test");
    sqlx::migrate!("../../migrations").run(&pool).await.expect("migrate chat_secret_test");

    // Lock notifications to open sockets go over NATS, so the WS tests
    // need a server at NATS_URL (default 127.0.0.1:4222); HTTP-only tests
    // don't, hence retry_on_initial_connect.
    let nats_url = std::env::var("NATS_URL").unwrap_or_else(|_| "127.0.0.1:4222".to_string());
    let nats = async_nats::ConnectOptions::new()
        .retry_on_initial_connect()
        .connect(nats_url)
        .await
        .expect("nats client");

    // Tests run in parallel, each with its own generators: distinct worker
    // ids so two harnesses can't mint the same user id in the same ms.
    static NEXT_WORKER: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(600);
    let worker = NEXT_WORKER.fetch_add(3, std::sync::atomic::Ordering::Relaxed);
    assert!(worker + 2 <= 1023, "out of snowflake worker ids");
    let state = Arc::new(AppState {
        auth: AuthService::new(pool.clone(), SnowflakeGenerator::new(worker), JWT_SECRET.to_string()),
        chat: ChatService::new(pool.clone(), SnowflakeGenerator::new(worker + 1)),
        nats,
        media: MediaStore::new(std::env::temp_dir().join("app-lock-v2-test-media"), JWT_SECRET.to_string()),
        media_ids: SnowflakeGenerator::new(worker + 2),
        link_preview_client: crate::link_preview::build_client(),
        link_previews: std::sync::Mutex::new(std::collections::HashMap::new()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            crate::build_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Some(Harness {
        base: format!("http://{addr}"),
        addr,
        pool,
        http: reqwest::Client::new(),
    })
}

impl Harness {
    async fn send(&self, method: reqwest::Method, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        if let Some(body) = body {
            request = request.header("content-type", "application/json").body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    async fn get(&self, path: &str, token: &str) -> (StatusCode, Value) {
        self.send(reqwest::Method::GET, path, Some(token), None).await
    }

    async fn post(&self, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        self.send(reqwest::Method::POST, path, Some(token), Some(body)).await
    }

    /// Registers a fresh user and returns (username, user_id, token).
    async fn register(&self) -> (String, i64, String) {
        let username = format!("lk_{}", chat_auth::lock::generate_session_id().get(..12).unwrap());
        let (status, body) = self
            .send(
                reqwest::Method::POST,
                "/auth/register",
                None,
                Some(json!({ "username": username, "password": PASSWORD })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let user_id = body["user_id"].as_str().unwrap().parse().unwrap();
        (username, user_id, body["token"].as_str().unwrap().to_string())
    }

    /// Registers a user and turns the lock on with PIN 1234.
    async fn register_locked_user(&self) -> (String, i64, String) {
        let (username, user_id, token) = self.register().await;
        let (status, body) = self.post("/security/lock/setup", &token, json!({ "passcode": "1234" })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        (username, user_id, token)
    }

    async fn unlocked_until(&self, user_id: i64) -> Option<i64> {
        let row: Option<(i64,)> = sqlx::query_as("select unlocked_until_ms from lock_sessions where user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .unwrap();
        row.map(|(ms,)| ms)
    }
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

/// A pre-v2 token: same claims, no `sid`.
fn legacy_token(user_id: i64, username: &str) -> String {
    #[derive(serde::Serialize)]
    struct Legacy<'a> {
        sub: String,
        username: &'a str,
        iat: usize,
        exp: usize,
    }
    let now = (now_ms() / 1000) as usize;
    let key = jsonwebtoken::EncodingKey::from_secret(JWT_SECRET.as_bytes()).unwrap();
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &Legacy {
            sub: user_id.to_string(),
            username,
            iat: now,
            exp: now + 3600,
        },
        &key,
    )
    .unwrap()
}

#[tokio::test]
async fn locked_session_gets_423_then_verify_unlocks() {
    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register_locked_user().await;

    assert_eq!(h.get("/chats", &token).await.0, StatusCode::OK);
    let (status, me) = h.get("/me", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["lock_enabled"], true);
    assert_eq!(me["session_locked"], false);

    let (status, _) = h.post("/security/lock/lock", &token, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = h.get("/chats", &token).await;
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body, Value::String(String::new()), "423 has an empty body");
    assert_eq!(h.get("/secret/chats", &token).await.0, StatusCode::LOCKED);
    assert_eq!(h.get("/me/avatars", &token).await.0, StatusCode::LOCKED);
    // Changing the PIN needs an unlocked session.
    let (status, _) = h
        .post("/security/lock/setup", &token, json!({ "passcode": "9999", "current_passcode": "1234" }))
        .await;
    assert_eq!(status, StatusCode::LOCKED);

    let (status, me) = h.get("/me", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["session_locked"], true);

    let (status, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "0000" })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": false, "reason": "wrong_passcode", "attempts_remaining": 2 }));
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::LOCKED);

    let (status, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "1234" })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::OK);
    assert_eq!(h.get("/me", &token).await.1["session_locked"], false);
}

#[tokio::test]
async fn heartbeat_extends_only_while_unlocked() {
    let Some(h) = harness().await else { return };
    let (_, user_id, token) = h.register_locked_user().await;

    // Shorten the window, then heartbeat: it must push it out to ~now + 90 s.
    sqlx::query("update lock_sessions set unlocked_until_ms = $2 where user_id = $1")
        .bind(user_id)
        .bind(now_ms() + 1_000)
        .execute(&h.pool)
        .await
        .unwrap();
    let before = now_ms();
    let (status, _) = h.post("/security/lock/heartbeat", &token, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let until = h.unlocked_until(user_id).await.unwrap();
    assert!(until >= before + chat_auth::lock::SESSION_IDLE_MS, "heartbeat extended the session");

    // Idle past the window: the server locks without any client call, and
    // a heartbeat can't revive it.
    sqlx::query("update lock_sessions set unlocked_until_ms = $2 where user_id = $1")
        .bind(user_id)
        .bind(now_ms() - 1)
        .execute(&h.pool)
        .await
        .unwrap();
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::LOCKED);
    assert_eq!(h.post("/security/lock/heartbeat", &token, json!({})).await.0, StatusCode::LOCKED);
    assert!(h.unlocked_until(user_id).await.unwrap() < now_ms(), "heartbeat did not extend a locked session");

    // Explicit lock, then heartbeat: still 423.
    let (status, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "1234" })).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": true })));
    assert_eq!(h.post("/security/lock/heartbeat", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    assert_eq!(h.post("/security/lock/heartbeat", &token, json!({})).await.0, StatusCode::LOCKED);
    assert_eq!(h.unlocked_until(user_id).await, Some(0));
}

#[tokio::test]
async fn heartbeat_keeps_session_alive_while_lock_is_off() {
    let Some(h) = harness().await else { return };
    let (_, user_id, token) = h.register().await;
    sqlx::query("update lock_sessions set unlocked_until_ms = 0 where user_id = $1")
        .bind(user_id)
        .execute(&h.pool)
        .await
        .unwrap();
    // Lock off: nothing is enforced, and a heartbeat refreshes the window so
    // turning the lock on later doesn't lock this device on the spot.
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::OK);
    assert_eq!(h.post("/security/lock/heartbeat", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    assert!(h.unlocked_until(user_id).await.unwrap() > now_ms());
}

#[tokio::test]
async fn reset_with_password_shares_counter_with_pin_and_forces_logout() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);

    // Wrong username and wrong password give the same answer.
    let (status, body) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": "someone_else", "password": PASSWORD, "new_passcode": "5678" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": false, "reason": "wrong_credentials", "attempts_remaining": 2 }));

    let (status, body) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": username, "password": "wrong-password", "new_passcode": "5678" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": false, "reason": "wrong_credentials", "attempts_remaining": 1 }));

    // Shared counter: a wrong PIN is the third strike.
    let (status, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "0000" })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": false, "reason": "force_logout" }));

    // The device session is gone: the token is dead (401), can't be unlocked.
    assert_eq!(h.unlocked_until(user_id).await, None);
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::UNAUTHORIZED);
    let (status, body) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": username, "password": PASSWORD, "new_passcode": "5678" }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "dead session: 401 before any credential check, {body}");

    // A fresh login gets a new, unlocked session.
    let (status, body) = h
        .send(
            reqwest::Method::POST,
            "/auth/login",
            None,
            Some(json!({ "username": username, "password": PASSWORD })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let fresh = body["token"].as_str().unwrap();
    assert_eq!(h.get("/chats", fresh).await.0, StatusCode::OK);
    // The 30 s lockout is per user, so it still applies on the new session.
    let (status, body) = h
        .post(
            "/security/lock/reset-with-password",
            fresh,
            json!({ "username": username, "password": PASSWORD, "new_passcode": "5678" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["reason"], "locked_out");
}

#[tokio::test]
async fn reset_with_password_three_wrong_passwords_force_logout() {
    let Some(h) = harness().await else { return };
    let (username, _, token) = h.register_locked_user().await;
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    let wrong = json!({ "username": username, "password": "nope-nope", "new_passcode": "5678" });
    for remaining in [2, 1] {
        let (_, body) = h.post("/security/lock/reset-with-password", &token, wrong.clone()).await;
        assert_eq!(body["attempts_remaining"], remaining);
    }
    let (status, body) = h.post("/security/lock/reset-with-password", &token, wrong).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": false, "reason": "force_logout" }));
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn reset_with_password_success_sets_pin_and_unlocks() {
    let Some(h) = harness().await else { return };
    let (username, _, token) = h.register_locked_user().await;
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);

    let (status, _) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": username, "password": PASSWORD, "new_passcode": "12" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad new PIN is rejected before any check");

    let (status, body) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": username, "password": PASSWORD, "new_passcode": "5678" }),
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": true })));
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::OK);

    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    let (_, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "1234" })).await;
    assert_eq!(body["reason"], "wrong_passcode", "old PIN no longer works");
    let (_, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "5678" })).await;
    assert_eq!(body, json!({ "ok": true }));
}

#[tokio::test]
async fn sid_less_token_is_401_on_chat_routes_when_lock_is_on() {
    let Some(h) = harness().await else { return };
    let (username, user_id, _) = h.register_locked_user().await;
    let legacy = legacy_token(user_id, &username);

    assert_eq!(h.get("/chats", &legacy).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.get("/secret/chats", &legacy).await.0, StatusCode::UNAUTHORIZED);
    let (status, me) = h.get("/me", &legacy).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["lock_enabled"], true);
    assert_eq!(me["session_locked"], true);
    assert_eq!(h.post("/security/lock/heartbeat", &legacy, json!({})).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        h.post("/security/lock/verify", &legacy, json!({ "passcode": "1234" })).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn sid_less_token_still_works_when_lock_is_off() {
    let Some(h) = harness().await else { return };
    let (username, user_id, _) = h.register().await;
    let legacy = legacy_token(user_id, &username);
    assert_eq!(h.get("/chats", &legacy).await.0, StatusCode::OK);
    let (status, me) = h.get("/me", &legacy).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["session_locked"], false);
}

#[tokio::test]
async fn no_bearer_and_bad_token_pass_through_to_handlers() {
    let Some(h) = harness().await else { return };
    let (status, _) = h.send(reqwest::Method::GET, "/chats", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.get("/chats", "not-a-token").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.send(reqwest::Method::GET, "/health", None, None).await.0, StatusCode::OK);
}

async fn set_session_until(pool: &PgPool, user_id: i64, until: Option<i64>) {
    match until {
        Some(ms) => sqlx::query("update lock_sessions set unlocked_until_ms = $2 where user_id = $1")
            .bind(user_id)
            .bind(ms)
            .execute(pool)
            .await
            .unwrap(),
        None => sqlx::query("delete from lock_sessions where user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await
            .unwrap(),
    };
}

async fn failed_attempts(pool: &PgPool, user_id: i64) -> i32 {
    let (n,): (i32,) = sqlx::query_as("select lock_failed_attempts from users where id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap();
    n
}

// --- Fix round: I1 — every ForceLogout ends the device session -----------

#[tokio::test]
async fn three_wrong_pins_via_disable_end_the_session() {
    let Some(h) = harness().await else { return };
    let (_, user_id, token) = h.register_locked_user().await;
    for remaining in [2, 1] {
        let (_, body) = h.post("/security/lock/disable", &token, json!({ "passcode": "0000" })).await;
        assert_eq!(body["attempts_remaining"], remaining);
    }
    let (status, body) = h.post("/security/lock/disable", &token, json!({ "passcode": "0000" })).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": false, "reason": "force_logout" })));
    assert_eq!(h.unlocked_until(user_id).await, None, "session row deleted");
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.post("/security/lock/heartbeat", &token, json!({})).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn three_wrong_pins_via_setup_and_email_end_the_session() {
    let Some(h) = harness().await else { return };
    let (_, user_id, token) = h.register_locked_user().await;
    let (_, body) = h
        .post("/security/lock/setup", &token, json!({ "passcode": "9999", "current_passcode": "0000" }))
        .await;
    assert_eq!(body["attempts_remaining"], 2);
    let (_, body) = h
        .send(
            reqwest::Method::PATCH,
            "/account/email",
            Some(&token),
            Some(json!({ "email": "a@b.co", "current_passcode": "0000" })),
        )
        .await;
    assert_eq!(body["attempts_remaining"], 1);
    let (_, body) = h
        .post("/security/lock/setup", &token, json!({ "passcode": "9999", "current_passcode": "0000" }))
        .await;
    assert_eq!(body, json!({ "ok": false, "reason": "force_logout" }));
    assert_eq!(h.unlocked_until(user_id).await, None, "session row deleted");
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::UNAUTHORIZED);
}

// --- Fix round: M3 — a dead session is not a PIN/password oracle ----------

#[tokio::test]
async fn dead_session_gets_401_before_any_credential_check() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    // One recorded miss, then the session disappears.
    let (_, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "0000" })).await;
    assert_eq!(body["attempts_remaining"], 2);
    set_session_until(&h.pool, user_id, None).await;

    for passcode in ["1234", "0000"] {
        let (status, _) = h.post("/security/lock/verify", &token, json!({ "passcode": passcode })).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "verify {passcode}");
    }
    for password in [PASSWORD, "wrong-password"] {
        let (status, _) = h
            .post(
                "/security/lock/reset-with-password",
                &token,
                json!({ "username": username, "password": password, "new_passcode": "5678" }),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "reset {password}");
    }
    assert_eq!(failed_attempts(&h.pool, user_id).await, 1, "counter untouched by a dead session");
}

// --- Fix round: M4 — setup needs a live device session -------------------

#[tokio::test]
async fn setup_refused_without_live_session() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register().await;
    let legacy = legacy_token(user_id, &username);
    let (status, _) = h.post("/security/lock/setup", &legacy, json!({ "passcode": "1234" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "sid-less token");

    set_session_until(&h.pool, user_id, None).await;
    let (status, _) = h.post("/security/lock/setup", &token, json!({ "passcode": "1234" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "session row gone");
    let (enabled,): (bool,) = sqlx::query_as("select lock_enabled from users where id = $1")
        .bind(user_id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert!(!enabled, "lock stays off");
}

// --- Fix round: I2 — sockets close as soon as the session locks ----------

mod ws {
    use super::*;
    use chat_proto::chat::v1::envelope::Payload;
    use chat_proto::chat::v1::{Envelope, Hello, Op};
    use futures_util::{SinkExt, StreamExt};
    use prost::Message as _;
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message;

    type Socket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

    pub(super) async fn hello(h: &Harness, token: &str) -> Socket {
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", h.addr)).await.unwrap();
        let envelope = Envelope {
            op: Op::Hello as i32,
            seq: 1,
            payload: Some(Payload::Hello(Hello {
                token: token.to_string(),
                device_id: "test".to_string(),
            })),
        };
        socket.send(Message::Binary(envelope.encode_to_vec().into())).await.unwrap();
        socket
    }

    /// Next frame within `within`: `Ok(code)` for a close frame, `Err(())`
    /// for a data frame; panics on timeout.
    pub(super) async fn next_frame(socket: &mut Socket, within: Duration) -> Result<u16, ()> {
        let frame = tokio::time::timeout(within, socket.next()).await.expect("frame in time");
        match frame {
            Some(Ok(Message::Close(Some(frame)))) => Ok(frame.code.into()),
            Some(Ok(Message::Close(None))) | None => Ok(0),
            Some(Ok(_)) => Err(()),
            Some(Err(err)) => panic!("ws error {err}"),
        }
    }

    pub(super) async fn expect_hello_ack(socket: &mut Socket) {
        assert_eq!(next_frame(socket, Duration::from_secs(5)).await, Err(()), "hello ack");
    }

    pub(super) async fn expect_locked_close(socket: &mut Socket, within: Duration) {
        loop {
            match next_frame(socket, within).await {
                Ok(code) => {
                    assert_eq!(code, crate::ws::CLOSE_LOCKED);
                    return;
                }
                Err(()) => continue,
            }
        }
    }
}

#[tokio::test]
async fn ws_hello_refused_when_locked() {
    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register_locked_user().await;
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    let mut socket = ws::hello(&h, &token).await;
    ws::expect_locked_close(&mut socket, std::time::Duration::from_secs(5)).await;
}

#[tokio::test]
async fn ws_closes_immediately_on_lock() {
    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register_locked_user().await;
    let mut socket = ws::hello(&h, &token).await;
    ws::expect_hello_ack(&mut socket).await;
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    ws::expect_locked_close(&mut socket, std::time::Duration::from_secs(2)).await;
}

#[tokio::test]
async fn ws_closes_immediately_on_force_logout() {
    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register_locked_user().await;
    let mut socket = ws::hello(&h, &token).await;
    ws::expect_hello_ack(&mut socket).await;
    for _ in 0..3 {
        h.post("/security/lock/disable", &token, json!({ "passcode": "0000" })).await;
    }
    ws::expect_locked_close(&mut socket, std::time::Duration::from_secs(2)).await;
}

#[tokio::test]
async fn ws_closes_soon_after_idle_expiry() {
    let Some(h) = harness().await else { return };
    let (_, user_id, token) = h.register_locked_user().await;
    let mut socket = ws::hello(&h, &token).await;
    ws::expect_hello_ack(&mut socket).await;
    // No API call at all: the session just runs out.
    set_session_until(&h.pool, user_id, Some(now_ms() - 1)).await;
    ws::expect_locked_close(&mut socket, std::time::Duration::from_secs(7)).await;
}

// --- Round 3: free-form passcodes, per-user auto-lock minutes ------------

#[tokio::test]
async fn free_form_passcode_set_verify_and_reset() {
    let Some(h) = harness().await else { return };
    let (username, _, token) = h.register().await;
    let passcode = "correct horse 🐎 пароль";
    let (status, body) = h.post("/security/lock/setup", &token, json!({ "passcode": passcode })).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": true })));

    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    let (_, body) = h.post("/security/lock/verify", &token, json!({ "passcode": passcode })).await;
    assert_eq!(body, json!({ "ok": true }));

    // Change to another free-form passcode.
    let (_, body) = h
        .post("/security/lock/setup", &token, json!({ "passcode": "p@$$ w0rd!", "current_passcode": passcode }))
        .await;
    assert_eq!(body, json!({ "ok": true }));

    for bad in ["abc", "    ", "12\n34", &"x".repeat(33)] {
        let (status, _) = h
            .post("/security/lock/setup", &token, json!({ "passcode": bad, "current_passcode": "p@$$ w0rd!" }))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
        let (status, _) = h
            .post(
                "/security/lock/reset-with-password",
                &token,
                json!({ "username": username, "password": PASSWORD, "new_passcode": bad }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
    }

    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    let (_, body) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": username, "password": PASSWORD, "new_passcode": "Ünïcødé" }),
        )
        .await;
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    let (_, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "Ünïcødé" })).await;
    assert_eq!(body, json!({ "ok": true }));
}

async fn patch_settings(h: &Harness, token: &str, body: Value) -> StatusCode {
    h.send(reqwest::Method::PATCH, "/security/lock/settings", Some(token), Some(body)).await.0
}

#[tokio::test]
async fn idle_minutes_default_and_update() {
    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register().await;
    assert_eq!(h.get("/me", &token).await.1["lock_idle_minutes"], 1);

    // Allowed with the lock off.
    assert_eq!(patch_settings(&h, &token, json!({ "idle_minutes": 15 })).await, StatusCode::NO_CONTENT);
    assert_eq!(h.get("/me", &token).await.1["lock_idle_minutes"], 15);
    for bad in [0, 301, -5] {
        assert_eq!(
            patch_settings(&h, &token, json!({ "idle_minutes": bad })).await,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    assert_eq!(patch_settings(&h, &token, json!({ "idle_minutes": 300 })).await, StatusCode::NO_CONTENT);
    assert_eq!(patch_settings(&h, &token, json!({ "idle_minutes": 1 })).await, StatusCode::NO_CONTENT);
    assert_eq!(h.get("/me", &token).await.1["lock_idle_minutes"], 1);
}

#[tokio::test]
async fn idle_minutes_needs_unlocked_session() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    assert_eq!(patch_settings(&h, &token, json!({ "idle_minutes": 5 })).await, StatusCode::NO_CONTENT);
    assert_eq!(h.get("/me", &token).await.1["lock_idle_minutes"], 5);

    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    assert_eq!(patch_settings(&h, &token, json!({ "idle_minutes": 60 })).await, StatusCode::LOCKED);
    let legacy = legacy_token(user_id, &username);
    assert_eq!(patch_settings(&h, &legacy, json!({ "idle_minutes": 60 })).await, StatusCode::UNAUTHORIZED);
    assert_eq!(h.get("/me", &token).await.1["lock_idle_minutes"], 5);
}

#[tokio::test]
async fn idle_minutes_sid_less_token_is_401_even_with_lock_off() {
    let Some(h) = harness().await else { return };
    let (username, user_id, _) = h.register().await;
    let legacy = legacy_token(user_id, &username);
    assert_eq!(patch_settings(&h, &legacy, json!({ "idle_minutes": 5 })).await, StatusCode::UNAUTHORIZED);
}

// --- Round 5: reset-with-password without new_passcode = credential check --

async fn passcode_hash(pool: &PgPool, user_id: i64) -> Option<String> {
    let (hash,): (Option<String>,) = sqlx::query_as("select lock_passcode_hash from users where id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap();
    hash
}

#[tokio::test]
async fn credential_only_success_changes_nothing_but_the_counter() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    let (_, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "0000" })).await;
    assert_eq!(body["attempts_remaining"], 2);
    let hash_before = passcode_hash(&h.pool, user_id).await;

    let (status, body) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": username, "password": PASSWORD }),
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": true })));
    assert_eq!(failed_attempts(&h.pool, user_id).await, 0, "success resets the counter");
    assert_eq!(passcode_hash(&h.pool, user_id).await, hash_before, "passcode untouched");
    assert_eq!(h.unlocked_until(user_id).await, Some(0), "session stays locked");
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::LOCKED);
    let (_, me) = h.get("/me", &token).await;
    assert_eq!((me["lock_enabled"].clone(), me["session_locked"].clone()), (json!(true), json!(true)));
    let (_, body) = h.post("/security/lock/verify", &token, json!({ "passcode": "1234" })).await;
    assert_eq!(body, json!({ "ok": true }), "old passcode still works");
}

#[tokio::test]
async fn credential_only_wrong_three_times_forces_logout() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    let (_, body) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": "someone_else", "password": PASSWORD }),
        )
        .await;
    assert_eq!(body, json!({ "ok": false, "reason": "wrong_credentials", "attempts_remaining": 2 }));
    let wrong = json!({ "username": username, "password": "nope-nope" });
    let (_, body) = h.post("/security/lock/reset-with-password", &token, wrong.clone()).await;
    assert_eq!(body, json!({ "ok": false, "reason": "wrong_credentials", "attempts_remaining": 1 }));
    let (status, body) = h.post("/security/lock/reset-with-password", &token, wrong).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": false, "reason": "force_logout" })));
    assert_eq!(h.unlocked_until(user_id).await, None, "session row deleted");

    // Fresh session: lockout applies to the credential-only form too.
    let (_, body) = h
        .send(
            reqwest::Method::POST,
            "/auth/login",
            None,
            Some(json!({ "username": username, "password": PASSWORD })),
        )
        .await;
    let fresh = body["token"].as_str().unwrap();
    let (_, body) = h
        .post(
            "/security/lock/reset-with-password",
            fresh,
            json!({ "username": username, "password": PASSWORD }),
        )
        .await;
    assert_eq!(body["reason"], "locked_out");
}

#[tokio::test]
async fn credential_only_on_dead_session_is_401() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    set_session_until(&h.pool, user_id, None).await;
    let (status, _) = h
        .post(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": username, "password": PASSWORD }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// --- Round 6: auto-lock time in seconds -----------------------------------

#[tokio::test]
async fn idle_seconds_default_update_and_bounds() {
    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register().await;
    let (_, me) = h.get("/me", &token).await;
    assert_eq!((me["lock_idle_seconds"].clone(), me["lock_idle_minutes"].clone()), (json!(60), json!(1)));

    for (seconds, minutes) in [(10, 1), (90, 2), (3600, 60), (2_592_000, 43_200)] {
        assert_eq!(patch_settings(&h, &token, json!({ "idle_seconds": seconds })).await, StatusCode::NO_CONTENT);
        let (_, me) = h.get("/me", &token).await;
        assert_eq!(me["lock_idle_seconds"], seconds);
        assert_eq!(me["lock_idle_minutes"], minutes, "ceil(seconds / 60)");
    }

    for bad in [9, 0, -1, 2_592_001] {
        let (status, body) = h
            .send(
                reqwest::Method::PATCH,
                "/security/lock/settings",
                Some(&token),
                Some(json!({ "idle_seconds": bad })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(body, json!("idle_seconds must be between 10 and 2592000"));
    }
    assert_eq!(h.get("/me", &token).await.1["lock_idle_seconds"], 2_592_000, "unchanged by rejects");

    // Legacy minutes still accepted, stored as seconds.
    assert_eq!(patch_settings(&h, &token, json!({ "idle_minutes": 5 })).await, StatusCode::NO_CONTENT);
    let (_, me) = h.get("/me", &token).await;
    assert_eq!((me["lock_idle_seconds"].clone(), me["lock_idle_minutes"].clone()), (json!(300), json!(5)));

    // Neither field.
    assert_eq!(patch_settings(&h, &token, json!({})).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn idle_seconds_needs_unlocked_session() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    assert_eq!(patch_settings(&h, &token, json!({ "idle_seconds": 30 })).await, StatusCode::NO_CONTENT);
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    assert_eq!(patch_settings(&h, &token, json!({ "idle_seconds": 600 })).await, StatusCode::LOCKED);
    let legacy = legacy_token(user_id, &username);
    assert_eq!(patch_settings(&h, &legacy, json!({ "idle_seconds": 600 })).await, StatusCode::UNAUTHORIZED);
    assert_eq!(h.get("/me", &token).await.1["lock_idle_seconds"], 30);
}

// --- Round 7: per-user Notifications chat, security notices, tamper ------

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

impl Harness {
    async fn post_ua(&self, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .header("authorization", format!("Bearer {token}"))
            .header("user-agent", UA)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    async fn login(&self, username: &str) -> String {
        let (status, body) = self
            .send(
                reqwest::Method::POST,
                "/auth/login",
                None,
                Some(json!({ "username": username, "password": PASSWORD })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["token"].as_str().unwrap().to_string()
    }

    async fn notifications_chat(&self, token: &str) -> Option<Value> {
        let (status, chats) = self.get("/chats", token).await;
        assert_eq!(status, StatusCode::OK);
        chats.as_array().unwrap().iter().find(|c| c["is_notifications"] == true).cloned()
    }

    /// Texts of the security notices (New-login notices excluded).
    async fn notification_texts(&self, token: &str) -> Vec<String> {
        let Some(chat) = self.notifications_chat(token).await else { return Vec::new() };
        let chat_id = chat["chat_id"].as_str().unwrap();
        let (status, messages) = self.get(&format!("/chats/{chat_id}/messages"), token).await;
        assert_eq!(status, StatusCode::OK);
        messages
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                assert_eq!(m["author_id"], chat_service::SYSTEM_USER_ID.to_string(), "sent by the system user");
                m["text"].as_str().unwrap().to_string()
            })
            .filter(|text| !text.starts_with("🔐 New login"))
            .collect()
    }
}

#[tokio::test]
async fn notifications_chat_is_created_once_and_listed() {
    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register().await;
    assert!(h.notifications_chat(&token).await.is_none(), "lazy: not there before first use");

    let (status, a) = h.post("/chats/notifications", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let (_, b) = h.post("/chats/notifications", &token, json!({})).await;
    assert_eq!(a["chat_id"], b["chat_id"], "exactly one per user");

    let chat = h.notifications_chat(&token).await.expect("listed");
    assert_eq!(chat["chat_id"], a["chat_id"]);
    assert_eq!(chat["is_notifications"], true);
    assert_eq!(chat["is_self"], false);
    assert_eq!(chat["other_username"], "connect");
    assert_eq!(chat["other_user_id"], chat_service::SYSTEM_USER_ID.to_string());
    assert_eq!(chat["member_count"], 1);

    // Everyone else's chats don't carry the flag.
    let (_, saved) = h.post("/chats/saved", &token, json!({})).await;
    let (_, chats) = h.get("/chats", &token).await;
    let saved_row = chats.as_array().unwrap().iter().find(|c| c["chat_id"] == saved["chat_id"]).unwrap().clone();
    assert_eq!(saved_row["is_notifications"], false);
}

#[tokio::test]
async fn notifications_chat_is_read_only() {
    use chat_proto::chat::v1::envelope::Payload;
    use chat_proto::chat::v1::{EditMessage, Envelope, Op, SendMessage};
    use futures_util::{SinkExt, StreamExt};
    use prost::Message as _;
    use tokio_tungstenite::tungstenite::Message;

    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register().await;
    let (_, chat) = h.post("/chats/notifications", &token, json!({})).await;
    let chat_id: u64 = chat["chat_id"].as_str().unwrap().parse().unwrap();

    // Can't leave it, upload into it or forward into it.
    assert_eq!(
        h.send(reqwest::Method::DELETE, &format!("/chats/{chat_id}"), Some(&token), None).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, _) = h
        .post(&format!("/chats/{chat_id}/media/forward"), &token, json!({ "source_chat_id": "1", "media_id": "1" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut socket = ws::hello(&h, &token).await;
    ws::expect_hello_ack(&mut socket).await;
    for payload in [
        Payload::SendMessage(SendMessage {
            chat_id,
            text: "hi".into(),
            ..Default::default()
        }),
        Payload::EditMessage(EditMessage {
            chat_id,
            message_id: 1,
            text: "x".into(),
        }),
    ] {
        let op = if matches!(payload, Payload::SendMessage(_)) { Op::SendMessage } else { Op::EditMessage };
        let envelope = Envelope { op: op as i32, seq: 2, payload: Some(payload) };
        socket.send(Message::Binary(envelope.encode_to_vec().into())).await.unwrap();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(data) = frame else { panic!("expected an error envelope") };
        match Envelope::decode(data.as_ref()).unwrap().payload {
            Some(Payload::Error(err)) => assert_eq!(err.code, 403),
            other => panic!("expected 403 error, got {other:?}"),
        }
    }
    assert!(h.notification_texts(&token).await.is_empty(), "nothing was posted");
}

#[tokio::test]
async fn force_logout_posts_a_security_notice() {
    let Some(h) = harness().await else { return };
    let (username, _, token) = h.register_locked_user().await;
    for _ in 0..3 {
        h.post_ua("/security/lock/verify", &token, json!({ "passcode": "0000" })).await;
    }
    let fresh = h.login(&username).await;
    let texts = h.notification_texts(&fresh).await;
    assert_eq!(texts.len(), 1, "{texts:?}");
    let text = &texts[0];
    assert!(text.starts_with("⚠️ Someone entered a wrong passcode 3 times on Chrome on Windows (IP 127.0.0.1) at "), "{text}");
    assert!(text.ends_with("Z. That device was signed out. If it wasn't you, change your password."), "{text}");
    // The security notice plus the "New login" notice of the fresh login.
    let chat = h.notifications_chat(&fresh).await.unwrap();
    assert_eq!(chat["unread_count"], 2);
    assert!(chat["last_message"]["text"].as_str().unwrap().starts_with("🔐 New login"));
}

#[tokio::test]
async fn force_logout_via_password_reset_posts_a_notice() {
    let Some(h) = harness().await else { return };
    let (username, _, token) = h.register_locked_user().await;
    for _ in 0..3 {
        h.post_ua(
            "/security/lock/reset-with-password",
            &token,
            json!({ "username": username, "password": "wrong-password" }),
        )
        .await;
    }
    let fresh = h.login(&username).await;
    let texts = h.notification_texts(&fresh).await;
    assert_eq!(texts.len(), 1);
    assert!(texts[0].starts_with("⚠️ Someone entered a wrong password 3 times on Chrome on Windows (IP 127.0.0.1)"), "{}", texts[0]);
}

#[tokio::test]
async fn tamper_ends_session_locks_out_and_posts() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    let mut socket = ws::hello(&h, &token).await;
    ws::expect_hello_ack(&mut socket).await;
    assert_eq!(h.post("/security/lock/lock", &token, json!({})).await.0, StatusCode::NO_CONTENT);
    ws::expect_locked_close(&mut socket, std::time::Duration::from_secs(2)).await;

    // Allowed while locked.
    let (status, _) = h.post_ua("/security/lock/tamper", &token, json!({ "kind": "devtools" })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(h.unlocked_until(user_id).await, None, "session ended");
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.post("/security/lock/tamper", &token, json!({ "kind": "devtools" })).await.0, StatusCode::UNAUTHORIZED);

    let fresh = h.login(&username).await;
    let (_, body) = h.post("/security/lock/verify", &fresh, json!({ "passcode": "1234" })).await;
    assert_eq!(body["reason"], "locked_out", "30 s lockout set");
    let texts = h.notification_texts(&fresh).await;
    assert_eq!(texts.len(), 1);
    assert!(
        texts[0].starts_with("🚫 Someone tried to bypass App Lock (devtools) on Chrome on Windows (IP 127.0.0.1) at "),
        "{}",
        texts[0]
    );
    assert!(texts[0].ends_with("Z. That device was signed out."), "{}", texts[0]);
}

#[tokio::test]
async fn tamper_closes_open_socket_and_validates_input() {
    let Some(h) = harness().await else { return };
    let (username, user_id, token) = h.register_locked_user().await;
    for bad in [json!({ "kind": "x".repeat(65) }), json!({ "kind": "" }), json!({ "kind": "a\nb" })] {
        assert_eq!(h.post("/security/lock/tamper", &token, bad).await.0, StatusCode::BAD_REQUEST);
    }
    let legacy = legacy_token(user_id, &username);
    assert_eq!(h.post("/security/lock/tamper", &legacy, json!({ "kind": "x" })).await.0, StatusCode::UNAUTHORIZED);

    let mut socket = ws::hello(&h, &token).await;
    ws::expect_hello_ack(&mut socket).await;
    let (status, _) = h.post("/security/lock/tamper", &token, json!({ "kind": "x".repeat(64) })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    ws::expect_locked_close(&mut socket, std::time::Duration::from_secs(2)).await;
}

#[tokio::test]
async fn tamper_reports_capped_at_five_per_hour() {
    let Some(h) = harness().await else { return };
    let (username, _, _) = h.register_locked_user().await;
    for i in 0..7 {
        let token = h.login(&username).await;
        let (status, _) = h.post("/security/lock/tamper", &token, json!({ "kind": format!("k{i}") })).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(h.get("/chats", &token).await.0, StatusCode::UNAUTHORIZED, "session still ended past the cap (dead session: 401)");
    }
    let token = h.login(&username).await;
    assert_eq!(h.notification_texts(&token).await.len(), 5);
}

#[tokio::test]
async fn system_user_is_not_loginable_or_findable() {
    let Some(h) = harness().await else { return };
    let (_, _, token) = h.register().await;
    for password in ["", "!", "connect", PASSWORD] {
        let (status, _) = h
            .send(
                reqwest::Method::POST,
                "/auth/login",
                None,
                Some(json!({ "username": "connect", "password": password })),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(h.get("/users/lookup?username=connect", &token).await.0, StatusCode::NOT_FOUND);
    let (_, found) = h.get("/users/search?q=connect", &token).await;
    assert!(
        !found.as_array().unwrap().iter().any(|u| u["user_id"] == "1" || u["username"] == "connect"),
        "{found}"
    );
    let (status, _) = h
        .post("/chats/direct", &token, json!({ "with_user_id": chat_service::SYSTEM_USER_ID.to_string() }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .send(
            reqwest::Method::POST,
            "/auth/register",
            None,
            Some(json!({ "username": "connect", "password": PASSWORD })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

// --- Round 8: new-login notices with Terminate / It's me ------------------

fn sid_of(token: &str) -> String {
    #[derive(serde::Deserialize)]
    struct WithSid {
        sid: String,
    }
    let key = jsonwebtoken::DecodingKey::from_secret(JWT_SECRET.as_bytes()).unwrap();
    jsonwebtoken::decode::<WithSid>(token, &key, &jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256))
        .unwrap()
        .claims
        .sid
}

impl Harness {
    async fn login_ua(&self, username: &str) -> String {
        let response = self
            .http
            .post(format!("{}/auth/login", self.base))
            .header("user-agent", UA)
            .header("content-type", "application/json")
            .body(json!({ "username": username, "password": PASSWORD }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
        body["token"].as_str().unwrap().to_string()
    }

    /// Messages of the caller's Notifications chat, oldest first as served.
    async fn notification_messages(&self, token: &str) -> Vec<Value> {
        let Some(chat) = self.notifications_chat(token).await else { return Vec::new() };
        let chat_id = chat["chat_id"].as_str().unwrap();
        let (status, messages) = self.get(&format!("/chats/{chat_id}/messages"), token).await;
        assert_eq!(status, StatusCode::OK);
        messages.as_array().unwrap().clone()
    }

    async fn login_notice(&self, token: &str, sid: &str) -> Value {
        self.notification_messages(token)
            .await
            .into_iter()
            .find(|m| m["notice"]["sid"] == sid)
            .unwrap_or_else(|| panic!("no login notice for {sid}"))
    }
}

#[tokio::test]
async fn login_posts_pending_notice() {
    let Some(h) = harness().await else { return };
    let (username, _, first) = h.register().await;
    assert!(h.notification_messages(&first).await.is_empty(), "register posts nothing");

    let second = h.login_ua(&username).await;
    let sid = sid_of(&second);
    let notice = h.login_notice(&first, &sid).await;
    let text = notice["text"].as_str().unwrap();
    assert!(text.starts_with("🔐 New login: Chrome on Windows (IP 127.0.0.1) at "), "{text}");
    assert!(text.ends_with("Z."), "{text}");
    assert_eq!(notice["author_id"], "1");
    assert_eq!(
        notice["notice"],
        json!({ "kind": "login", "sid": sid, "status": "pending", "current": false })
    );
    // Seen from the new device itself it's the current session.
    assert_eq!(h.login_notice(&second, &sid).await["notice"]["current"], true);
    // Normal messages carry no notice.
    let (_, saved) = h.post("/chats/saved", &first, json!({})).await;
    let saved_id = saved["chat_id"].as_str().unwrap();
    let (_, msgs) = h.get(&format!("/chats/{saved_id}/messages"), &first).await;
    assert!(msgs.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn confirm_marks_notice_and_checks_ownership() {
    let Some(h) = harness().await else { return };
    let (username, _, first) = h.register().await;
    let second = h.login(&username).await;
    let sid = sid_of(&second);

    let (status, _) = h.post(&format!("/security/sessions/{sid}/confirm"), &first, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(h.login_notice(&first, &sid).await["notice"]["status"], "confirmed");

    assert_eq!(
        h.post("/security/sessions/0123456789abcdef0123456789abcdef/confirm", &first, json!({})).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, _, stranger) = h.register().await;
    assert_eq!(
        h.post(&format!("/security/sessions/{sid}/confirm"), &stranger, json!({})).await.0,
        StatusCode::NOT_FOUND,
        "someone else's sid"
    );
}

#[tokio::test]
async fn terminate_ends_a_lock_off_device_and_closes_its_socket() {
    let Some(h) = harness().await else { return };
    let (username, _, first) = h.register().await;
    let second = h.login(&username).await;
    let sid = sid_of(&second);
    let mut socket = ws::hello(&h, &second).await;
    ws::expect_hello_ack(&mut socket).await;

    let (status, body) = h
        .post(&format!("/security/sessions/{sid}/terminate"), &first, json!({ "password": PASSWORD }))
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": true })));

    // Lock is off, yet the terminated token is dead everywhere.
    assert_eq!(h.get("/chats", &second).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.get("/me", &second).await.0, StatusCode::UNAUTHORIZED);
    loop {
        match ws::next_frame(&mut socket, std::time::Duration::from_secs(2)).await {
            Ok(code) => {
                assert_eq!(code, crate::ws::CLOSE_TERMINATED);
                break;
            }
            Err(()) => continue,
        }
    }
    // A dead sid can't even open a socket.
    let mut again = ws::hello(&h, &second).await;
    assert_eq!(ws::next_frame(&mut again, std::time::Duration::from_secs(5)).await, Ok(crate::ws::CLOSE_TERMINATED));

    assert_eq!(h.login_notice(&first, &sid).await["notice"]["status"], "terminated");
    assert_eq!(h.get("/chats", &first).await.0, StatusCode::OK, "caller unaffected");
}

#[tokio::test]
async fn terminate_wrong_password_three_times_forces_caller_out() {
    let Some(h) = harness().await else { return };
    let (username, user_id, first) = h.register().await;
    let second = h.login(&username).await;
    let sid = sid_of(&second);
    let path = format!("/security/sessions/{sid}/terminate");

    for remaining in [2, 1] {
        let (status, body) = h.post(&path, &first, json!({ "password": "nope-nope" })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "ok": false, "reason": "wrong_password", "attempts_remaining": remaining }));
    }
    let (_, body) = h.post_ua(&path, &first, json!({ "password": "nope-nope" })).await;
    assert_eq!(body, json!({ "ok": false, "reason": "force_logout" }));

    assert_eq!(h.get("/chats", &first).await.0, StatusCode::UNAUTHORIZED, "caller signed out");
    assert_eq!(h.get("/chats", &second).await.0, StatusCode::OK, "target untouched");
    assert_eq!(h.login_notice(&second, &sid).await["notice"]["status"], "pending");
    let texts = h.notification_texts(&second).await;
    assert!(texts.iter().any(|t| t.starts_with("⚠️ Someone entered a wrong password 3 times on Chrome on Windows")), "{texts:?}");
    assert!(failed_attempts(&h.pool, user_id).await == 0);
    // Lockout applies to the next attempt from any session.
    let (_, body) = h.post(&path, &second, json!({ "password": PASSWORD })).await;
    assert_eq!(body["reason"], "locked_out");
}

#[tokio::test]
async fn terminate_rules() {
    let Some(h) = harness().await else { return };
    let (username, user_id, first) = h.register_locked_user().await;
    let second = h.login(&username).await;
    let sid = sid_of(&second);

    // Unknown / foreign sid: 404, counter untouched.
    let (status, _) = h
        .post("/security/sessions/ffffffffffffffffffffffffffffffff/terminate", &first, json!({ "password": "x" }))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(failed_attempts(&h.pool, user_id).await, 0);

    // Needs an unlocked session when the lock is on.
    assert_eq!(h.post("/security/lock/lock", &first, json!({})).await.0, StatusCode::NO_CONTENT);
    let path = format!("/security/sessions/{sid}/terminate");
    assert_eq!(h.post(&path, &first, json!({ "password": PASSWORD })).await.0, StatusCode::LOCKED);
    assert_eq!(h.post(&format!("/security/sessions/{sid}/confirm"), &first, json!({})).await.0, StatusCode::LOCKED);

    // Terminating your own current session is allowed.
    let own = sid_of(&second);
    let (status, body) = h
        .post(&format!("/security/sessions/{own}/terminate"), &second, json!({ "password": PASSWORD }))
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": true })));
    assert_eq!(h.get("/chats", &second).await.0, StatusCode::UNAUTHORIZED);

    // Sid-less legacy token: 401 when the lock is on.
    let legacy = legacy_token(user_id, &username);
    assert_eq!(h.post(&path, &legacy, json!({ "password": PASSWORD })).await.0, StatusCode::UNAUTHORIZED);
}
