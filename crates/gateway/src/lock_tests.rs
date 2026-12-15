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
        axum::serve(listener, crate::build_router(state)).await.unwrap();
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

    // The device session is gone: still locked, and can't be unlocked.
    assert_eq!(h.unlocked_until(user_id).await, None);
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::LOCKED);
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
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::LOCKED);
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
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::LOCKED);
    assert_eq!(h.post("/security/lock/heartbeat", &token, json!({})).await.0, StatusCode::LOCKED);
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
    assert_eq!(h.get("/chats", &token).await.0, StatusCode::LOCKED);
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
    assert_eq!(h.get("/me", &token).await.1["lock_enabled"], false);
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
