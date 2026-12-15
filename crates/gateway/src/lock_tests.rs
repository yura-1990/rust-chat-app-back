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

    // Nothing these tests call publishes to NATS; don't require a server.
    let nats = async_nats::ConnectOptions::new()
        .retry_on_initial_connect()
        .connect("127.0.0.1:4222")
        .await
        .expect("nats client");

    let state = Arc::new(AppState {
        auth: AuthService::new(pool.clone(), SnowflakeGenerator::new(901), JWT_SECRET.to_string()),
        chat: ChatService::new(pool.clone(), SnowflakeGenerator::new(902)),
        nats,
        media: MediaStore::new(std::env::temp_dir().join("app-lock-v2-test-media"), JWT_SECRET.to_string()),
        media_ids: SnowflakeGenerator::new(903),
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
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["reason"], "locked_out");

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
