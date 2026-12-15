use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::IntoResponse;
use futures_util::stream::SplitStream;
use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use tokio::sync::{mpsc, watch, Mutex};

use chat_proto::chat::v1::envelope::Payload;
use chat_proto::chat::v1::{
    CallAnswer, CallEnd, CallInvite, CallSignal, DeleteMessage, EditMessage, Envelope, Error as ProtoError,
    ForwardedFrom as ProtoForwardedFrom, HeartbeatAck, HelloAck, Media as ProtoMedia, MessageCreated, MessageDeleted,
    MessageEdited, Op, ReplyPreview as ProtoReplyPreview, SendMessage, Typing,
};
use chat_service::{ForwardedFromRef, MediaRef};

use crate::state::AppState;

pub async fn upgrade(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

/// App Lock v2: close code sent when the device session is locked (at
/// hello, on a lock/force-logout notification, or by a re-check).
/// 4000-4999 is the app-private range.
pub const CLOSE_LOCKED: u16 = 4423;
/// Close code when the device session no longer exists: terminated from
/// another device ("Terminate" on a New-login notice) or otherwise gone.
pub const CLOSE_TERMINATED: u16 = 4401;
/// Idle expiry (no heartbeat) has no event to push, so an open socket also
/// re-checks on this timer. Explicit locks and force-logouts arrive at once
/// over NATS (`publish_session_locked`).
const LOCK_RECHECK: Duration = Duration::from_secs(5);
/// How stale the per-frame lock check may be.
const LOCK_CACHE_TTL: Duration = Duration::from_secs(1);

fn close_frame(code: u16) -> Message {
    let reason = if code == CLOSE_TERMINATED { "terminated" } else { "locked" };
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

/// Resolves once the gate flips to locked (or its sender is gone). Drops
/// the watch borrow before returning so the future stays `Send`.
async fn wait_locked(locked_rx: &mut watch::Receiver<bool>) {
    let _ = locked_rx.wait_for(|locked| *locked).await.map(|_| ());
}

fn session_lock_subject(user_id: i64) -> String {
    format!("user.{user_id}.lock")
}

const TERMINATED_SUFFIX: &str = ":terminated";

/// Tells the sockets of one device session (`sid`) to close now with 4423:
/// sent on `/security/lock/lock` and on every `ForceLogout`.
pub(crate) async fn publish_session_locked(state: &AppState, user_id: i64, sid: &str) {
    publish_session_close(state, user_id, sid.to_string()).await;
}

/// Same, with 4401: the session was terminated from another device.
pub(crate) async fn publish_session_terminated(state: &AppState, user_id: i64, sid: &str) {
    publish_session_close(state, user_id, format!("{sid}{TERMINATED_SUFFIX}")).await;
}

async fn publish_session_close(state: &AppState, user_id: i64, payload: String) {
    let subject = session_lock_subject(user_id);
    if let Err(err) = state.nats.publish(subject.clone(), payload.into()).await {
        tracing::warn!(?err, %subject, "failed to notify sockets of session lock");
    }
}

/// The close code a `user.<id>.lock` payload means for the socket of `sid`.
fn close_code_for(payload: &[u8], sid: &str) -> Option<u16> {
    if payload == sid.as_bytes() {
        Some(CLOSE_LOCKED)
    } else if payload.strip_suffix(TERMINATED_SUFFIX.as_bytes()) == Some(sid.as_bytes()) {
        Some(CLOSE_TERMINATED)
    } else {
        None
    }
}

/// Same rule as the HTTP lock guard: a token whose session row is gone is
/// dead (4401), lock or no lock; with the lock on, the session must have a
/// `sid` and be unlocked (4423). Fails closed (4423) on a DB error.
async fn session_close_code(state: &AppState, user_id: i64, sid: Option<&str>) -> Option<u16> {
    match state.auth.lock_state(user_id, sid).await {
        Ok(Some(lock)) if sid.is_some() && !lock.session_exists => Some(CLOSE_TERMINATED),
        Ok(Some(lock)) if lock.is_locked() => Some(CLOSE_LOCKED),
        Ok(_) => None,
        Err(err) => {
            tracing::warn!(?err, user_id, "app lock lookup failed; closing socket");
            Some(CLOSE_LOCKED)
        }
    }
}

/// One socket's view of its device session's lock state. Once locked it
/// stays locked (the socket is closing); `locked` is a watch so both the
/// reader loop and the writer task wake up on it.
struct LockGate {
    state: Arc<AppState>,
    user_id: i64,
    sid: Option<String>,
    locked: watch::Sender<bool>,
    /// Close code to send once `locked` flips (first reason wins).
    close_code: std::sync::atomic::AtomicU16,
    last_check: Mutex<Option<tokio::time::Instant>>,
}

impl LockGate {
    fn mark_locked(&self, code: u16) {
        if !*self.locked.borrow() {
            self.close_code.store(code, std::sync::atomic::Ordering::SeqCst);
        }
        self.locked.send_replace(true);
    }

    fn close_frame(&self) -> Message {
        close_frame(self.close_code.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Cached for `LOCK_CACHE_TTL`, so checking before every inbound op and
    /// every outbound frame costs at most one query per second.
    async fn is_locked(&self) -> bool {
        if *self.locked.borrow() {
            return true;
        }
        let mut last_check = self.last_check.lock().await;
        if let Some(at) = *last_check
            && at.elapsed() < LOCK_CACHE_TTL
        {
            return *self.locked.borrow();
        }
        let code = session_close_code(&self.state, self.user_id, self.sid.as_deref()).await;
        *last_check = Some(tokio::time::Instant::now());
        if let Some(code) = code {
            self.mark_locked(code);
        }
        code.is_some()
    }
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sink, mut stream) = socket.split();

    let Some((user_id, sid)) = authenticate(&mut stream, &state).await else {
        return;
    };
    let (locked_tx, mut locked_rx) = watch::channel(false);
    let gate = Arc::new(LockGate {
        state: state.clone(),
        user_id,
        sid: sid.clone(),
        locked: locked_tx,
        close_code: std::sync::atomic::AtomicU16::new(CLOSE_LOCKED),
        last_check: Mutex::new(None),
    });

    // Subscribe before the first check so a lock landing in between isn't
    // missed.
    let lock_listener = match (&sid, state.nats.subscribe(session_lock_subject(user_id)).await) {
        (Some(sid), Ok(mut subscriber)) => {
            let gate = gate.clone();
            let sid = sid.clone();
            Some(tokio::spawn(async move {
                while let Some(message) = subscriber.next().await {
                    if let Some(code) = close_code_for(message.payload.as_ref(), &sid) {
                        gate.mark_locked(code);
                        break;
                    }
                }
            }))
        }
        (_, Err(err)) => {
            tracing::warn!(?err, user_id, "failed to subscribe to session lock notifications");
            None
        }
        (None, Ok(_)) => None,
    };

    if gate.is_locked().await {
        tracing::info!(user_id, "hello refused: device session locked");
        let _ = sink.send(gate.close_frame()).await;
        if let Some(handle) = lock_listener {
            handle.abort();
        }
        return;
    }
    tracing::info!(user_id, "client authenticated");

    // Every outgoing frame — the hello ack, heartbeat acks, errors, and
    // fanned-out messages from NATS — funnels through this channel into a
    // single task that owns the socket's write half. It checks the lock
    // gate before every frame and sends the 4423 close as soon as the
    // session locks, so nothing reaches a locked device.
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let writer = {
        let gate = gate.clone();
        let mut locked_rx = gate.locked.subscribe();
        tokio::spawn(async move {
            let mut sink = sink;
            loop {
                tokio::select! {
                    bytes = rx.recv() => {
                        let Some(bytes) = bytes else { break };
                        if gate.is_locked().await {
                            let _ = sink.send(gate.close_frame()).await;
                            break;
                        }
                        if sink.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    _ = wait_locked(&mut locked_rx) => {
                        let _ = sink.send(gate.close_frame()).await;
                        break;
                    }
                }
            }
        })
    };

    if send_direct(&tx, &hello_ack_envelope()).await.is_err() {
        writer.abort();
        if let Some(handle) = lock_listener {
            handle.abort();
        }
        return;
    }

    let subscriptions = subscribe_to_memberships(&state, user_id, tx.clone()).await;
    if let Some(handle) = lock_listener {
        subscriptions.handles.lock().await.push(handle);
    }

    let mut lock_check = tokio::time::interval_at(tokio::time::Instant::now() + LOCK_RECHECK, LOCK_RECHECK);
    loop {
        let msg = tokio::select! {
            msg = stream.next() => msg,
            _ = lock_check.tick() => {
                if gate.is_locked().await {
                    break;
                }
                continue;
            }
            _ = wait_locked(&mut locked_rx) => break,
        };
        let Some(Ok(msg)) = msg else { break };
        let data = match msg {
            Message::Binary(data) => data,
            Message::Close(_) => break,
            _ => continue,
        };

        let Ok(envelope) = Envelope::decode(data.as_ref()) else {
            let _ = send_direct(&tx, &error_envelope(400, "could not decode envelope")).await;
            continue;
        };
        // No op (send/edit/delete/typing/calls) from a locked session.
        if gate.is_locked().await {
            break;
        }

        match envelope.payload {
            Some(Payload::Heartbeat(_)) => {
                let ack = Envelope {
                    op: Op::HeartbeatAck as i32,
                    seq: envelope.seq,
                    payload: Some(Payload::HeartbeatAck(HeartbeatAck {
                        server_time_ms: now_ms(),
                    })),
                };
                if send_direct(&tx, &ack).await.is_err() {
                    break;
                }
            }
            Some(Payload::SendMessage(send_message)) => {
                if let Err(err) = handle_send_message(&state, user_id, send_message).await {
                    let _ = send_direct(&tx, &err).await;
                }
            }
            Some(Payload::EditMessage(edit_message)) => {
                if let Err(err) = handle_edit_message(&state, user_id, edit_message).await {
                    let _ = send_direct(&tx, &err).await;
                }
            }
            Some(Payload::DeleteMessage(delete_message)) => {
                if let Err(err) = handle_delete_message(&state, user_id, delete_message).await {
                    let _ = send_direct(&tx, &err).await;
                }
            }
            Some(Payload::Typing(typing)) => {
                let chat_id = typing.chat_id as i64;
                let envelope = Envelope {
                    op: Op::Typing as i32,
                    seq: 0,
                    payload: Some(Payload::Typing(Typing {
                        user_id: user_id as u64,
                        ..typing
                    })),
                };
                if let Err(err) = relay_to_chat(&state, user_id, chat_id, envelope).await {
                    let _ = send_direct(&tx, &err).await;
                }
            }
            // Calling is signaled entirely by relaying these four through
            // the same per-chat NATS subject messages use — the server
            // never inspects SDP/ICE contents, only checks membership and
            // stamps the real sender onto each one.
            Some(Payload::CallInvite(invite)) => {
                let chat_id = invite.chat_id as i64;
                let envelope = Envelope {
                    op: Op::CallInvite as i32,
                    seq: 0,
                    payload: Some(Payload::CallInvite(CallInvite {
                        user_id: user_id as u64,
                        ..invite
                    })),
                };
                if let Err(err) = relay_to_chat(&state, user_id, chat_id, envelope).await {
                    let _ = send_direct(&tx, &err).await;
                }
            }
            Some(Payload::CallAnswer(answer)) => {
                let chat_id = answer.chat_id as i64;
                let envelope = Envelope {
                    op: Op::CallAnswer as i32,
                    seq: 0,
                    payload: Some(Payload::CallAnswer(CallAnswer {
                        user_id: user_id as u64,
                        ..answer
                    })),
                };
                if let Err(err) = relay_to_chat(&state, user_id, chat_id, envelope).await {
                    let _ = send_direct(&tx, &err).await;
                }
            }
            Some(Payload::CallSignal(signal)) => {
                let chat_id = signal.chat_id as i64;
                let envelope = Envelope {
                    op: Op::CallSignal as i32,
                    seq: 0,
                    payload: Some(Payload::CallSignal(CallSignal {
                        user_id: user_id as u64,
                        ..signal
                    })),
                };
                if let Err(err) = relay_to_chat(&state, user_id, chat_id, envelope).await {
                    let _ = send_direct(&tx, &err).await;
                }
            }
            Some(Payload::CallEnd(end)) => {
                let chat_id = end.chat_id as i64;
                let envelope = Envelope {
                    op: Op::CallEnd as i32,
                    seq: 0,
                    payload: Some(Payload::CallEnd(CallEnd {
                        user_id: user_id as u64,
                        ..end
                    })),
                };
                if let Err(err) = relay_to_chat(&state, user_id, chat_id, envelope).await {
                    let _ = send_direct(&tx, &err).await;
                }
            }
            _ => {
                let _ = send_direct(&tx, &error_envelope(400, "unexpected payload for this connection state")).await;
            }
        }
    }

    for handle in subscriptions.handles.lock().await.drain(..) {
        handle.abort();
    }
    if *gate.locked.borrow() {
        // The writer is sending the 4423 close; give it a moment to flush.
        let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    } else {
        writer.abort();
    }
}

/// Reads the first frame, requires it to be `Hello`, and resolves its token
/// to a real user ID. Anything else (wrong op, bad token, timeout) closes
/// the connection without a reply — there's no session yet to reply on.
async fn authenticate(stream: &mut SplitStream<WebSocket>, state: &AppState) -> Option<(i64, Option<String>)> {
    let first = tokio::time::timeout(Duration::from_secs(10), stream.next()).await;
    let Ok(Some(Ok(Message::Binary(data)))) = first else {
        return None;
    };
    let hello = match Envelope::decode(data.as_ref()).ok()?.payload {
        Some(Payload::Hello(hello)) => hello,
        _ => return None,
    };
    state.auth.verify_token(&hello.token).ok().map(|claims| (claims.user_id, claims.sid))
}

/// All NATS subscriptions a connection is holding — both the per-chat ones
/// taken at `Hello` and any added afterward. Shared with the control-subject
/// listener so it can add a new chat subscription without the connection
/// reconnecting, and with the disconnect path so everything gets aborted.
struct Subscriptions {
    handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    chat_ids: Mutex<HashSet<i64>>,
}

async fn subscribe_to_memberships(state: &Arc<AppState>, user_id: i64, tx: mpsc::Sender<Vec<u8>>) -> Arc<Subscriptions> {
    let subs = Arc::new(Subscriptions {
        handles: Mutex::new(Vec::new()),
        chat_ids: Mutex::new(HashSet::new()),
    });

    let chat_ids = match state.chat.chats_for_user(user_id).await {
        Ok(ids) => ids,
        Err(err) => {
            tracing::warn!(?err, user_id, "failed to load chat memberships");
            Vec::new()
        }
    };
    for chat_id in chat_ids {
        subscribe_to_chat(state, chat_id, tx.clone(), &subs).await;
    }

    // Memberships are only snapshotted above — a chat created *after* this
    // connection opened (e.g. the other side was already online when you
    // started a new chat with them) would otherwise never reach them until
    // they reconnect. `create_direct_chat` publishes here to close that gap.
    let control_subject = format!("user.{user_id}.new_chat");
    match state.nats.subscribe(control_subject.clone()).await {
        Ok(mut subscriber) => {
            let state = state.clone();
            let tx = tx.clone();
            let subs_for_control = subs.clone();
            let handle = tokio::spawn(async move {
                while let Some(message) = subscriber.next().await {
                    let Ok(text) = std::str::from_utf8(&message.payload) else { continue };
                    let Ok(chat_id) = text.parse::<i64>() else { continue };
                    subscribe_to_chat(&state, chat_id, tx.clone(), &subs_for_control).await;
                }
            });
            subs.handles.lock().await.push(handle);
        }
        Err(err) => tracing::warn!(?err, %control_subject, "failed to subscribe to new-chat notifications"),
    }

    // Envelopes meant for this user's sessions only (see `publish_to_user`),
    // forwarded verbatim like a chat subject's.
    let user_subject = user_events_subject(user_id);
    match state.nats.subscribe(user_subject.clone()).await {
        Ok(mut subscriber) => {
            let tx = tx.clone();
            let handle = tokio::spawn(async move {
                while let Some(message) = subscriber.next().await {
                    if tx.send(message.payload.to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            subs.handles.lock().await.push(handle);
        }
        Err(err) => tracing::warn!(?err, %user_subject, "failed to subscribe to user events"),
    }

    subs
}

fn user_events_subject(user_id: i64) -> String {
    format!("user.{user_id}.events")
}

/// Subscribes to a single chat's NATS subject and forwards every message
/// straight into this connection's outgoing channel. No-op if already
/// subscribed, so it's safe to call both at `Hello` and again from the
/// `new_chat` control listener for the same chat.
async fn subscribe_to_chat(state: &Arc<AppState>, chat_id: i64, tx: mpsc::Sender<Vec<u8>>, subs: &Arc<Subscriptions>) {
    {
        let mut chat_ids = subs.chat_ids.lock().await;
        if !chat_ids.insert(chat_id) {
            return;
        }
    }

    let subject = format!("chat.{chat_id}");
    match state.nats.subscribe(subject.clone()).await {
        Ok(mut subscriber) => {
            let handle = tokio::spawn(async move {
                while let Some(message) = subscriber.next().await {
                    if tx.send(message.payload.to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            subs.handles.lock().await.push(handle);
        }
        Err(err) => tracing::warn!(?err, %subject, "failed to subscribe to chat"),
    }
}

/// Secret chats carry only an encrypted text body: no media, forward or
/// media-group references, and the text must be a valid `sc1.` payload.
/// Replies are allowed — the reply preview is the quoted message's own
/// `sc1.` ciphertext, so the server still never sees plaintext.
fn secret_send_violation(m: &SendMessage) -> Option<&'static str> {
    if m.media.is_some()
        || m.forwarded_from.is_some()
        || m.media_group_id != 0
        || !chat_service::secret::is_valid_secret_body(&m.text)
    {
        Some("secret chats accept encrypted text only")
    } else {
        None
    }
}

/// A secret chat's edit replaces the body with new ciphertext — it must be a
/// valid `sc1.` payload, never plaintext.
fn secret_edit_violation(text: &str) -> Option<&'static str> {
    if chat_service::secret::is_valid_secret_body(text) {
        None
    } else {
        Some("secret chats accept encrypted text only")
    }
}

/// Persists the message, then publishes it to NATS instead of replying on
/// this socket directly — the sender gets their own copy back through the
/// same subscription every other member uses, so every client (including
/// other tabs of the same user) sees one consistent delivery path.
async fn handle_send_message(state: &AppState, user_id: i64, send_message: SendMessage) -> Result<(), Envelope> {
    let chat_id = send_message.chat_id as i64;

    // `member_role` doubles as the membership check here (non-member ->
    // `None`) — every other chat kind has a role column default of
    // 'member' too, so this replaces a separate `is_member` call rather
    // than adding one on top of it.
    let my_role = match state.chat.member_role(chat_id, user_id).await {
        Ok(Some(role)) => role,
        Ok(None) => return Err(error_envelope(403, "not a member of this chat")),
        Err(err) => {
            tracing::error!(?err, "membership check failed");
            return Err(error_envelope(500, "database error"));
        }
    };

    // A channel is a broadcast surface — only its owner/admins may post;
    // everyone else is a read-only subscriber. Every other chat kind (direct,
    // self, group) has no such restriction, same as before this check existed.
    match state.chat.chat_kind(chat_id).await {
        Ok(Some(kind)) if kind == "channel" => {
            if !matches!(my_role.as_str(), "owner" | "admin") {
                return Err(error_envelope(403, "only channel admins can post here"));
            }
        }
        Ok(Some(kind)) if kind == "notifications" => {
            return Err(error_envelope(403, "the notifications chat is read-only"));
        }
        Ok(Some(kind)) if kind == "secret" => {
            if let Some(msg) = secret_send_violation(&send_message) {
                return Err(error_envelope(400, msg));
            }
        }
        Ok(_) => {}
        Err(err) => {
            tracing::error!(?err, "chat kind check failed");
            return Err(error_envelope(500, "database error"));
        }
    }

    reject_if_blocked(state, chat_id, user_id).await?;

    let incoming_media = send_message.media.as_ref().map(|m| MediaRef {
        media_id: m.media_id as i64,
        kind: m.kind.clone(),
        mime: m.mime.clone(),
        name: (!m.name.is_empty()).then(|| m.name.clone()),
        size: m.size as i64,
        duration_ms: (m.duration_ms != 0).then_some(m.duration_ms as i64),
    });
    let reply_to_id = (send_message.reply_to_id != 0).then_some(send_message.reply_to_id as i64);
    let media_group_id = (send_message.media_group_id != 0).then_some(send_message.media_group_id as i64);
    let forwarded_from = send_message.forwarded_from.as_ref().map(|f| ForwardedFromRef {
        user_id: f.user_id as i64,
        username: f.username.clone(),
    });

    let message = state
        .chat
        .insert_message(
            chat_id,
            user_id,
            send_message.text,
            incoming_media,
            media_group_id,
            reply_to_id,
            forwarded_from,
            "text",
        )
        .await
        .map_err(|err| {
            tracing::error!(?err, "failed to persist message");
            error_envelope(500, "failed to persist message")
        })?;

    // The URL is minted fresh here, never stored — the DB only ever holds
    // `media_id`, so this is the one place a (short-lived) link to the
    // actual bytes comes into existence.
    let media = message.media.as_ref().map(|m| ProtoMedia {
        media_id: m.media_id as u64,
        kind: m.kind.clone(),
        mime: m.mime.clone(),
        name: m.name.clone().unwrap_or_default(),
        size: m.size as u64,
        duration_ms: m.duration_ms.unwrap_or(0) as u64,
        url: state.media.signed_url(chat_id, m.media_id),
    });
    let reply_preview = message.reply_preview.as_ref().map(|r| ProtoReplyPreview {
        message_id: r.message_id as u64,
        author_id: r.author_id as u64,
        text: r.text.clone(),
        media_kind: r.media_kind.clone().unwrap_or_default(),
        deleted: r.deleted,
    });
    let forwarded_from = message.forwarded_from.as_ref().map(|f| ProtoForwardedFrom {
        user_id: f.user_id as u64,
        username: f.username.clone(),
    });

    let envelope = Envelope {
        op: Op::MessageCreated as i32,
        seq: 0,
        payload: Some(Payload::MessageCreated(MessageCreated {
            id: message.id as u64,
            chat_id: message.chat_id as u64,
            author_id: message.author_id as u64,
            text: message.text,
            created_at_ms: message.created_at_ms,
            client_nonce: send_message.client_nonce,
            media,
            reply_to_id: message.reply_to_id.unwrap_or(0) as u64,
            reply_preview,
            forwarded_from,
            kind: message.kind,
            media_group_id: message.media_group_id.unwrap_or(0) as u64,
        })),
    };

    publish_to_chat(state, chat_id, &envelope).await.map_err(|err| {
        tracing::error!(?err, "failed to publish message to nats");
        error_envelope(502, "message saved but could not be delivered")
    })
}

/// A direct chat has exactly one "other" member — if either side has
/// blocked the other, sending into this chat is refused, same rule as
/// starting one in the first place (see `http::create_direct_chat`).
async fn reject_if_blocked(state: &AppState, chat_id: i64, user_id: i64) -> Result<(), Envelope> {
    let members = state.chat.member_ids(chat_id).await.map_err(|err| {
        tracing::error!(?err, "member lookup failed");
        error_envelope(500, "database error")
    })?;
    for other in members.into_iter().filter(|&id| id != user_id) {
        match state.chat.is_blocked(user_id, other).await {
            Ok(true) => return Err(error_envelope(403, "blocked")),
            Ok(false) => {}
            Err(err) => {
                tracing::error!(?err, "block check failed");
                return Err(error_envelope(500, "database error"));
            }
        }
    }
    Ok(())
}

/// Edits are author-only and only ever change `text` — media/reply/forward
/// references on the message are immutable once sent.
async fn handle_edit_message(state: &AppState, user_id: i64, edit_message: EditMessage) -> Result<(), Envelope> {
    let chat_id = edit_message.chat_id as i64;

    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return Err(error_envelope(403, "not a member of this chat")),
        Err(err) => {
            tracing::error!(?err, "membership check failed");
            return Err(error_envelope(500, "database error"));
        }
    }

    let is_secret = match state.chat.chat_kind(chat_id).await {
        Ok(Some(kind)) if kind == "notifications" => {
            return Err(error_envelope(403, "the notifications chat is read-only"));
        }
        Ok(Some(kind)) if kind == "secret" => {
            if let Some(msg) = secret_edit_violation(&edit_message.text) {
                return Err(error_envelope(400, msg));
            }
            true
        }
        Ok(_) => false,
        Err(err) => {
            tracing::error!(?err, "chat kind check failed");
            return Err(error_envelope(500, "database error"));
        }
    };

    let edited = state
        .chat
        .edit_message(chat_id, edit_message.message_id as i64, user_id, edit_message.text)
        .await
        .map_err(|err| {
            tracing::error!(?err, "failed to edit message");
            error_envelope(500, "failed to edit message")
        })?;
    let Some((id, text, edited_at_ms)) = edited else {
        return Err(error_envelope(404, "message not found, already deleted, or not yours"));
    };

    let envelope = Envelope {
        op: Op::MessageEdited as i32,
        seq: 0,
        payload: Some(Payload::MessageEdited(MessageEdited {
            id: id as u64,
            chat_id: chat_id as u64,
            text,
            edited_at_ms,
        })),
    };
    // A secret message withheld from one member: the new ciphertext goes to
    // the hider's own sessions only, never to `chat.<id>`. (`edit_message`
    // already refused it if it is withheld from the editor, so the hider is
    // the editor.)
    let hidden_by = if is_secret {
        state.chat.partner_hidden_by(id).await.map_err(|err| {
            tracing::error!(?err, "hidden check failed");
            error_envelope(500, "database error")
        })?
    } else {
        None
    };
    let published = if let Some(hider) = hidden_by {
        publish_to_user(state, hider, &envelope).await
    } else {
        publish_to_chat(state, chat_id, &envelope).await
    };
    published.map_err(|err| {
        tracing::error!(?err, "failed to publish edit to nats");
        error_envelope(502, "edit saved but could not be delivered")
    })
}

/// Delete "for everyone": author-only in groups/channels, but either
/// participant may delete any message in a 1:1 (`direct`/`secret`) chat.
/// Delete-for-me-only is the HTTP `.../hide` route. Deletes are soft: the
/// row and its id stay so reply quotes pointing at it keep resolving to a
/// tombstone instead of breaking.
async fn handle_delete_message(state: &AppState, user_id: i64, delete_message: DeleteMessage) -> Result<(), Envelope> {
    let chat_id = delete_message.chat_id as i64;
    let message_id = delete_message.message_id as i64;

    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return Err(error_envelope(403, "not a member of this chat")),
        Err(err) => {
            tracing::error!(?err, "membership check failed");
            return Err(error_envelope(500, "database error"));
        }
    }

    let deleted = state.chat.delete_message(chat_id, message_id, user_id).await.map_err(|err| {
        tracing::error!(?err, "failed to delete message");
        error_envelope(500, "failed to delete message")
    })?;
    let Some(deleted) = deleted else {
        return Err(error_envelope(404, "message not found, already deleted, or not allowed"));
    };

    if let Some(old_media) = deleted.old_media {
        state.media.delete(chat_id, old_media.media_id, &old_media.kind, &old_media.mime).await;
    }

    let envelope = Envelope {
        op: Op::MessageDeleted as i32,
        seq: 0,
        payload: Some(Payload::MessageDeleted(MessageDeleted {
            id: message_id as u64,
            chat_id: chat_id as u64,
            deleted_at_ms: deleted.deleted_at_ms,
        })),
    };
    // A secret message withheld from one member: the other member is told
    // nothing about it, so only the hider's sessions hear of the delete.
    // (`delete_message` refused it if it is withheld from the caller, so
    // the hider is the caller.)
    let hidden_by = state.chat.partner_hidden_by(message_id).await.map_err(|err| {
        tracing::error!(?err, "hidden check failed");
        error_envelope(500, "database error")
    })?;
    let published = match hidden_by {
        Some(hider) => publish_to_user(state, hider, &envelope).await,
        None => publish_to_chat(state, chat_id, &envelope).await,
    };
    published.map_err(|err| {
        tracing::error!(?err, "failed to publish delete to nats");
        error_envelope(502, "delete saved but could not be delivered")
    })
}

/// Shared by everything that's pure fan-out with no persistence (typing,
/// call signaling): checks membership, then republishes the envelope
/// verbatim to the chat's NATS subject. Never touches Postgres beyond the
/// membership check.
async fn relay_to_chat(state: &AppState, user_id: i64, chat_id: i64, envelope: Envelope) -> Result<(), Envelope> {
    match state.chat.is_member(chat_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return Err(error_envelope(403, "not a member of this chat")),
        Err(err) => {
            tracing::error!(?err, "membership check failed");
            return Err(error_envelope(500, "database error"));
        }
    }

    publish_to_chat(state, chat_id, &envelope).await.map_err(|err| {
        tracing::error!(?err, "failed to relay envelope to nats");
        error_envelope(502, "could not deliver")
    })
}

/// To every open session of one user only (other members never see it).
pub(crate) async fn publish_to_user(state: &AppState, user_id: i64, envelope: &Envelope) -> Result<(), async_nats::PublishError> {
    state.nats.publish(user_events_subject(user_id), encode(envelope).into()).await
}

pub(crate) async fn publish_to_chat(state: &AppState, chat_id: i64, envelope: &Envelope) -> Result<(), async_nats::PublishError> {
    state.nats.publish(format!("chat.{chat_id}"), encode(envelope).into()).await
}

fn hello_ack_envelope() -> Envelope {
    Envelope {
        op: Op::HelloAck as i32,
        seq: 0,
        payload: Some(Payload::HelloAck(HelloAck {
            session_id: uuid::Uuid::new_v4().to_string(),
            server_time_ms: now_ms(),
        })),
    }
}

fn error_envelope(code: u32, message: &str) -> Envelope {
    Envelope {
        op: Op::Error as i32,
        seq: 0,
        payload: Some(Payload::Error(ProtoError {
            code,
            message: message.to_string(),
        })),
    }
}

pub(crate) fn encode(envelope: &Envelope) -> Vec<u8> {
    let mut buf = Vec::with_capacity(envelope.encoded_len());
    envelope
        .encode(&mut buf)
        .expect("encoding a valid message into a growable buffer cannot fail");
    buf
}

async fn send_direct(tx: &mpsc::Sender<Vec<u8>>, envelope: &Envelope) -> Result<(), ()> {
    tx.send(encode(envelope)).await.map_err(|_| ())
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

#[cfg(test)]
mod close_code_tests {
    use super::*;

    #[test]
    fn payloads_map_to_close_codes() {
        assert_eq!(close_code_for(b"abc", "abc"), Some(CLOSE_LOCKED));
        assert_eq!(close_code_for(b"abc:terminated", "abc"), Some(CLOSE_TERMINATED));
        assert_eq!(close_code_for(b"abd", "abc"), None);
        assert_eq!(close_code_for(b"abd:terminated", "abc"), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_msg() -> SendMessage {
        SendMessage {
            text: "sc1.AAAAAAAAAAAAAAAA.QUJD".into(),
            ..Default::default()
        }
    }

    #[test]
    fn secret_send_accepts_plain_encrypted_text() {
        assert_eq!(secret_send_violation(&ok_msg()), None);
    }

    #[test]
    fn secret_edit_accepts_encrypted_text_only() {
        assert_eq!(secret_edit_violation("sc1.AAAAAAAAAAAAAAAA.QUJD"), None);
        assert!(secret_edit_violation("plain edit").is_some());
        assert!(secret_edit_violation("").is_some());
    }

    #[test]
    fn secret_send_allows_reply_to() {
        let mut m = ok_msg();
        m.reply_to_id = 5;
        assert_eq!(secret_send_violation(&m), None);
    }

    #[test]
    fn secret_send_rejects_plaintext_and_references() {
        let mut m = ok_msg();
        m.text = "hi".into();
        assert!(secret_send_violation(&m).is_some());
        let mut m = ok_msg();
        m.media_group_id = 5;
        assert!(secret_send_violation(&m).is_some());
        let mut m = ok_msg();
        m.media = Some(Default::default());
        assert!(secret_send_violation(&m).is_some());
        let mut m = ok_msg();
        m.forwarded_from = Some(Default::default());
        assert!(secret_send_violation(&m).is_some());
    }
}
