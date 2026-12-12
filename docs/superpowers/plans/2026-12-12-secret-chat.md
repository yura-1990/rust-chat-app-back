# Secret Chat Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** End-to-end encrypted, password-gated secret chats with any partner, hidden from the main chat list and reachable from the chat "..." menu and Settings → Secret Chat.

**Architecture:** The browser does all cryptography with WebCrypto (ECDH P-256 identity keys wrapped by PBKDF2-derived keys, AES-256-GCM per-chat keys and messages). The Rust gateway stores and relays opaque strings only: key bundles, wrapped chat keys, `sc1.` ciphertext bodies. Secret chats are `chats.kind = 'secret'` and reuse the existing WS send / NATS fan-out / unread machinery.

**Tech Stack:** Rust (Axum, SQLx, Postgres, NATS), Next.js 16 / React 19 / Bun, WebCrypto (`crypto.subtle`), `bun test`.

**Spec:** `docs/superpowers/specs/2026-12-12-secret-chat-design.md` (backend repo)

**Repos / branch:** both on branch `secret-chat`.
- Backend: `C:\Users\murodjon.atamirzayev\Desktop\connect\rust-chat-app-back\.claude\worktrees\local-app-lock`
- Frontend: `C:\Users\murodjon.atamirzayev\Desktop\connect\next-chat-app-front\.claude\worktrees\local-app-lock`

## Global Constraints

- No new dependencies in either repo. Frontend crypto = `crypto.subtle` only; backend never decrypts or derives anything for secret content.
- PBKDF2-SHA256, `600_000` iterations, 16-byte random salt per wrap; iteration count stored in `user_secret_keys.kdf_iterations`.
- Identity keys: ECDH P-256; public key = SPKI, base64. Private key stored only as PKCS8 encrypted with AES-256-GCM.
- Chat key: random 32-byte AES-256-GCM key; wrapped per member via ephemeral ECDH P-256 + HKDF-SHA256 (salt = 32 zero bytes, info `"connect-secret-chat-v1"`) + AES-GCM.
- Message body wire format: `sc1.<b64 iv>.<b64 ct>`; iv = 12 bytes (16 base64 chars); AAD = UTF-8 `"<chat_id>:<author_id>"`; body ≤ 16384 bytes.
- Private-key wrap format: `<b64 iv>.<b64 ct>`. Wrapped chat key format: JSON string `{"epk":"<b64 spki>","iv":"<b64>","ct":"<b64>"}`.
- Base64 everywhere = standard alphabet with padding (`A-Za-z0-9+/=`).
- Secret Chat password: minimum 6 characters.
- Unlocked keys, chat keys and decrypted text live only in memory. Never in localStorage, IndexedDB, cookies or logs. All of it is dropped on lock, App Lock lock, logout and reload.
- Secret chats: exactly two members, at most one per pair, text only. No media, forward, reply, edit, pin, clear, archive or link preview. Deleting the chat removes it for both members.
- Copy strings fixed by spec: info card "To use secret chats, set a Secret Chat password in Settings → Secret Chat"; partner not ready "<name> hasn't set up Secret Chat yet."; banner "End-to-end encrypted. Only you and <name> can read these messages."; undecryptable message "Unable to decrypt".
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Backend has no DB-integration test harness (no `sqlx::test` anywhere). Pure logic gets `#[test]` unit tests, and DB-backed endpoints are verified by curl smoke tests against a live gateway, the same convention App Lock used. The frontend has no test runner besides `bun test` (built in) for `lib/secret/`.

## Review Focus

1. **Wrong Secret Chat password at unlock.** Expected: "Wrong password", nothing unlocked, user can retry. Pinned by Task 5 test `unwrapPrivateKey rejects wrong password`.
2. **Tampered body, or body moved to another chat or author.** Expected: that one bubble shows "Unable to decrypt" and the screen does not crash. Pinned by Task 5 tests `decryptMessage rejects wrong AAD` / `rejects tampered ciphertext`.
3. **Malformed or oversized body sent over WS into a secret chat.** Expected: rejected with 400 and not stored. Pinned by Task 1 `is_valid_secret_body` tests and the Task 4 smoke step.
4. **Partner with no key bundle.** Expected: `409 partner_not_ready`, and the UI shows "<name> hasn't set up Secret Chat yet." Pinned by the Task 3 smoke step and the Task 9 manual check.
5. **Secret message arriving at a session that only knows the main list.** Expected: routed to the vault, no `refreshChats()` + reconnect loop. Pinned by Task 7 manual check (network tab: no repeated `/chats` calls per secret message).

---

## Backend

### Task 1: Migration + pure secret-chat helpers

**Files:**
- Create: `migrations/0014_secret_chat.sql`
- Create: `crates/chat/src/secret.rs` (declare `pub mod secret;` in `crates/chat/src/lib.rs`)

**Interfaces:**
- Produces: `pub fn is_valid_secret_body(body: &str) -> bool`, `pub fn secret_pair(a: i64, b: i64) -> (i64, i64)` (low, high), `pub const MAX_SECRET_BODY: usize = 16384`, and the tables from the spec's Data model (`user_secret_keys`, `secret_pairs`, `secret_chat_keys`).

- [ ] **Step 1: Write the failing tests** in `crates/chat/src/secret.rs` `#[cfg(test)] mod tests`:

```rust
#[test] fn accepts_well_formed_body() { assert!(is_valid_secret_body("sc1.AAAAAAAAAAAAAAAA.QUJD")); }
#[test] fn rejects_missing_prefix() { assert!(!is_valid_secret_body("AAAAAAAAAAAAAAAA.QUJD")); }
#[test] fn rejects_wrong_iv_length() { assert!(!is_valid_secret_body("sc1.AAAA.QUJD")); }
#[test] fn rejects_empty_ciphertext() { assert!(!is_valid_secret_body("sc1.AAAAAAAAAAAAAAAA.")); }
#[test] fn rejects_extra_part() { assert!(!is_valid_secret_body("sc1.AAAAAAAAAAAAAAAA.QUJD.QUJD")); }
#[test] fn rejects_non_base64() { assert!(!is_valid_secret_body("sc1.AAAAAAAAAAAAAAAA.hello world")); }
#[test] fn rejects_plaintext() { assert!(!is_valid_secret_body("hi there")); }
#[test] fn rejects_oversize() {
    let body = format!("sc1.AAAAAAAAAAAAAAAA.{}", "A".repeat(MAX_SECRET_BODY));
    assert!(!is_valid_secret_body(&body));
}
#[test] fn pair_is_order_independent() { assert_eq!(secret_pair(9, 3), (3, 9)); assert_eq!(secret_pair(3, 9), (3, 9)); }
```

- [ ] **Step 2: Run, verify fail.** Run: `cargo test -p chat-service secret` (check the crate's package name in `crates/chat/Cargo.toml`). Expected: compile error, the functions are not defined.
- [ ] **Step 3: Implement** both functions. The body check covers: total length ≤ `MAX_SECRET_BODY`, exactly 3 `.`-separated parts, part 0 == `sc1`, part 1 is exactly 16 base64 chars, and part 2 is non-empty base64 (charset `A-Za-z0-9+/` plus `=` only as trailing padding). Write `migrations/0014_secret_chat.sql` with the three tables exactly as in the spec.
- [ ] **Step 4: Run, verify pass.** Same command. Expected: 9 passed.
- [ ] **Step 5: Commit** `feat: add secret chat schema and body validation`.

### Task 2: Key-bundle storage + account-password check + key endpoints

**Files:**
- Modify: `crates/auth/src/lib.rs`: add `pub async fn verify_account_password(&self, user_id: i64, password: &str) -> Result<(), AuthError>`. It selects `password_hash` by id and calls `password::verify`. Missing user → `InvalidCredentials`.
- Modify: `crates/chat/src/secret.rs`: add `impl ChatService` methods below.
- Create: `crates/gateway/src/secret.rs` (handlers; `mod secret;` in `main.rs`). Routes go in `main.rs` next to `/security/lock/*`.

**Interfaces:**
- Produces (chat crate):
  - `pub struct SecretKeyBundle { pub public_key: String, pub secret_wrap: String, pub secret_salt: String, pub account_wrap: String, pub account_salt: String, pub kdf_iterations: i32 }`
  - `ChatService::get_secret_keys(&self, user_id: i64) -> Result<Option<SecretKeyBundle>, ChatError>`
  - `ChatService::create_secret_keys(&self, user_id: i64, b: &SecretKeyBundle) -> Result<bool, ChatError>`: `false` if a row already exists (`insert ... on conflict do nothing`).
  - `ChatService::rewrap_secret_keys(&self, user_id: i64, secret_wrap: &str, secret_salt: &str) -> Result<bool, ChatError>`: updates only those two columns plus `updated_at_ms`. `false` if no row.
  - `ChatService::secret_public_key(&self, user_id: i64) -> Result<Option<String>, ChatError>`
- Produces (HTTP, all `bearer_user`, JSON in snake_case):
  - `GET /secret/keys/me` → 200 bundle JSON (fields as struct) | 404.
  - `POST /secret/keys/me` body `{password, public_key, secret_wrap, secret_salt, account_wrap, account_salt, kdf_iterations}` → 201 | 401 bad account password | 409 exists | 400 if `kdf_iterations < 600000` or any field empty.
  - `POST /secret/keys/me/rewrap` body `{password, secret_wrap, secret_salt}` → 200 | 401 | 404 no bundle | 400 empty field.
  - `GET /secret/keys/{user_id}` → 200 `{public_key}` | 404.

- [ ] **Step 1: Build.** Run `cargo build -p gateway`. Expected: clean build with the new methods and handlers.
- [ ] **Step 2: Smoke test** against a live gateway. Use the worktree with `GATEWAY_ADDR=127.0.0.1:8099`, two registered users A and B, and A's token. Expected, in order:
  - `GET /secret/keys/me` → 404.
  - `POST /secret/keys/me` with wrong `password` → 401.
  - Same request with correct password → 201. Repeated → 409.
  - `POST /secret/keys/me` with `kdf_iterations: 1000` (new user) → 400.
  - `GET /secret/keys/me` → 200 with the same strings.
  - `POST .../rewrap` with wrong password → 401. With correct password → 200, then `GET` shows the new `secret_wrap`, and `public_key` and `account_wrap` are unchanged.
  - `GET /secret/keys/<B id>` → 404, then 200 after B sets up.
- [ ] **Step 3: Commit** `feat: add secret chat key bundle endpoints`.

### Task 3: Secret chats: create, list, key, delete

**Files:**
- Modify: `crates/chat/src/secret.rs`, `crates/gateway/src/secret.rs`, `crates/gateway/src/main.rs`.

**Interfaces:**
- Consumes: `secret_pair` (Task 1), `secret_public_key` (Task 2), `ChatService::is_blocked`, `notify_new_chat` (`http.rs`; make it `pub(crate)`), `ws::publish_to_chat`.
- Produces (chat crate):
  - `pub struct SecretChatSummary { pub chat_id: i64, pub partner_id: i64, pub partner_username: String, pub partner_avatar_media_id: Option<i64>, pub unread_count: i64, pub last_body: Option<String>, pub last_author_id: Option<i64>, pub last_created_at_ms: Option<i64> }`
  - `ChatService::get_or_create_secret_chat(&self, me: i64, partner: i64, my_wrap: &str, partner_wrap: &str) -> Result<(i64, bool), ChatError>`. It returns `(chat_id, created)`. Creation happens in one transaction: insert into `chats` (kind `'secret'`), 2 `chat_members`, `secret_pairs`, 2 `secret_chat_keys`. On a `secret_pairs` primary-key race, re-select and return `(existing, false)`.
  - `ChatService::list_secret_chats(&self, user_id: i64) -> Result<Vec<SecretChatSummary>, ChatError>`: last non-deleted message, and unread computed the same way `list_chats_for_user` computes it from `chat_members.last_read_message_id`. Ordered by last activity, newest first.
  - `ChatService::secret_chat_key(&self, chat_id: i64, user_id: i64) -> Result<Option<String>, ChatError>`
  - `ChatService::delete_secret_chat(&self, chat_id: i64, user_id: i64) -> Result<Option<Vec<i64>>, ChatError>`. It returns the member ids if the chat is `'secret'` and the caller is a member, then deletes the `chats` row (cascades). `None` otherwise.
- Produces (HTTP, bearer):
  - `POST /secret/chats` `{partner_id: "<id>", my_wrapped_key, partner_wrapped_key}`. Responses: 200 `{chat_id: "<id>", created: bool}`; 400 self or non-numeric; 403 `blocked`; 409 body `partner_not_ready` when the partner has no bundle, or `keys_required` when the caller has none. On create, call `notify_new_chat` for both members.
  - `GET /secret/chats` → `[{chat_id, partner_id, partner_username, partner_avatar_url|null, unread_count, last_message: {body, author_id, created_at_ms}|null}]`, ids as strings. Build the avatar URL the same way `list_chats` builds it.
  - `GET /secret/chats/{chat_id}/key` → 200 `{wrapped_key}` | 404.
  - `DELETE /secret/chats/{chat_id}` → 204 | 404. After deleting, it publishes a `MessageCreated` envelope to `chat.<id>` with `id: 0`, `chat_id`, `author_id: caller`, `text: ""`, and `kind: "secret_chat_deleted"`. Not persisted.
- `list_chats_for_user` must still return no `'secret'` rows. Add the explicit `c.kind <> 'secret'` guard to any listing or search query that isn't already kind-filtered (grep `from chats` / `join chats`).

- [ ] **Step 1: Build.** `cargo build -p gateway`. Expected: clean.
- [ ] **Step 2: Smoke test.** A and B both have bundles, C has none. Expected:
  - `POST /secret/chats` A→C → 409 `partner_not_ready`.
  - A→B → 200 `created: true`. Repeated → same `chat_id`, `created: false`.
  - `GET /chats` for A does not contain that chat id.
  - `GET /secret/chats` for A and for B each list it.
  - `GET /secret/chats/<id>/key` returns each user's own wrap. For C → 404.
  - `DELETE` by B → 204, then `GET /secret/chats` for A is empty.
  - `POST` A→B again → a new `chat_id`.
- [ ] **Step 3: Commit** `feat: add secret chat create/list/delete endpoints`.

### Task 4: Send-path rules for secret chats

**Files:**
- Modify: `crates/gateway/src/ws.rs` (`handle_send_message` ~L279, `handle_edit_message` ~L418), `crates/gateway/src/media.rs` (upload + `forward`), `crates/gateway/src/http.rs` (`pin_message`, `clear_chat`, `archive_chat`, `leave_chat`).

**Interfaces:**
- Consumes: `is_valid_secret_body` (Task 1), `ChatService::chat_kind`.
- Behavior when `chat_kind == "secret"`:
  - `handle_send_message`: reject with `error_envelope(400, "secret chats accept encrypted text only")` if media, `reply_to_id`, `forwarded_from` or `media_group_id` is set, or if `!is_valid_secret_body(&text)`.
  - `handle_edit_message`: 403.
  - Media upload and forward into the chat: 403.
  - Pin, clear, archive and leave: 403. Secret chats are removed with `DELETE /secret/chats/{id}`.
  - Delete-message stays allowed.

- [ ] **Step 1: Build + unit tests.** `cargo build -p gateway && cargo test --workspace`. Expected: clean; all tests pass (Task 1's 9 included).
- [ ] **Step 2: Smoke test** with a small WS client or the frontend dev console, against the A↔B secret chat. Expected:
  - Sending plaintext `"hi"` → error envelope 400, and no row in `GET /chats/<id>/messages`.
  - A valid `sc1.` body → delivered and stored verbatim.
  - Edit → 403.
  - `POST /chats/<id>/clear` → 403.
- [ ] **Step 3: Commit** `feat: enforce secret chat send rules`.

---

## Frontend

### Task 5: Crypto module

**Files:**
- Create: `lib/secret/crypto.ts`, `lib/secret/crypto.test.ts`
- Modify: `package.json`: add script `"test": "bun test lib/secret"`.

**Interfaces:**
- Produces:
  - `export const PBKDF2_ITERATIONS = 600_000`
  - `export class WrongPasswordError extends Error {}`
  - `export function b64(bytes: Uint8Array): string` and `export function unb64(s: string): Uint8Array`
  - `export async function generateIdentity(): Promise<{ publicKey: string; pkcs8: Uint8Array }>`
  - `export async function wrapPrivateKey(pkcs8: Uint8Array, password: string, iterations?: number): Promise<{ wrap: string; salt: string }>`
  - `export async function unwrapPrivateKey(wrap: string, salt: string, password: string, iterations: number): Promise<Uint8Array>`. Throws `WrongPasswordError` on GCM failure.
  - `export async function importPrivateKey(pkcs8: Uint8Array): Promise<CryptoKey>`. Non-extractable ECDH P-256, usage `deriveBits`.
  - `export function generateChatKey(): Uint8Array` (32 random bytes)
  - `export async function wrapChatKey(raw: Uint8Array, recipientPublicKey: string): Promise<string>` → JSON `{epk, iv, ct}`
  - `export async function unwrapChatKey(wrapped: string, myPrivateKey: CryptoKey): Promise<CryptoKey>`. Non-extractable AES-GCM key.
  - `export async function encryptMessage(key: CryptoKey, text: string, chatId: string, authorId: string): Promise<string>` → `sc1.…`
  - `export async function decryptMessage(key: CryptoKey, body: string, chatId: string, authorId: string): Promise<string>`. Throws on failure.
  - `export function ciphertextSnippet(body: string): string`. Returns the first 24 chars after `sc1.` + `"…"`.

- [ ] **Step 1: Write the failing tests** (`bun:test`; pass `iterations = 1000` in tests for speed):
  - `wrap/unwrap private key round-trips`: the unwrapped bytes equal the original pkcs8.
  - `unwrapPrivateKey rejects wrong password`: `expect(...).rejects.toBeInstanceOf(WrongPasswordError)`.
  - `chat key wrapped for B is unwrappable only by B`: unwrapping with A's private key rejects. B's key decrypts a message encrypted with the raw key.
  - `encrypt/decrypt round-trips unicode`: `"Salom 👋 секрет"`.
  - `body matches wire format`: `/^sc1\.[A-Za-z0-9+/]{16}\.[A-Za-z0-9+/]+=*$/`.
  - `decryptMessage rejects wrong AAD`: encrypt with chat `"1"` / author `"2"`, decrypt with author `"3"` → rejects.
  - `decryptMessage rejects tampered ciphertext`: flip one base64 char in the ct → rejects.
  - `two encryptions of same text differ`: different IVs.
  - `ciphertextSnippet`: result length 25 and ends with `"…"`.
- [ ] **Step 2: Run, verify fail.** `bun test lib/secret`. Expected: fails, the module is missing.
- [ ] **Step 3: Implement** with `crypto.subtle` only, following the Global Constraints formats.
- [ ] **Step 4: Run, verify pass.** `bun test lib/secret`. Expected: 9 pass. Also `bunx tsc --noEmit` and `bunx biome check lib/secret package.json` are clean.
- [ ] **Step 5: Commit** `feat: add secret chat WebCrypto module`.

### Task 6: API client + vault hook

**Files:**
- Create: `lib/secret/api.ts`, `lib/secret/useSecretChat.ts`

**Interfaces:**
- Consumes: Task 2/3 endpoints, Task 5 crypto, `ApiError` pattern from `lib/chat/lock.ts`, `listMessages` / `markChatRead` from `lib/chat/api.ts`.
- Produces (`api.ts`): typed wrappers, one per endpoint:
  - `getMyKeys`, `createMyKeys`, `rewrapMyKeys`, `getPublicKey`, `createSecretChat`, `listSecretChats`, `getChatKey`, `deleteSecretChat`.
  - Errors throw `SecretApiError { status: number; code: string }`. `code` is the response body text, e.g. `partner_not_ready`.
- Produces (`useSecretChat.ts`):

```ts
export type SecretStatus = "loading" | "no_keys" | "locked" | "unlocked";
export type SecretChatItem = { chatId: string; partnerId: string; partnerUsername: string; partnerAvatarUrl: string | null; unreadCount: number; lastSnippet: string | null; lastAtMs: number | null };
export type SecretMessage = { id: string; text: string | null /* null = Unable to decrypt */; fromMe: boolean; time: string; createdAtMs: number };
export type OpenResult = { ok: true; chatId: string } | { ok: false; reason: "no_keys" | "locked" | "partner_not_ready" | "blocked" };
export type SecretRouter = { isSecret(chatId: string): boolean; refresh(): Promise<void>; onMessage(m: MessageCreated): void; onDeleted(chatId: string, messageId: string): void };
export function useSecretChat(opts: { token: string | null; userId: string | null; appLocked: boolean; sendCiphertext: (chatId: string, body: string) => void }): {
  status: SecretStatus; chats: SecretChatItem[]; unreadTotal: number; router: SecretRouter;
  unlock(password: string): Promise<boolean>; lock(): void;
  setup(secretPassword: string, accountPassword: string): Promise<void>;
  changePassword(oldSecret: string, newSecret: string, accountPassword: string): Promise<void>;
  forgotReset(accountPassword: string, newSecret: string): Promise<void>;
  openWith(partnerId: string): Promise<OpenResult>;
  messages(chatId: string): SecretMessage[]; loadMessages(chatId: string): Promise<void>;
  send(chatId: string, text: string): Promise<void>; deleteChat(chatId: string): Promise<void>;
};
```

  - `setup` creates the identity, wraps it with both passwords, POSTs, and leaves the vault unlocked.
  - `unlock` returns `false` on `WrongPasswordError`.
  - `changePassword` unwraps with the old Secret Chat password, re-wraps, then calls `rewrap`.
  - `forgotReset` unwraps `account_wrap` with the account password (a wrong one → `WrongPasswordError`), re-wraps with the new password, then calls `rewrap`.
  - `openWith` calls `createSecretChat` with wraps for self and partner. It fetches the partner's public key first; a 404 there means `partner_not_ready`.
  - `loadMessages` decrypts the whole page with `Promise.all` and memoizes by message id. A failed decrypt gives `text: null`.
  - The chat-key cache is `Map<chatId, CryptoKey>`.
  - `lock()` clears the private key, the chat-key cache and decrypted messages, and sets status `locked`.
  - Auto-`lock()` when `appLocked` becomes true or `token` becomes null.
  - `router.onMessage`:
    - `kind === "secret_chat_deleted"` → drop the chat.
    - Otherwise refresh the list item (snippet, unread +1 if not the open chat and not from me), play the notification sound if not from me, and, if unlocked and the chat's messages are loaded, decrypt and append.
- `chats` are fetched on mount whenever the bundle exists, even while locked, so the list and badges show ciphertext snippets.

- [ ] **Step 1: Type-check.** `bunx tsc --noEmit && bunx biome check lib/secret`. Expected: clean.
- [ ] **Step 2: Commit** `feat: add secret chat API client and vault hook`.

### Task 7: Route secret traffic in `useChatSession`

**Files:**
- Modify: `lib/chat/useChatSession.ts`: message-created handler ~L799-856, the message-deleted handler, the hook signature (L346), and the return value.

**Interfaces:**
- Consumes: `SecretRouter` (Task 6).
- Produces:
  - `useChatSession(opts?: { secretRouterRef?: React.RefObject<SecretRouter | null> })`.
  - A returned `sendSecretText(chatId: string, body: string): void`. It sends via `clientRef.current?.sendMessage(BigInt(chatId), body, <nonce>)`.
- Behavior:
  - In the `messageCreated` handler, before the unknown-chat branch: if `router.isSecret(chatId)` → `router.onMessage(m)`, return.
  - If the chat is unknown: `await router.refresh()`. If it is now secret → `onMessage`, return. Otherwise run the existing `refreshChats()` + reconnect path.
  - `messageDeleted` for a secret chat → `router.onDeleted`.
  - Secret chats never enter `conversations` state, the main search, or `getLinkPreview`.
- `page.tsx` wiring: create `useSecretChat` with `sendCiphertext = session.sendSecretText`, store its `router` in the ref, and pass `appLocked = lock.locked`. Break the circular dependency with a ref that is filled after both hooks run.

- [ ] **Step 1: Type-check + lint.** `bunx tsc --noEmit && bunx biome check lib app`. Expected: clean (the pre-existing 3 warnings are allowed).
- [ ] **Step 2: Commit** `feat: route secret chat traffic away from main chat list`.

### Task 8: UI: dialogs, Settings panel, secret chat screen, menu entry

**Files:**
- Create: `components/SecretPasswordDialog.tsx`. One dialog, `mode: "unlock" | "setup" | "change" | "forgot"`. Fields per mode:
  - unlock: password, plus a "Forgot Secret Chat password?" link that switches to forgot mode.
  - setup: new ×2 + account password.
  - change: current + new ×2 + account password.
  - forgot: account password + new ×2.
  - Validation: min 6 characters, the two new entries must match. Error copy: "Wrong password", "Wrong account password", "Passwords don't match", "At least 6 characters".
- Create: `components/SecretInfoDialog.tsx`. Shows the spec's info copy with an "Open settings" button.
- Create: `components/SecretChatPanel.tsx`. Settings sub-panel:
  - Toggle bound to `status === "unlocked"`. Turning it on opens the unlock dialog; turning it off calls `lock()`.
  - Unlocked: the list (avatar, name, unread badge, time, `lastSnippet` in monospace).
  - "Set password" when `no_keys`, otherwise "Change password" and "Forgot Secret Chat password".
  - A row click opens the secret chat screen.
- Create: `components/SecretChatScreen.tsx`:
  - Header: back, avatar, name, lock icon, "Secret chat", and a "..." menu with only "Delete secret chat" (confirm: "Delete this secret chat for both of you?").
  - The spec's banner, then the message list (`null` text → italic "Unable to decrypt"), then a text-only composer with Enter-to-send.
  - Calls `loadMessages` on open and `markChatRead` for the newest id.
  - Plain text rendering only, with no link previews or formatting parsing that fetches anything.
- Modify: `app/page.tsx`:
  - Header "..." menu (~L3722-3803): add **Secret chat** (lock icon), shown only for direct chats. Handler: `openWith(partnerId)`. `no_keys` → SecretInfoDialog; `locked` → unlock dialog, then retry; `partner_not_ready` → toast/inline "<name> hasn't set up Secret Chat yet."; `blocked` → the existing blocked message. ok → open the screen.
  - Settings panel (~L5060, next to App Lock): **Secret Chat** row, lock icon, `unreadTotal` badge. It opens SecretChatPanel.
  - When a secret chat is open, `SecretChatScreen` replaces the main chat area.
- Modify: `app/globals.css`: secret screen accent (darker header, lock-tinted bubbles) and panel list styles, reusing the existing dialog and animation classes.

- [ ] **Step 1: Type-check + lint.** `bunx tsc --noEmit && bunx biome check app components lib`. Expected: clean, apart from the 3 pre-existing warnings.
- [ ] **Step 2: Commit** `feat: add secret chat UI`.

### Task 9: End-to-end verification in the browser

- [ ] **Step 1:** Run the worktree backend (`cargo run -p gateway`, which applies 0014 to the dev DB) and frontend (`bun dev`). Use two browsers or profiles as users A and B.
- [ ] **Step 2:** Walk through the flow and check each result:
  - A opens B's chat → "..." → Secret chat → info dialog → Open settings → set password.
  - Secret chat with B → "B hasn't set up Secret Chat yet."
  - B sets a password. A starts the chat; it opens, and the banner shows.
  - A sends "Salom". B sees a badge on Settings → Secret Chat, toggles it on, enters the password, opens the chat and reads "Salom".
  - The main chat list shows no secret chat for either user.
  - In DevTools → Network, the `/chats/<id>/messages` response holds `sc1.` bodies only, with no plaintext.
  - Wrong password → "Wrong password".
  - Forgot flow with the account password → new password → old messages still readable.
  - App Lock locks → the secret chat closes, and after the App Lock unlock the Secret Chat password is asked again.
  - A deletes the chat → B's screen closes and the list is empty.
- [ ] **Step 3:** Record any defect and fix it under TDD where the crypto module is involved. Commit fixes.
