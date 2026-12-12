# Secret Chat — Design

## Intent

A Telegram-style secret chat with any partner, alongside the normal chat
with that partner. Messages are end-to-end encrypted in the browser: the
server and the database only ever hold ciphertext, so a leaked or stolen
database reveals no secret message. Secret chats are hidden from the main
chat list and reachable only through Settings → Secret Chat, behind the
user's own Secret Chat password. It is a separate security layer from
Local App Lock: no password is shared between the two.

The user's words for success: "see and use it all in the chat app",
"performant and secure".

## Goals

- "Secret chat" entry in the open chat's "..." menu (next to Clear chat,
  Archive, Delete, Block, Report spam). It opens a separate, visually
  distinct secret chat screen with that partner.
- First time a user without a Secret Chat password tries it: an info card
  explaining how to set one (Settings → Secret Chat → set password), with
  a button that opens that panel directly.
- Settings → **Secret Chat** row → panel with:
  - a toggle. Turning it on asks for the Secret Chat password and unlocks
    secret chats for this tab; turning it off locks them again.
  - when unlocked: the list of secret chats — partner avatar + name,
    unread badge, time, and the last message shown **as its ciphertext
    snippet** ("in hash"), never decrypted in the list.
  - "Set password" (first time) / "Change password" / "Forgot Secret Chat
    password".
- Opening a secret chat while locked asks for the password first; nothing
  can be read or sent until it is entered.
- One Secret Chat password per user unlocks all their secret chats. Each
  partner has their own, independent password.
- **Forgot Secret Chat password**: the user re-enters their account
  login + password, the server checks them, then the user sets a new
  Secret Chat password twice. All existing secret chats and messages stay
  readable afterwards.
- Secret messages never appear in the main chat list, main search, or
  any preview. A new secret message plays the existing notification
  sound and raises an unread badge on the Settings → Secret Chat row and
  on that chat in the Secret Chat list. No new toast or browser
  notification *(builder-check call)*.
- Fast: one deliberate slow step at unlock (~0.3–0.5 s key derivation),
  then per-message encrypt/decrypt under 1 ms via native WebCrypto.

## Non-goals (v1)

- Media, voice, stickers/GIFs, forwarding, or link previews inside secret
  chats. v1 is text only; reply, edit, pin and delete-message work (see
  "Replies" and "Message actions").
- Self-destruct timers, screenshot blocking, device-to-device key
  verification (safety numbers/emoji fingerprint).
- Group secret chats. Secret chats are always exactly two people.
- Multi-device key sync beyond what the server-stored wrapped key already
  gives (any browser where the user enters their password can unlock).
- Account-password change flow — the app has none today. When one is
  added it must re-wrap the account-password copy of the private key
  (see "Recovery wrap"), or the forgot flow breaks for that user.
- Server-side attempt limiting for the Secret Chat password. Unlock is
  verified entirely client-side (the wrong password simply fails to
  decrypt); strength comes from the key-derivation cost and the minimum
  password length.

## Anti-goals (would make this a failure even if it "works")

- The server or database ever holding a plaintext message, a plaintext
  chat key, an unwrapped private key, or anything a DB leak alone could
  turn into one.
- Secret chats leaking into the normal chat list, search, notifications,
  or link-preview requests (a preview fetch would send the URL to the
  server in plaintext).
- Decrypted content or keys written to localStorage, IndexedDB, cookies,
  or logs. Unlocked keys live only in memory for the life of the tab.
- Presenting the "hash" last-message preview as protection. It is a
  display choice; the protection is the encryption.

## Constraints

- Two repos on branch `secret-chat`, built on top of
  `worktree-local-app-lock` (App Lock is not merged yet). Backend: Rust /
  Axum / SQLx / Postgres. Frontend: Next.js / React / Bun.
- No new crypto dependency on either side: the frontend uses the
  browser's built-in WebCrypto (`crypto.subtle`); the backend does no
  cryptography on secret content at all — it stores and relays opaque
  strings.
- Existing patterns: `chats.kind` text column (`direct`, `self`, `group`,
  `channel`); `list_chats_for_user` builds its result per kind, so a new
  `secret` kind is excluded from the main list by default.
  `chats_for_user` returns every membership, so realtime WS fan-out over
  NATS (`chat.<id>` subjects) already covers secret chats. Messages go
  through the existing WS `sendMessage` → `handle_send_message` →
  `insert_message` path. Unread tracking (`0010_unread_tracking.sql`)
  gives badges for free. Sequential numbered migrations: next is
  `0014_secret_chat.sql`.
- Frontend has no test runner today. Bun's built-in `bun test` (no new
  dependency, WebCrypto available) is used for the crypto module.

## Approaches considered

- **A — per-user identity keypair, private key wrapped by the Secret Chat
  password, plus a second wrap by the account password for recovery
  (chosen).** Real end-to-end encryption; a DB leak reveals nothing;
  forgetting the Secret Chat password loses nothing. Cost: someone who
  controls the server *and* records account passwords at login could
  later unwrap the recovery copy. Accepted by the user for this
  self-hosted app.
- **A' — same, but forgot = wipe and start fresh.** Strongest, Telegram's
  behaviour, but loses history on a forgotten password. Rejected by the
  user in favour of recovery via login.
- **B — server keeps a backup key / C — server holds chat keys.** Anyone
  with DB access reads secret chats. Rejected: defeats the purpose.

## Decided design

### Cryptography (frontend, `crypto.subtle` only)

- **Identity keypair:** ECDH P-256 per user, generated in the browser at
  first setup. P-256 over X25519 because every current browser's
  WebCrypto supports it; performance is equivalent at this scale.
  Public key stored on the server (SPKI, base64). Private key exported
  as PKCS8 and only ever stored wrapped.
- **Key derivation:** PBKDF2-SHA256, 600,000 iterations, 16-byte random
  salt per wrap → AES-256-GCM key-encryption key (KEK). Iteration count
  stored alongside, so it can be raised later.
- **Secret wrap:** PKCS8 private key encrypted with AES-GCM under
  KEK(secret password, secret_salt). Wrong password = GCM tag failure =
  "Wrong password".
- **Recovery wrap:** the same PKCS8 encrypted under KEK(account
  password, account_salt). Created at setup time — so setup asks for the
  account password once, in addition to the new Secret Chat password.
  The salt and KDF are independent of the server's Argon2 login hash, so
  the stored login hash is useless for unwrapping.
- **Chat key:** random AES-256-GCM key per secret chat, generated by the
  creator. Wrapped separately for each of the two members: ephemeral
  ECDH P-256 keypair + member's public key → shared secret → HKDF-SHA256
  (info `"connect-secret-chat-v1"`) → AES-GCM encrypt the raw chat key.
  Stored per (chat, member) as `{ephemeral_public_key, iv, ciphertext}`.
- **Message:** AES-256-GCM under the chat key, fresh 12-byte random IV
  per message, additional authenticated data = `"<chat_id>:<author_id>"`
  (a ciphertext can't be replayed into another chat or re-attributed).
  Stored in the existing `messages.body` as `sc1.<b64 iv>.<b64 ct>`.
- **In memory only:** after unlock the private key is re-imported as a
  non-extractable `CryptoKey`; unwrapped chat keys are cached in a
  `Map<chatId, CryptoKey>`; decrypted texts are memoized per message id.
  All of it is dropped on: Secret Chat toggle off, App Lock locking,
  logout, tab reload.
- **Password rule:** Secret Chat password at least 6 characters (any
  characters). Combined with 600k PBKDF2 rounds this is the offline-guess
  cost an attacker with a DB copy faces.

### Data model — `migrations/0014_secret_chat.sql`

```sql
create table user_secret_keys (
    user_id bigint primary key references users(id) on delete cascade,
    public_key text not null,
    secret_wrap text not null,      -- b64 iv.ct of PKCS8 under secret-password KEK
    secret_salt text not null,
    account_wrap text not null,     -- b64 iv.ct of PKCS8 under account-password KEK
    account_salt text not null,
    kdf_iterations int not null,
    created_at_ms bigint not null,
    updated_at_ms bigint not null
);

create table secret_pairs (
    user_low bigint not null references users(id) on delete cascade,
    user_high bigint not null references users(id) on delete cascade,
    chat_id bigint not null unique references chats(id) on delete cascade,
    primary key (user_low, user_high),
    check (user_low < user_high)
);

create table secret_chat_keys (
    chat_id bigint not null references chats(id) on delete cascade,
    user_id bigint not null references users(id) on delete cascade,
    wrapped_key text not null,      -- JSON {epk, iv, ct}, all b64
    primary key (chat_id, user_id)
);
```

Secret chats are rows in `chats` with `kind = 'secret'` and exactly two
`chat_members`. At most one secret chat per pair of users (get-or-create,
same pattern as `get_or_create_direct_chat`).

### Backend endpoints (gateway, all `bearer_user`)

- `GET /secret/keys/me` → own key bundle, or `404` if never set up.
- `POST /secret/keys/me` `{password, public_key, secret_wrap,
  secret_salt, account_wrap, account_salt, kdf_iterations}` →
  first-time create only; `409` if a bundle already exists. The server
  checks `password` against the bearer user's account password with the
  existing Argon2 login check (`401` on mismatch) *(builder-check call)*:
  otherwise a typo would silently write a recovery copy that can never be
  opened, discovered only when the user needs it.
- `POST /secret/keys/me/rewrap` `{password, secret_wrap, secret_salt}` →
  used by both **Change password** and **Forgot Secret Chat password**.
  The server verifies the bearer user's account `password` (Argon2,
  `401` on mismatch), then replaces only `secret_wrap` / `secret_salt`.
  `public_key`, `account_wrap` and `account_salt` are never writable
  after creation *(builder-check call)*: a stolen bearer token alone can
  neither overwrite the wraps with junk nor swap the keypair (which would
  orphan every chat key). Change password = old Secret Chat password
  (unwraps in the browser) + new password twice + account password.
  Forgot = account password (unwraps the recovery copy in the browser) +
  new password twice. The browser does all unwrapping and re-wrapping.
- `GET /secret/keys/{user_id}` → that user's `public_key`, or `404` if
  they haven't set up Secret Chat.
- `POST /secret/chats` `{partner_id, my_wrapped_key,
  partner_wrapped_key}` → get-or-create the secret chat with that
  partner; on create, inserts the chat, both members and both wrapped
  keys in one transaction. Existing chat → returns it unchanged (the
  supplied wraps are ignored). Rejects: partner blocked/blocking (same
  rule as direct chats), partner has no key bundle (`409
  partner_not_ready`), self.
- `GET /secret/chats` → the caller's secret chats: chat id, partner
  (id, username, avatar), unread count, last message `{body
  (ciphertext), created_at_ms, author_id}`.
- `GET /secret/chats/{chat_id}/key` → the caller's own wrapped chat key
  (member-only, `404` otherwise).
- History: existing message-history endpoint works unchanged (bodies are
  ciphertext).
- **Send path rules for `kind = 'secret'`** in `handle_send_message`:
  text only (reject media, forward, media group; `reply_to_id` allowed);
  body must match `sc1.<b64>.<b64>` and be ≤ 16 KiB. Edits allowed only
  when the new body is also a valid `sc1.` payload (else `400`); delete
  (author-only) and pin/unpin allowed; clear, archive and leave stay
  `403`.
- A `reply_to_id` must name a message in the same chat (all chat kinds):
  a foreign or unknown id is dropped at insert, and the history/pinned
  reply joins are scoped by `chat_id`. Reply previews of `sc1.` bodies
  are never truncated (a cut ciphertext would be undecryptable).
- **Lifecycle** *(builder-check call)*: at most one secret chat per
  pair, enforced by a `secret_pairs (user_low, user_high, chat_id)`
  table with a primary key on the pair. "Delete secret chat" deletes it
  for **both** sides (Telegram behaviour): the `chats` row is deleted, and
  cascades remove members, messages, wrapped keys and the pair row. The
  partner's client gets a `chatDeleted`-style WS event on `chat.<id>` and
  drops it. Starting a secret chat again later creates a fresh one with a
  new chat key. No Clear chat, Leave, Archive or Block items on the secret
  screen. Blocking happens from the normal chat and also blocks creating
  secret chats.
- `list_chats_for_user` stays as is (already excludes `secret`); any
  other listing or search query that is not kind-filtered must exclude
  `secret` explicitly.

### Frontend (`next-chat-app-front`)

- `lib/secret/crypto.ts` — pure WebCrypto functions: derive KEK, wrap /
  unwrap private key, generate identity, wrap / unwrap chat key,
  encrypt / decrypt message. Covered by `bun test`
  (`lib/secret/crypto.test.ts`): round-trips, wrong password fails,
  wrong AAD fails, tampered ciphertext fails.
- `lib/secret/api.ts` — client for the endpoints above.
- `lib/secret/useSecretChat.ts` — the in-memory vault: `status`
  (`no_keys | locked | unlocked`), `unlock(password)`, `lock()`,
  `setup(secretPassword, accountPassword)`,
  `changePassword(old, new)`, `forgotReset(username, password,
  newSecret)`, `chatKey(chatId)`, `encrypt(chatId, text)`,
  `decrypt(chatId, msg)`. Locks itself when App Lock locks and on logout.
- Chat header "..." menu: new **Secret chat** item. No keys → info card
  ("To use secret chats, set a Secret Chat password in Settings →
  Secret Chat" + "Open settings" button). Keys but locked → password
  prompt. Partner not ready → "<name> hasn't set up Secret Chat yet."
  Otherwise get-or-create and open the secret chat screen.
- Settings panel: new **Secret Chat** row (lock icon) → Secret Chat
  panel: toggle, list (ciphertext snippet as last message, first ~24
  chars + "…", monospace), unread badges, set / change / forgot actions.
- Secret chat screen: reuses the existing message list and composer with
  a distinct look (lock icon + "Secret chat" in header, a darker accent,
  an "End-to-end encrypted. Only you and <name> can read these messages."
  banner at the top). Composer shows only text input + send. Messages
  decrypt in a batch (`Promise.all`) when the chat opens; undecryptable
  ones show "Unable to decrypt".
- Main chat list, search and notifications ignore chats of kind `secret`;
  link-preview fetching is skipped for secret messages.
- The WS "message for an unknown chat" path (`useChatSession.ts`
  ~818-825 today calls `refreshChats()` + reconnect) must recognise
  secret chats (from `/secret/chats`, or a kind on the event) and route
  them to the secret vault instead, or every secret message would
  trigger a refresh loop.
- Password prompts: a single password field (not the 4-digit PIN boxes —
  this password is free-form), Telegram-style animated dialog matching
  the existing `LockSetupDialog` look.

### Replies

Secret chats use the normal reply mechanism (`SendMessage.reply_to_id`,
server-built `reply_preview`). The preview's `text` is the original
message's own `sc1.` ciphertext, so the server still sees no plaintext;
the client decrypts it with the chat key and AAD
`"<chatId>:<preview.author_id>"`, in the same `Promise.all` batch as the
message bodies. Undecryptable preview → "Unable to decrypt"; deleted
original → the usual deleted-quote style. Decrypted quote text lives
only in memory, like message bodies.

### Message actions

Every confirmed bubble (own and partner's) has the main chat's message
menu: Reply and Pin/Unpin for any message; Edit and Delete for own
messages only (delete is author-only server-side, same as the main
chat). Edit re-encrypts the new text with the chat key and AAD
`"<chatId>:<authorId>"`; `messageEdited` for a secret chat is routed to
the vault, which decrypts and replaces the text (and any reply quote or
pinned bar showing that message). The pinned bar uses the existing pin
endpoints; pinned bodies are decrypted client-side. Pinning opens a
"Pin message?" dialog with "Also pin for <partner>" (checked by
default, as in normal direct chats): checked = the shared pin
(`messages.pinned_at_ms`), unchecked = a personal pin
(`personal_pins`, migration 0015) only the pinner sees and the partner
is never told about. `GET /chats/{id}/pinned` returns shared + the
caller's personal pins (`personal: true`), newest first; unpin removes
both.

## What's left to the builder

- Exact visual styling of the secret chat screen and panel, within the
  existing dialog/animation conventions.
- Whether secret-chat HTTP routes live in a new `crates/gateway/src/secret.rs`
  module or in `http.rs`.
- How the existing message-history response marks a chat as secret so
  the frontend routes it to the secret screen (a `kind` field on the
  chat summary is the obvious choice).
- Copy text wording, and whether the locale mechanism from
  `components/LanguageDialog.tsx` covers it.
