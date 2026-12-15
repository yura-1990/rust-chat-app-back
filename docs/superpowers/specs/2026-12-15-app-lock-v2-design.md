# App Lock v2 — Design

Approved by the user in chat on 2026-12-15 ("yes of course", including
server-side enforcement). Builds on the existing App Lock
(`2026-12-11-local-app-lock-design.md`, migration 0013).

## Intent

App Lock must be a real lock, not a screen. Today the lock screen replaces
the chat UI, but the login token keeps working, so anyone at an unlocked
or locked tab can pull chats with DevTools (fetch with the token from
localStorage). v2 makes the server refuse chat data for a locked device
session, moves the lock to its own `/lock` page, and reworks the PIN UX
the way the user asked (Telegram-like).

## Goals

1. **Server-side enforcement, per device session.**
   - Every token issued from now on carries a session id claim `sid`
     (random 128-bit, hex). Tokens without `sid` (issued before v2) are
     rejected with 401 when the user has the lock on, so old tokens can't
     bypass it; the client then shows the login screen.
   - Table `lock_sessions(sid text pk, user_id bigint not null references users on delete cascade, unlocked_until_ms bigint not null default 0, created_at_ms bigint not null)`.
     A session is **unlocked** iff `unlocked_until_ms > now`.
   - Login and register create the row with `unlocked_until_ms = now + IDLE_MS`
     (the user just typed the account password).
   - `IDLE_MS = 90_000`. `POST /security/lock/heartbeat` (allowed only
     while unlocked) sets `unlocked_until_ms = now + IDLE_MS`. The client
     sends it every 30 s only while the user is active, so an idle tab
     locks on the server even if its JS is tampered with or frozen.
   - `POST /security/lock/lock` sets `unlocked_until_ms = 0` (header lock
     icon, idle timer, page load).
   - `POST /security/lock/verify` (existing) on success also sets
     `unlocked_until_ms = now + IDLE_MS` for the caller's `sid`.
   - **Middleware** on the whole router: if the request has a valid
     Bearer token, the user has `lock_enabled`, and the path is not in the
     allowlist, then the session must be unlocked or the response is
     **423 Locked** (empty body). No Bearer header: pass through
     (signed media URLs, login, health). Allowlist: `/health`,
     `/auth/*`, `GET /me`, `/security/lock/*` (verify, lock, heartbeat,
     reset-with-password, setup is NOT allowlisted — changing the PIN
     needs an unlocked session).
   - **WebSocket**: the hello is refused (close) when locked; an open
     socket re-checks every 15 s and closes when the session is locked.
2. **Forgot PIN with account login + password.**
   `POST /security/lock/reset-with-password {username, password, new_passcode}`
   — allowed while locked. `username` must match the token's user and
   the password must verify (same Argon2 check as login). Failures share
   the existing counter: 3 wrong → `ForceLogout` + 30 s lockout, same as
   the PIN. Success sets the new passcode, resets the counter and unlocks
   the session. The email-token recovery stays on the server but is
   removed from the UI.
3. **PIN input** `[ ][ ][ ][ ]`: one shared component used for unlock,
   setup, change, turn off. Digits only, auto-advance, Backspace moves
   back, paste of 4 digits fills all, shows dots, shakes on error,
   auto-submits at 4.
4. **Settings → App Lock** opens a dialog in the Pin/Delete card style:
   - Off: info screen ("Lock Connect with a 4-digit PIN…", what it does)
     → New PIN → Confirm PIN → on.
   - On: info screen with **Change PIN**, **Turn off**, **Forgot PIN?**.
     Change: Current PIN → New PIN → Confirm. Turn off: Current PIN.
     Forgot: username + password → New PIN → Confirm.
5. **Header lock icon** (only when the lock is on), next to the theme
   button: locks immediately.
6. **`/lock` page** (own route `app/lock/page.tsx`). Locking navigates
   there with `router.replace`, so the chat page and its in-memory data
   unmount. `/` checks lock status (`GET /me` returns `lock_enabled` and
   new `session_locked`) before rendering chats and redirects to `/lock`
   when locked; any 423 from the API also redirects. Unlock →
   `router.replace("/")`, chats reload from the server.
   Look (Telegram-like): large live clock (HH:MM), weekday + date, user
   avatar/initials + name, PIN boxes, attempts left / lockout countdown,
   "Forgot PIN?", "Log out". Animated background: slow-moving gradient
   blobs and a soft glass card; respects `prefers-reduced-motion`.
   Two themes: light and dark, following the app's theme setting
   (`chat-theme` in localStorage, `data-theme` on `<html>`).

## Non-goals

- Revoking tokens server-side on logout (still stateless JWT; only the
  lock state is stateful).
- Configurable PIN length or idle time.
- Lock for the secret-chat password (separate feature).

## Anti-goals

- Any path where a locked session can read chats, messages, media lists,
  secret chat data or open a WebSocket.
- Chat DOM or chat data kept alive behind the lock page.
- Telling an attacker whether a username exists via reset-with-password
  (wrong username and wrong password return the same error).

## Constraints

- Migration is `0021_lock_sessions.sql`; never edit applied migrations.
- Existing tests keep passing; test DB `chat_secret_test` only, never the
  dev DB.
- Media is fetched by signed URL without Bearer — unaffected by design;
  listing/uploading media goes through Bearer routes and is enforced.

## Approaches considered

- **A. Client-only `/lock` route** — cheap, but the token still works;
  rejected by the user.
- **B. Per-user server lock flag** — locks every device at once; wrong
  for a per-device lock (Telegram's passcode is local).
- **C. Per-session lock with heartbeat (chosen)** — device-scoped,
  fail-closed on idle even with tampered JS, one indexed lookup per
  request.

## Left to the builder

Exact CSS, animation curves, copy polish, the in-memory cache (if any)
for the lock lookup as long as a lock takes effect within 1 s.
