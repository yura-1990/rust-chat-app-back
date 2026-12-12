# Secret chat: hide/show messages and burning photos

Date: 2026-12-12. Builds on `2026-12-12-secret-chat-design.md`. User opted out of further questions ("yes do it"); items marked *call* are Claude's decisions.

## Intent
Give secret-chat users control over who sees what, after sending:
1. The author can hide one of their messages from the partner, and show it again.
2. Any user can hide any message from their own view, and show it again.
3. A user can send a photo with a burn timer; the partner sees it only for that long, then it is destroyed for both, like Telegram.

Secret chats only. Normal chats are unchanged.

## Part A: Hide / show

### Hide from partner (author only)
- The menu on the author's own message has "Hide from {partner}" or "Show to {partner}".
- The server enforces it. While a message is hidden, the partner's history, pins, chat-list preview and unread count exclude it. The server sends nothing about the message to the partner.
- Realtime: when a message is hidden, the partner's open client removes it. When it is shown again, the partner's client refreshes its latest page so the message reappears. *call:* reuse the existing control-event trick, `MessageCreated{id:0, kind:"secret_msg_hidden" | "secret_msg_shown", ...}` published to `chat.<id>`, like `secret_chat_deleted`. This avoids a proto change.
- The author sees the message with an eye-off badge, "Hidden from {partner}".
- If the partner's reply quotes a message that is now hidden, the partner sees the quote as "Hidden message".
- Limitation, to be shown in the UI: if the partner already saw the message, hiding cannot undo that.

### Hide for myself (any message, reversible)
- The menu has "Hide for me" / "Show". This is separate from the existing permanent "Delete → only for me".
- *call:* the hidden message collapses into a slim row, "Hidden message · Show". The row holds no text, and its ciphertext is not decrypted until the user taps Show.
- The state is stored on the server so that it syncs across the user's devices. History returns a per-message `self_hidden` flag for the caller in secret chats.

## Part B: Burning photos

### E2EE photos
- Secret chats currently accept only `sc1.` text. They now also accept photos, encrypted end to end:
  - The client picks an image. It strips EXIF by re-encoding the image through a canvas to JPEG/WebP and caps the long side at 2560 px.
  - It encrypts the bytes with a fresh random AES-256-GCM key.
  - It uploads the ciphertext to a new opaque-blob endpoint. The server never sees plaintext and never processes the image.
- The message body is a normal `sc1.` ciphertext of JSON `{t:"photo", blob, k (b64 photo key), iv, mime, w, h, burn_s}`. Text-message validation is unchanged.
- Blob endpoints are members-only and limited to secret chats. Max size is 10 MB.
  - `POST /secret/chats/{id}/blobs` with an optional `burn_s` returns `{blob_id}`.
  - `POST /secret/chats/{id}/blobs/{blob_id}/attach {message_id}` is uploader-only.
  - `GET /secret/chats/{id}/blobs/{blob_id}` returns the ciphertext.
- Photos without a timer are allowed (`burn_s` = 0).

### Burn timer
- The sender picks Off / 5s / 10s / 30s / 1m / 5m before sending.
- The countdown starts when the partner first opens the photo, not when it is sent.
- Partner side:
  - The photo shows as a blurred card, "Photo · 10s · Tap to view".
  - Tapping opens a full-screen viewer with a countdown ring.
  - The viewer has no download button, the context menu is blocked, and it closes on blur or visibility change. Closing does not stop the timer.
- The open is server-authoritative:
  - The partner fetches through `POST /secret/chats/{id}/blobs/{blob_id}/open`.
  - The first call by the non-uploader sets `expires_at = now + burn_s` and returns the ciphertext.
  - Later calls return it only until `expires_at`, then 410.
  - The uploader cannot "open" their own burn photo to start the timer.
- Expiry:
  - The server deletes the blob file and soft-deletes the message for everyone, using the existing delete path and the `MessageDeleted` broadcast.
  - Both clients also drop the message and their decrypted copy locally at expiry.
  - A sweeper runs every few seconds, and also on start-up, to cover restarts.
- Sender side: the card shows "Not opened yet" until the partner opens it, then a live countdown, then the message disappears.
- *call:* unopened burn photos never expire on their own (Telegram behaviour). The sender can still delete them.

## Non-goals
- Anti-screenshot measures (still pending the user's answer).
- Video or files.
- Normal chats.
- Changing the existing permanent delete-for-me.

## Constraints
- No new dependencies. WebCrypto only.
- Plaintext lives only in memory and is wiped on lock, logout and unmount, as the current vault does.
- Test only against the `chat_secret_test` DB.
- New migrations are numbered after 0018.
