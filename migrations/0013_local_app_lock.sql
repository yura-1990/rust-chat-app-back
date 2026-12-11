-- Local app passcode lock (section: Local App Lock design doc,
-- 2026-12-11). Separate security layer from Secret Chat - no password
-- is shared between them. `email` is optional (registration still
-- doesn't require one) and exists only so there's somewhere to send a
-- passcode-recovery token. Times are epoch-ms bigints, matching every
-- other Rust-written time column in this schema (e.g.
-- messages.created_at_ms) rather than timestamptz.
alter table users add column email text unique;
alter table users add column lock_passcode_hash text;
alter table users add column lock_enabled boolean not null default false;
alter table users add column lock_failed_attempts int not null default 0;
alter table users add column lock_locked_until bigint;

create table lock_reset_tokens (
    id bigint primary key,
    user_id bigint not null references users(id) on delete cascade,
    token_hash text not null,
    expires_at_ms bigint not null,
    used_at_ms bigint,
    created_at_ms bigint not null
);

create index lock_reset_tokens_user_id_idx on lock_reset_tokens (user_id);
