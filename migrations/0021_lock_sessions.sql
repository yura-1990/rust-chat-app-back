-- App Lock v2 (docs/superpowers/specs/2026-12-15-app-lock-v2-design.md):
-- per-device lock state. Every token issued from v2 on carries a `sid`
-- claim naming one row here. A session is unlocked iff
-- unlocked_until_ms > now (epoch ms, like every other Rust-written time
-- column); 0 means locked.
create table lock_sessions (
    sid text primary key,
    user_id bigint not null references users(id) on delete cascade,
    unlocked_until_ms bigint not null default 0,
    created_at_ms bigint not null
);

create index lock_sessions_user_id_idx on lock_sessions (user_id);
