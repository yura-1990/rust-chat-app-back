-- Actionable security notices in the Notifications chat: a "New login"
-- message is tied to that login's device session (sid) and carries the
-- user's answer ("It's me" -> confirmed, "Terminate" -> terminated). The
-- sid is not a foreign key: the notice outlives its lock_sessions row.
create table session_notices (
    message_id bigint primary key references messages(id) on delete cascade,
    user_id bigint not null references users(id) on delete cascade,
    sid text not null,
    kind text not null,
    status text not null default 'pending' check (status in ('pending', 'confirmed', 'terminated')),
    created_at_ms bigint not null
);

create index session_notices_user_sid_idx on session_notices (user_id, sid);
