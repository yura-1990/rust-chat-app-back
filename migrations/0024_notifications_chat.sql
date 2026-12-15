-- Per-user read-only "Notifications" chat (like Telegram's service
-- notifications) carrying security notices from a reserved system sender.

-- The system sender: a real users row so messages.author_id, joins and
-- the chat list work unchanged. `is_system` keeps it out of login, lookup
-- and search; its password_hash '!' is not a PHC string, so no password
-- can ever verify against it. Fixed id 1 is below any snowflake id.
alter table users add column is_system boolean not null default false;

-- Free the reserved name if an ordinary account already holds it.
update users set username = 'connect_' || id where username = 'connect' and id <> 1;

insert into users (id, username, password_hash, is_system)
values (1, 'connect', '!', true)
on conflict (id) do nothing;

-- chats.kind = 'notifications'; this column names its owner and makes
-- "exactly one per user" a constraint rather than a convention (NULL for
-- every other chat kind, so the unique index ignores them).
alter table chats add column notifications_user_id bigint unique references users(id) on delete cascade;

-- App Lock tamper reports, for the 5-per-user-per-hour cap.
create table lock_tamper_events (
    id bigint primary key,
    user_id bigint not null references users(id) on delete cascade,
    kind text not null,
    created_at_ms bigint not null
);

create index lock_tamper_events_user_created_idx on lock_tamper_events (user_id, created_at_ms);
