-- "Pin for me only": a pin visible to one member, never to the others.
-- Shared pins stay on messages.pinned_at_ms.
create table personal_pins (
    user_id bigint not null references users(id) on delete cascade,
    chat_id bigint not null references chats(id) on delete cascade,
    message_id bigint not null references messages(id) on delete cascade,
    pinned_at_ms bigint not null,
    primary key (user_id, message_id)
);

create index personal_pins_user_chat_idx on personal_pins (user_id, chat_id);
