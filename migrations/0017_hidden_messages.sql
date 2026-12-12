-- "Delete for me only" on a 1:1 message: a per-user hide that never touches
-- the message row, so the partner's view is unaffected.
create table hidden_messages (
    user_id bigint not null references users(id) on delete cascade,
    chat_id bigint not null references chats(id) on delete cascade,
    message_id bigint not null references messages(id) on delete cascade,
    hidden_at_ms bigint not null,
    primary key (user_id, message_id)
);

create index hidden_messages_user_chat_idx on hidden_messages (user_id, chat_id);
