-- Secret chats: reversible hide/show of single messages.
--
-- secret_partner_hidden: the author hid their own message from the partner.
-- One row per message (a secret chat has exactly one partner). While a row
-- exists, every read path for the non-author skips the message.
create table secret_partner_hidden (
    message_id bigint primary key references messages(id) on delete cascade,
    chat_id bigint not null references chats(id) on delete cascade,
    hidden_at_ms bigint not null
);

-- Cascade deletes of a chat FK-check by chat_id; message_id is the PK.
create index secret_partner_hidden_chat_idx on secret_partner_hidden (chat_id);

-- secret_self_hidden: a member collapsed a message in their own view only
-- ("Hide for me", undone by "Show"). History still returns the message,
-- flagged, so the client can render a collapsed row without decrypting it.
create table secret_self_hidden (
    user_id bigint not null references users(id) on delete cascade,
    chat_id bigint not null references chats(id) on delete cascade,
    message_id bigint not null references messages(id) on delete cascade,
    hidden_at_ms bigint not null,
    primary key (user_id, message_id)
);

create index secret_self_hidden_user_chat_idx on secret_self_hidden (user_id, chat_id);
-- Cascade deletes (a chat or message going away) FK-check by these columns.
create index secret_self_hidden_message_idx on secret_self_hidden (message_id);
create index secret_self_hidden_chat_idx on secret_self_hidden (chat_id);
