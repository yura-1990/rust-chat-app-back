-- Cascade deletes (a chat or message going away) FK-check hidden_messages by
-- these columns; the primary key and (user_id, chat_id) index don't lead with
-- them. Same gap 0016 closed for personal_pins.
create index hidden_messages_message_idx on hidden_messages (message_id);
create index hidden_messages_chat_idx on hidden_messages (chat_id);
