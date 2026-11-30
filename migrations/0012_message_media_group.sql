-- Groups several media messages sent together as one batch (e.g. picking
-- 5 photos at once) into a single client-rendered album/grid, the same way
-- Telegram/WhatsApp show a multi-photo send as one tile instead of N
-- separate bubbles. Purely a grouping key the client assigns per batch and
-- the server stores/echoes back untouched — no new table, since a message
-- already belongs to exactly one group or none.
alter table messages
    add column media_group_id bigint;
