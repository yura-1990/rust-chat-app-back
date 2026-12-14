-- Any member of a secret chat may withhold any message from the other
-- member (not only its author). Record who did, so reads filter the other
-- member: the row withholds the message from everyone except `hidden_by`.
alter table secret_partner_hidden
    add column hidden_by bigint references users(id) on delete cascade;

-- Rows from 0019 were author-only.
update secret_partner_hidden ph
set hidden_by = m.author_id
from messages m
where m.id = ph.message_id;

alter table secret_partner_hidden alter column hidden_by set not null;

-- Cascade deletes of a user FK-check by this column.
create index secret_partner_hidden_hidden_by_idx on secret_partner_hidden (hidden_by);
