-- App Lock v2: auto-lock time as seconds (the client shows number + unit:
-- seconds/minutes/hours/days/weeks), 10 s .. 30 days. Replaces
-- lock_idle_minutes, which is kept (not dropped) but no longer read.
alter table users
    add column lock_idle_seconds int not null default 60
        check (lock_idle_seconds between 10 and 2592000);

update users set lock_idle_seconds = lock_idle_minutes * 60;
