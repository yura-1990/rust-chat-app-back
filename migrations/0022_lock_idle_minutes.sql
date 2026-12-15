-- App Lock v2: per-user auto-lock time, in minutes. The client decides
-- when to lock (it stops heartbeating once the user has been idle this
-- long); the server-side heartbeat window stays SESSION_IDLE_MS (90 s).
alter table users
    add column lock_idle_minutes int not null default 1
        check (lock_idle_minutes between 1 and 300);
