-- Secret Chat (end-to-end encrypted chats, 2026-12-12). The server stores
-- only public keys, password-wrapped private keys and per-chat wrapped
-- keys; it never sees a plaintext key or message.
create table user_secret_keys (
    user_id bigint primary key references users(id) on delete cascade,
    public_key text not null,
    secret_wrap text not null,      -- b64 iv.ct of PKCS8 under secret-password KEK
    secret_salt text not null,
    account_wrap text not null,     -- b64 iv.ct of PKCS8 under account-password KEK
    account_salt text not null,
    kdf_iterations int not null,
    created_at_ms bigint not null,
    updated_at_ms bigint not null
);

create table secret_pairs (
    user_low bigint not null references users(id) on delete cascade,
    user_high bigint not null references users(id) on delete cascade,
    chat_id bigint not null unique references chats(id) on delete cascade,
    primary key (user_low, user_high),
    check (user_low < user_high)
);

create table secret_chat_keys (
    chat_id bigint not null references chats(id) on delete cascade,
    user_id bigint not null references users(id) on delete cascade,
    wrapped_key text not null,      -- JSON {epk, iv, ct}, all b64
    primary key (chat_id, user_id)
);
