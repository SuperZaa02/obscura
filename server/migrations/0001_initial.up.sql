CREATE TABLE users (
    id UUID PRIMARY KEY,
    username TEXT NOT NULL,
    username_normalized TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT users_username_length CHECK (char_length(username) BETWEEN 3 AND 64)
);

CREATE TABLE devices (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    UNIQUE (user_id, name),
    UNIQUE (id, user_id)
);

CREATE TABLE user_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
    token_digest BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ
);
CREATE INDEX user_sessions_active_lookup
    ON user_sessions (token_digest, expires_at) WHERE revoked_at IS NULL;

-- Public identity material only. Private identity keys are generated and stored by clients.
CREATE TABLE identity_keys (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    public_key BYTEA NOT NULL,
    algorithm TEXT NOT NULL,
    signature BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at TIMESTAMPTZ,
    CONSTRAINT identity_public_key_nonempty CHECK (octet_length(public_key) > 0),
    CONSTRAINT identity_key_device_owner_fk FOREIGN KEY (device_id, user_id)
        REFERENCES devices(id, user_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX identity_keys_active_device ON identity_keys (device_id)
    WHERE rotated_at IS NULL;

CREATE TABLE signed_prekeys (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    public_key BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT signed_prekey_nonempty CHECK (octet_length(public_key) > 0)
);
CREATE INDEX signed_prekeys_available ON signed_prekeys (device_id, created_at DESC)
    WHERE revoked_at IS NULL;

CREATE TABLE one_time_prekeys (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    public_key BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    claimed_at TIMESTAMPTZ,
    CONSTRAINT one_time_prekey_nonempty CHECK (octet_length(public_key) > 0)
);
CREATE INDEX one_time_prekeys_available ON one_time_prekeys (device_id, created_at)
    WHERE claimed_at IS NULL;

CREATE TABLE conversations (
    id UUID PRIMARY KEY,
    created_by UUID NOT NULL REFERENCES users(id),
    kind TEXT NOT NULL CHECK (kind IN ('direct', 'group')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_message_sequence BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE conversation_members (
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    left_at TIMESTAMPTZ,
    PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX conversation_members_by_user ON conversation_members (user_id, conversation_id)
    WHERE left_at IS NULL;

CREATE TABLE groups (
    id UUID PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
    metadata_ciphertext BYTEA NOT NULL,
    last_event_sequence BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE group_events (
    group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    sequence_number BIGINT NOT NULL,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    affected_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'metadata_updated', 'member_invited', 'member_removed')),
    event_ciphertext BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, sequence_number)
);
CREATE INDEX group_events_cursor ON group_events (group_id, sequence_number);

CREATE TABLE group_members (
    group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    joined_event_sequence BIGINT NOT NULL DEFAULT 0,
    removed_at TIMESTAMPTZ,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX group_members_active_by_user ON group_members (user_id, group_id)
    WHERE removed_at IS NULL;

CREATE TABLE messages (
    id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    sequence_number BIGINT NOT NULL,
    sender_id UUID NOT NULL REFERENCES users(id),
    ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT messages_ciphertext_nonempty CHECK (octet_length(ciphertext) > 0),
    CONSTRAINT messages_conversation_sequence_unique UNIQUE (conversation_id, sequence_number)
);
CREATE INDEX messages_conversation_cursor ON messages (conversation_id, sequence_number);

CREATE TABLE message_delivery (
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    delivery_claimed_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    read_at TIMESTAMPTZ,
    PRIMARY KEY (message_id, recipient_id)
);
CREATE INDEX message_delivery_pending ON message_delivery (recipient_id, message_id, delivery_claimed_at)
    WHERE delivered_at IS NULL;

CREATE TABLE audit_events (
    id UUID PRIMARY KEY,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    subject_id UUID,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_actor_created ON audit_events (actor_user_id, created_at DESC);
