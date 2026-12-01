use chrono::{DateTime, Utc};
use obscura_auth::{digest_session_token, hash_password, new_session_token, verify_password};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug)]
pub struct AuthenticatedUser {
    pub user_id: Uuid,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
pub struct StoredMessage {
    pub message_id: Uuid,
    pub conversation_id: Uuid,
    pub sequence_number: i64,
    pub sender_id: Uuid,
    pub ciphertext: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct PrekeyBundle {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub identity_public_key: Vec<u8>,
    pub identity_algorithm: String,
    pub identity_signature: Option<Vec<u8>>,
    pub signed_prekey: Vec<u8>,
    pub signed_prekey_signature: Vec<u8>,
    pub one_time_prekey_id: Option<Uuid>,
    pub one_time_prekey: Option<Vec<u8>>,
}

pub struct DeviceRegistration<'a> {
    pub name: &'a str,
    pub identity_public_key: &'a [u8],
    pub identity_algorithm: &'a str,
    pub identity_signature: &'a [u8],
    pub signed_prekey: &'a [u8],
    pub signed_prekey_signature: &'a [u8],
    pub one_time_prekeys: &'a [Vec<u8>],
}

#[derive(Debug, Clone)]
pub struct GroupEventRecord {
    pub group_id: Uuid,
    pub sequence_number: i64,
    pub actor_user_id: Option<Uuid>,
    pub affected_user_id: Option<Uuid>,
    pub event_type: String,
    pub event_ciphertext: Option<Vec<u8>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ConversationSummary {
    pub conversation_id: Uuid,
    pub kind: String,
    pub member_user_ids: Vec<Uuid>,
    pub group_metadata_ciphertext: Option<Vec<u8>>,
}

pub async fn register(
    pool: &PgPool,
    username: &str,
    password: &str,
    ttl_hours: i64,
) -> Result<(Uuid, String, DateTime<Utc>), RegisterError> {
    let password = password.to_owned();
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| RegisterError::PasswordHash)?
        .map_err(|_| RegisterError::PasswordHash)?;
    let user_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let (token, digest) = new_session_token();
    let expires_at = Utc::now() + chrono::Duration::hours(ttl_hours);
    let normalized = username.to_lowercase();

    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO users (id, username, username_normalized, password_hash) VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(username)
    .bind(&normalized)
    .bind(password_hash)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        if let sqlx::Error::Database(db) = &error {
            if db.constraint() == Some("users_username_normalized_key") {
                return RegisterError::UsernameTaken;
            }
        }
        RegisterError::Database(error)
    })?;
    create_session(&mut tx, session_id, user_id, digest, expires_at).await?;
    tx.commit().await?;
    Ok((user_id, token, expires_at))
}

pub async fn login(
    pool: &PgPool,
    username: &str,
    password: &str,
    ttl_hours: i64,
) -> Result<(Uuid, String, DateTime<Utc>), LoginError> {
    let row = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, password_hash FROM users WHERE username_normalized = $1",
    )
    .bind(username.to_lowercase())
    .fetch_optional(pool)
    .await?;
    let Some((user_id, password_hash)) = row else {
        let _ = tokio::task::spawn_blocking(|| hash_password("obscura-invalid-login-dummy")).await;
        return Err(LoginError::InvalidCredentials);
    };
    let password = password.to_owned();
    let verified = tokio::task::spawn_blocking(move || verify_password(&password, &password_hash))
        .await
        .unwrap_or(false);
    if !verified {
        return Err(LoginError::InvalidCredentials);
    }
    let (token, digest) = new_session_token();
    let expires_at = Utc::now() + chrono::Duration::hours(ttl_hours);
    sqlx::query(
        "INSERT INTO user_sessions (id, user_id, token_digest, expires_at, last_seen_at) VALUES ($1, $2, $3, $4, now())",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(digest.as_slice())
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok((user_id, token, expires_at))
}

pub async fn authenticate(pool: &PgPool, token: &str) -> Result<AuthenticatedUser, sqlx::Error> {
    let digest = digest_session_token(token);
    let result = sqlx::query_as::<_, (Uuid, DateTime<Utc>)>(
        "UPDATE user_sessions SET last_seen_at = now() WHERE token_digest = $1 AND revoked_at IS NULL AND expires_at > now() RETURNING user_id, expires_at",
    )
    .bind(digest.as_slice())
    .fetch_optional(pool)
    .await?;
    result
        .map(|(user_id, expires_at)| AuthenticatedUser {
            user_id,
            expires_at,
        })
        .ok_or(sqlx::Error::RowNotFound)
}

pub async fn revoke(pool: &PgPool, token: &str) -> Result<(), sqlx::Error> {
    let digest = digest_session_token(token);
    sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE token_digest = $1 AND revoked_at IS NULL")
        .bind(digest.as_slice())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn register_device(
    pool: &PgPool,
    user_id: Uuid,
    registration: DeviceRegistration<'_>,
) -> Result<Uuid, DeviceError> {
    let DeviceRegistration {
        name,
        identity_public_key,
        identity_algorithm,
        identity_signature,
        signed_prekey,
        signed_prekey_signature,
        one_time_prekeys,
    } = registration;
    let mut tx = pool.begin().await?;
    let device_lock_key = format!("device:{user_id}:{name}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(device_lock_key)
        .execute(&mut *tx)
        .await?;
    let existing_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM devices WHERE user_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    let device_id = if let Some(device_id) = existing_id {
        sqlx::query("UPDATE devices SET revoked_at = NULL, last_seen_at = now() WHERE id = $1")
            .bind(device_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE one_time_prekeys SET claimed_at = now() WHERE device_id = $1 AND claimed_at IS NULL")
            .bind(device_id).execute(&mut *tx).await?;
        device_id
    } else {
        let device_id = Uuid::new_v4();
        sqlx::query("INSERT INTO devices (id, user_id, name) VALUES ($1, $2, $3)")
            .bind(device_id)
            .bind(user_id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        device_id
    };
    sqlx::query(
        "UPDATE identity_keys SET rotated_at = now() WHERE device_id = $1 AND rotated_at IS NULL",
    )
    .bind(device_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO identity_keys (id, user_id, device_id, public_key, algorithm, signature) VALUES ($1, $2, $3, $4, $5, $6)",
    ).bind(Uuid::new_v4()).bind(user_id).bind(device_id).bind(identity_public_key).bind(identity_algorithm).bind(identity_signature).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE signed_prekeys SET revoked_at = now() WHERE device_id = $1 AND revoked_at IS NULL",
    )
    .bind(device_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO signed_prekeys (id, device_id, public_key, signature) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(device_id)
    .bind(signed_prekey)
    .bind(signed_prekey_signature)
    .execute(&mut *tx)
    .await?;
    for prekey in one_time_prekeys {
        sqlx::query("INSERT INTO one_time_prekeys (id, device_id, public_key) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind(device_id)
            .bind(prekey)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(device_id)
}

pub async fn claim_prekey_bundle(
    pool: &PgPool,
    user_id: Uuid,
    requested_device_id: Option<Uuid>,
) -> Result<Option<PrekeyBundle>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let device_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM devices WHERE user_id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id = $2) ORDER BY created_at LIMIT 1 FOR UPDATE",
    )
    .bind(user_id)
    .bind(requested_device_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(device_id) = device_id else {
        tx.commit().await?;
        return Ok(None);
    };
    let identity = sqlx::query_as::<_, (Vec<u8>, String, Option<Vec<u8>>, Vec<u8>, Vec<u8>)>(
        "SELECT i.public_key, i.algorithm, i.signature, sp.public_key, sp.signature FROM identity_keys i JOIN signed_prekeys sp ON sp.device_id = i.device_id AND sp.revoked_at IS NULL AND (sp.expires_at IS NULL OR sp.expires_at > now()) WHERE i.device_id = $1 AND i.rotated_at IS NULL ORDER BY sp.created_at DESC LIMIT 1",
    )
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((
        identity_public_key,
        identity_algorithm,
        identity_signature,
        signed_prekey,
        signed_prekey_signature,
    )) = identity
    else {
        tx.commit().await?;
        return Ok(None);
    };
    let one_time = sqlx::query_as::<_, (Uuid, Vec<u8>)>(
        "WITH candidate AS (SELECT id FROM one_time_prekeys WHERE device_id = $1 AND claimed_at IS NULL ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE one_time_prekeys p SET claimed_at = now() FROM candidate c WHERE p.id = c.id RETURNING p.id, p.public_key",
    ).bind(device_id).fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    Ok(Some(PrekeyBundle {
        user_id,
        device_id,
        identity_public_key,
        identity_algorithm,
        identity_signature,
        signed_prekey,
        signed_prekey_signature,
        one_time_prekey_id: one_time.as_ref().map(|(id, _)| *id),
        one_time_prekey: one_time.map(|(_, key)| key),
    }))
}

pub async fn insert_message(
    pool: &PgPool,
    sender_id: Uuid,
    conversation_id: Uuid,
    ciphertext: &[u8],
) -> Result<StoredMessage, MessageError> {
    let mut tx = pool.begin().await?;
    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM conversation_members cm JOIN conversations c ON c.id = cm.conversation_id WHERE cm.conversation_id = $1 AND cm.user_id = $2 AND cm.left_at IS NULL AND (c.kind = 'direct' OR EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = cm.conversation_id AND gm.user_id = cm.user_id AND gm.removed_at IS NULL)))",
    )
    .bind(conversation_id)
    .bind(sender_id)
    .fetch_one(&mut *tx)
    .await?;
    if !is_member {
        return Err(MessageError::NotMember);
    }
    // Lock membership rows in deterministic order so a concurrent group removal cannot race
    // message insertion and accidentally deliver to a member after their removal transaction.
    sqlx::query("SELECT user_id FROM conversation_members WHERE conversation_id = $1 AND left_at IS NULL ORDER BY user_id FOR UPDATE")
        .bind(conversation_id).fetch_all(&mut *tx).await?;
    let sender_still_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM conversation_members cm JOIN conversations c ON c.id = cm.conversation_id WHERE cm.conversation_id = $1 AND cm.user_id = $2 AND cm.left_at IS NULL AND (c.kind = 'direct' OR EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = cm.conversation_id AND gm.user_id = cm.user_id AND gm.removed_at IS NULL)))",
    )
    .bind(conversation_id).bind(sender_id).fetch_one(&mut *tx).await?;
    if !sender_still_member {
        return Err(MessageError::NotMember);
    }
    let sequence_number = sqlx::query_scalar::<_, i64>(
        "UPDATE conversations SET last_message_sequence = last_message_sequence + 1 WHERE id = $1 RETURNING last_message_sequence",
    )
    .bind(conversation_id)
    .fetch_one(&mut *tx)
    .await?;
    let message_id = Uuid::new_v4();
    let message = sqlx::query_as::<_, StoredMessage>(
        "INSERT INTO messages (id, conversation_id, sequence_number, sender_id, ciphertext) VALUES ($1, $2, $3, $4, $5) RETURNING id AS message_id, conversation_id, sequence_number, sender_id, ciphertext, created_at",
    )
    .bind(message_id)
    .bind(conversation_id)
    .bind(sequence_number)
    .bind(sender_id)
    .bind(ciphertext)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO message_delivery (message_id, recipient_id) SELECT $1, cm.user_id FROM conversation_members cm JOIN conversations c ON c.id = cm.conversation_id WHERE cm.conversation_id = $2 AND cm.user_id <> $3 AND cm.left_at IS NULL AND (c.kind = 'direct' OR EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = cm.conversation_id AND gm.user_id = cm.user_id AND gm.removed_at IS NULL))",
    )
    .bind(message_id)
    .bind(conversation_id)
    .bind(sender_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(message)
}

pub async fn conversation_recipient_ids(
    pool: &PgPool,
    conversation_id: Uuid,
    sender_id: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT user_id FROM conversation_members WHERE conversation_id = $1 AND user_id <> $2 AND left_at IS NULL",
    )
    .bind(conversation_id)
    .bind(sender_id)
    .fetch_all(pool)
    .await
}

pub async fn create_direct_conversation(
    pool: &PgPool,
    user_id: Uuid,
    peer_id: Uuid,
) -> Result<Uuid, ConversationError> {
    if user_id == peer_id {
        return Err(ConversationError::InvalidPeer);
    }
    let mut tx = pool.begin().await?;
    let peer_exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
            .bind(peer_id)
            .fetch_one(&mut *tx)
            .await?;
    if !peer_exists {
        return Err(ConversationError::InvalidPeer);
    }

    // Serialize identical pair creation without a separate direct-conversation table.
    let (low, high) = if user_id < peer_id {
        (user_id, peer_id)
    } else {
        (peer_id, user_id)
    };
    let lock_key = format!("direct:{low}:{high}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(lock_key)
        .execute(&mut *tx)
        .await?;
    let existing = sqlx::query_scalar::<_, Uuid>(
        "SELECT c.id FROM conversations c JOIN conversation_members a ON a.conversation_id = c.id AND a.user_id = $1 AND a.left_at IS NULL JOIN conversation_members b ON b.conversation_id = c.id AND b.user_id = $2 AND b.left_at IS NULL WHERE c.kind = 'direct' AND (SELECT count(*) FROM conversation_members cm WHERE cm.conversation_id = c.id AND cm.left_at IS NULL) = 2 LIMIT 1",
    )
    .bind(user_id)
    .bind(peer_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(conversation_id) = existing {
        tx.commit().await?;
        return Ok(conversation_id);
    }
    let conversation_id = Uuid::new_v4();
    sqlx::query("INSERT INTO conversations (id, created_by, kind) VALUES ($1, $2, 'direct')")
        .bind(conversation_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO conversation_members (conversation_id, user_id) VALUES ($1, $2), ($1, $3)",
    )
    .bind(conversation_id)
    .bind(user_id)
    .bind(peer_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(conversation_id)
}

pub async fn create_group(
    pool: &PgPool,
    owner_id: Uuid,
    metadata: &[u8],
) -> Result<Uuid, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let group_id = Uuid::new_v4();
    sqlx::query("INSERT INTO conversations (id, created_by, kind) VALUES ($1, $2, 'group')")
        .bind(group_id)
        .bind(owner_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO groups (id, metadata_ciphertext) VALUES ($1, $2)")
        .bind(group_id)
        .bind(metadata)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO conversation_members (conversation_id, user_id) VALUES ($1, $2)")
        .bind(group_id)
        .bind(owner_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, 'owner')")
        .bind(group_id)
        .bind(owner_id)
        .execute(&mut *tx)
        .await?;
    insert_group_event(
        &mut tx,
        group_id,
        Some(owner_id),
        None,
        "created",
        Some(metadata),
    )
    .await?;
    sqlx::query(
        "UPDATE group_members SET joined_event_sequence = 1 WHERE group_id = $1 AND user_id = $2",
    )
    .bind(group_id)
    .bind(owner_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(group_id)
}

async fn insert_group_event(
    tx: &mut Transaction<'_, Postgres>,
    group_id: Uuid,
    actor_user_id: Option<Uuid>,
    affected_user_id: Option<Uuid>,
    event_type: &str,
    event_ciphertext: Option<&[u8]>,
) -> Result<GroupEventRecord, sqlx::Error> {
    let sequence_number = sqlx::query_scalar::<_, i64>(
        "UPDATE groups SET last_event_sequence = last_event_sequence + 1 WHERE id = $1 RETURNING last_event_sequence",
    )
    .bind(group_id)
    .fetch_one(&mut **tx)
    .await?;
    let created_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        "INSERT INTO group_events (group_id, sequence_number, actor_user_id, affected_user_id, event_type, event_ciphertext) VALUES ($1, $2, $3, $4, $5, $6) RETURNING created_at",
    )
    .bind(group_id)
    .bind(sequence_number)
    .bind(actor_user_id)
    .bind(affected_user_id)
    .bind(event_type)
    .bind(event_ciphertext)
    .fetch_one(&mut **tx)
    .await?;
    Ok(GroupEventRecord {
        group_id,
        sequence_number,
        actor_user_id,
        affected_user_id,
        event_type: event_type.to_owned(),
        event_ciphertext: event_ciphertext.map(ToOwned::to_owned),
        created_at,
    })
}

pub async fn group_member_ids(pool: &PgPool, group_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT user_id FROM group_members WHERE group_id = $1 AND removed_at IS NULL",
    )
    .bind(group_id)
    .fetch_all(pool)
    .await
}

pub async fn update_group_metadata(
    pool: &PgPool,
    actor_id: Uuid,
    group_id: Uuid,
    metadata: &[u8],
    group_event_ciphertext: &[u8],
) -> Result<Option<GroupEventRecord>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM groups WHERE id = $1)")
            .bind(group_id)
            .fetch_one(&mut *tx)
            .await?;
    if !exists {
        tx.commit().await?;
        return Ok(None);
    }
    sqlx::query("SELECT id FROM groups WHERE id = $1 FOR UPDATE")
        .bind(group_id)
        .fetch_one(&mut *tx)
        .await?;
    let authorized = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2 AND role IN ('owner', 'admin') AND removed_at IS NULL)",
    ).bind(group_id).bind(actor_id).fetch_one(&mut *tx).await?;
    if !authorized {
        tx.commit().await?;
        return Ok(None);
    }
    sqlx::query("UPDATE groups SET metadata_ciphertext = $2, updated_at = now() WHERE id = $1")
        .bind(group_id)
        .bind(metadata)
        .execute(&mut *tx)
        .await?;
    let event = insert_group_event(
        &mut tx,
        group_id,
        Some(actor_id),
        None,
        "metadata_updated",
        Some(group_event_ciphertext),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(event))
}

pub async fn invite_group_member(
    pool: &PgPool,
    actor_id: Uuid,
    group_id: Uuid,
    invited_user_id: Uuid,
    role: &str,
    group_event_ciphertext: &[u8],
) -> Result<Option<GroupEventRecord>, sqlx::Error> {
    if !matches!(role, "admin" | "member") {
        return Ok(None);
    }
    let mut tx = pool.begin().await?;
    let exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM groups WHERE id = $1)")
            .bind(group_id)
            .fetch_one(&mut *tx)
            .await?;
    if !exists {
        tx.commit().await?;
        return Ok(None);
    }
    sqlx::query("SELECT id FROM groups WHERE id = $1 FOR UPDATE")
        .bind(group_id)
        .fetch_one(&mut *tx)
        .await?;
    let actor_can_invite = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2 AND removed_at IS NULL AND (role = 'owner' OR (role = 'admin' AND $3 = 'member')))",
    ).bind(group_id).bind(actor_id).bind(role).fetch_one(&mut *tx).await?;
    let user_exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
            .bind(invited_user_id)
            .fetch_one(&mut *tx)
            .await?;
    if !actor_can_invite || !user_exists {
        tx.commit().await?;
        return Ok(None);
    }
    let target_is_owner = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2 AND role = 'owner' AND removed_at IS NULL)",
    ).bind(group_id).bind(invited_user_id).fetch_one(&mut *tx).await?;
    if target_is_owner {
        tx.commit().await?;
        return Ok(None);
    }
    sqlx::query("INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, $3) ON CONFLICT (group_id, user_id) DO UPDATE SET role = EXCLUDED.role, joined_at = now(), removed_at = NULL")
        .bind(group_id).bind(invited_user_id).bind(role).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO conversation_members (conversation_id, user_id) VALUES ($1, $2) ON CONFLICT (conversation_id, user_id) DO UPDATE SET joined_at = now(), left_at = NULL")
        .bind(group_id).bind(invited_user_id).execute(&mut *tx).await?;
    let event = insert_group_event(
        &mut tx,
        group_id,
        Some(actor_id),
        Some(invited_user_id),
        "member_invited",
        Some(group_event_ciphertext),
    )
    .await?;
    sqlx::query(
        "UPDATE group_members SET joined_event_sequence = $3 WHERE group_id = $1 AND user_id = $2",
    )
    .bind(group_id)
    .bind(invited_user_id)
    .bind(event.sequence_number)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(event))
}

pub async fn remove_group_member(
    pool: &PgPool,
    actor_id: Uuid,
    group_id: Uuid,
    removed_user_id: Uuid,
    group_event_ciphertext: &[u8],
) -> Result<Option<GroupEventRecord>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM groups WHERE id = $1)")
            .bind(group_id)
            .fetch_one(&mut *tx)
            .await?;
    if !exists {
        tx.commit().await?;
        return Ok(None);
    }
    sqlx::query("SELECT id FROM groups WHERE id = $1 FOR UPDATE")
        .bind(group_id)
        .fetch_one(&mut *tx)
        .await?;
    let can_remove = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM group_members actor WHERE actor.group_id = $1 AND actor.user_id = $2 AND actor.removed_at IS NULL AND (actor.role = 'owner' OR (actor.role = 'admin' AND EXISTS (SELECT 1 FROM group_members target WHERE target.group_id = $1 AND target.user_id = $3 AND target.role = 'member' AND target.removed_at IS NULL))))",
    ).bind(group_id).bind(actor_id).bind(removed_user_id).fetch_one(&mut *tx).await?;
    if !can_remove {
        tx.commit().await?;
        return Ok(None);
    }
    let result = sqlx::query("UPDATE group_members SET removed_at = now() WHERE group_id = $1 AND user_id = $2 AND role <> 'owner' AND removed_at IS NULL")
        .bind(group_id).bind(removed_user_id).execute(&mut *tx).await?;
    if result.rows_affected() == 1 {
        sqlx::query("UPDATE conversation_members SET left_at = now() WHERE conversation_id = $1 AND user_id = $2 AND left_at IS NULL")
            .bind(group_id).bind(removed_user_id).execute(&mut *tx).await?;
        let event = insert_group_event(
            &mut tx,
            group_id,
            Some(actor_id),
            Some(removed_user_id),
            "member_removed",
            Some(group_event_ciphertext),
        )
        .await?;
        tx.commit().await?;
        return Ok(Some(event));
    }
    tx.commit().await?;
    Ok(None)
}

pub async fn sync_group_events(
    pool: &PgPool,
    user_id: Uuid,
    group_id: Uuid,
    after_sequence: i64,
    limit: i64,
    max_bytes: usize,
) -> Result<Option<Vec<GroupEventRecord>>, sqlx::Error> {
    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2 AND removed_at IS NULL)",
    ).bind(group_id).bind(user_id).fetch_one(pool).await?;
    if !is_member {
        // A removed member may retrieve only their own removal event, which lets an offline
        // device learn it must discard the old group epoch without exposing group history.
        let removal = sqlx::query_as::<_, (Uuid, i64, Option<Uuid>, Option<Uuid>, String, Option<Vec<u8>>, DateTime<Utc>)>(
            "SELECT group_id, sequence_number, actor_user_id, affected_user_id, event_type, event_ciphertext, created_at FROM group_events WHERE group_id = $1 AND affected_user_id = $2 AND event_type = 'member_removed' AND sequence_number > $3 ORDER BY sequence_number DESC LIMIT 1",
        )
        .bind(group_id).bind(user_id).bind(after_sequence).fetch_optional(pool).await?;
        return Ok(removal.map(
            |(
                group_id,
                sequence_number,
                actor_user_id,
                affected_user_id,
                event_type,
                event_ciphertext,
                created_at,
            )| {
                vec![GroupEventRecord {
                    group_id,
                    sequence_number,
                    actor_user_id,
                    affected_user_id,
                    event_type,
                    event_ciphertext,
                    created_at,
                }]
            },
        ));
    }
    let joined_event_sequence = sqlx::query_scalar::<_, i64>("SELECT joined_event_sequence FROM group_members WHERE group_id = $1 AND user_id = $2 AND removed_at IS NULL")
        .bind(group_id).bind(user_id).fetch_one(pool).await?;
    let cursor = after_sequence.max(joined_event_sequence.saturating_sub(1));
    let fetched = sqlx::query_as::<_, (Uuid, i64, Option<Uuid>, Option<Uuid>, String, Option<Vec<u8>>, DateTime<Utc>)>(
        "SELECT group_id, sequence_number, actor_user_id, affected_user_id, event_type, event_ciphertext, created_at FROM group_events WHERE group_id = $1 AND sequence_number > $2 ORDER BY sequence_number LIMIT $3",
    ).bind(group_id).bind(cursor).bind(limit).fetch_all(pool).await?
      .into_iter()
      .map(|(group_id, sequence_number, actor_user_id, affected_user_id, event_type, event_ciphertext, created_at)| GroupEventRecord { group_id, sequence_number, actor_user_id, affected_user_id, event_type, event_ciphertext, created_at })
      .collect::<Vec<_>>();
    let mut total_bytes = 0_usize;
    let events = fetched
        .into_iter()
        .take_while(|event| {
            let next_size = event
                .event_ciphertext
                .as_ref()
                .map_or(0, Vec::len)
                .saturating_add(256);
            if total_bytes.saturating_add(next_size) > max_bytes {
                return false;
            }
            total_bytes += next_size;
            true
        })
        .collect();
    Ok(Some(events))
}

pub async fn sync_messages(
    pool: &PgPool,
    user_id: Uuid,
    limit: i64,
    max_bytes: usize,
) -> Result<Vec<StoredMessage>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let candidate_ids = sqlx::query_scalar::<_, Uuid>(
        "WITH candidates AS (SELECT d.message_id, m.conversation_id, m.sequence_number FROM message_delivery d JOIN messages m ON m.id = d.message_id JOIN conversation_members cm ON cm.conversation_id = m.conversation_id AND cm.user_id = $1 AND cm.left_at IS NULL WHERE d.recipient_id = $1 AND d.delivered_at IS NULL AND (d.delivery_claimed_at IS NULL OR d.delivery_claimed_at < now() - interval '60 seconds') ORDER BY m.conversation_id, m.sequence_number LIMIT $2 FOR UPDATE OF d SKIP LOCKED) SELECT message_id FROM candidates ORDER BY conversation_id, sequence_number",
    )
    .bind(user_id).bind(limit).fetch_all(&mut *tx).await?;
    if candidate_ids.is_empty() {
        tx.commit().await?;
        return Ok(Vec::new());
    }
    let fetched = sqlx::query_as::<_, StoredMessage>(
        "SELECT id AS message_id, conversation_id, sequence_number, sender_id, ciphertext, created_at FROM messages WHERE id = ANY($1) ORDER BY conversation_id, sequence_number",
    )
    .bind(&candidate_ids).fetch_all(&mut *tx).await?;
    let mut total_bytes = 0_usize;
    let messages = fetched
        .into_iter()
        .take_while(|message| {
            let next_size = message.ciphertext.len().saturating_add(256);
            if total_bytes.saturating_add(next_size) > max_bytes {
                return false;
            }
            total_bytes += next_size;
            true
        })
        .collect::<Vec<_>>();
    let claimed_ids = messages
        .iter()
        .map(|message| message.message_id)
        .collect::<Vec<_>>();
    if claimed_ids.is_empty() {
        tx.commit().await?;
        return Ok(messages);
    }
    sqlx::query("UPDATE message_delivery SET delivery_claimed_at = now() WHERE recipient_id = $1 AND message_id = ANY($2)")
        .bind(user_id).bind(&claimed_ids).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(messages)
}

pub async fn conversation_history(
    pool: &PgPool,
    user_id: Uuid,
    conversation_id: Uuid,
    after_sequence: i64,
    limit: i64,
    max_bytes: usize,
) -> Result<Option<Vec<StoredMessage>>, sqlx::Error> {
    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2 AND left_at IS NULL)",
    ).bind(conversation_id).bind(user_id).fetch_one(pool).await?;
    if !is_member {
        return Ok(None);
    }
    let fetched = sqlx::query_as::<_, StoredMessage>(
        "SELECT id AS message_id, conversation_id, sequence_number, sender_id, ciphertext, created_at FROM messages WHERE conversation_id = $1 AND sequence_number > $2 ORDER BY sequence_number LIMIT $3",
    ).bind(conversation_id).bind(after_sequence).bind(limit).fetch_all(pool).await?;
    let mut total_bytes = 0_usize;
    let messages = fetched
        .into_iter()
        .take_while(|message| {
            let next_size = message.ciphertext.len().saturating_add(256);
            if total_bytes.saturating_add(next_size) > max_bytes {
                return false;
            }
            total_bytes += next_size;
            true
        })
        .collect();
    Ok(Some(messages))
}

pub async fn find_user(
    pool: &PgPool,
    username: &str,
) -> Result<Option<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, username FROM users WHERE username_normalized = $1",
    )
    .bind(username.to_lowercase())
    .fetch_optional(pool)
    .await
}

pub async fn list_conversations(
    pool: &PgPool,
    user_id: Uuid,
    limit: i64,
) -> Result<Vec<ConversationSummary>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (Uuid, String, Option<Vec<u8>>)>(
        "SELECT c.id, c.kind, g.metadata_ciphertext FROM conversations c JOIN conversation_members own ON own.conversation_id = c.id AND own.user_id = $1 AND own.left_at IS NULL LEFT JOIN groups g ON g.id = c.id ORDER BY c.created_at DESC, c.id LIMIT $2",
    ).bind(user_id).bind(limit).fetch_all(pool).await?;
    let mut summaries = Vec::with_capacity(rows.len());
    for (conversation_id, kind, group_metadata_ciphertext) in rows {
        let member_user_ids = sqlx::query_scalar::<_, Uuid>(
            "SELECT user_id FROM conversation_members WHERE conversation_id = $1 AND left_at IS NULL ORDER BY user_id",
        ).bind(conversation_id).fetch_all(pool).await?;
        summaries.push(ConversationSummary {
            conversation_id,
            kind,
            member_user_ids,
            group_metadata_ciphertext,
        });
    }
    Ok(summaries)
}

pub async fn acknowledge(
    pool: &PgPool,
    user_id: Uuid,
    message_id: Uuid,
) -> Result<Option<Uuid>, sqlx::Error> {
    let updated_message = sqlx::query_as::<_, (Uuid, Uuid)>(
        "UPDATE message_delivery d SET read_at = COALESCE(d.read_at, now()), delivered_at = COALESCE(d.delivered_at, now()), delivery_claimed_at = NULL FROM messages m WHERE d.message_id = $1 AND d.recipient_id = $2 AND m.id = d.message_id RETURNING d.message_id, m.sender_id",
    )
    .bind(message_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    let Some((_, sender_id)) = updated_message else {
        return Ok(None);
    };
    Ok(Some(sender_id))
}

async fn create_session(
    tx: &mut Transaction<'_, Postgres>,
    session_id: Uuid,
    user_id: Uuid,
    digest: [u8; 32],
    expires_at: DateTime<Utc>,
) -> Result<(), RegisterError> {
    sqlx::query(
        "INSERT INTO user_sessions (id, user_id, token_digest, expires_at, last_seen_at) VALUES ($1, $2, $3, $4, now())",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(digest.as_slice())
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error("username is already taken")]
    UsernameTaken,
    #[error("password hashing failed")]
    PasswordHash,
    #[error("database failure: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("database failure: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("not a conversation member")]
    NotMember,
    #[error("database failure: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum ConversationError {
    #[error("invalid peer")]
    InvalidPeer,
    #[error("database failure: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("database failure: {0}")]
    Database(#[from] sqlx::Error),
}
