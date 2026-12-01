mod config;
mod protocol;
mod repository;
mod state;

use std::sync::Arc;

use axum::{
    Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use obscura_common::{
    PROTOCOL_VERSION, decode_envelope,
    proto::v1::{self, envelope::Payload},
};
use repository::{LoginError, MessageError, RegisterError};
use state::AppState;
use tokio::{net::TcpListener, sync::mpsc};
use tracing::{error, info, warn};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();

    let config = config::Config::from_env()?;
    let db =
        obscura_database::connect(&config.database_url, config.database_max_connections).await?;
    obscura_database::migrate(&db).await?;
    let bind_addr = config.bind_addr.clone();
    let state = AppState::new(config, db);
    let shutdown = state.shutdown.clone();
    let app = Router::new()
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
        .route("/metrics", get(metrics))
        .route("/", get(|| async { StatusCode::NO_CONTENT }))
        .route("/ws", get(websocket))
        .with_state(Arc::new(state));
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(%bind_addr, protocol_version = PROTOCOL_VERSION, "obscura server listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(shutdown))
        .await?;
    Ok(())
}

async fn shutdown_signal(shutdown: tokio_util::sync::CancellationToken) {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
    shutdown.cancel();
}

async fn live() -> impl IntoResponse {
    StatusCode::NO_CONTENT
}

async fn ready(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT,
        Err(error) => {
            warn!(?error, "readiness database check failed");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let body = format!(
        "# TYPE obscura_active_connections gauge\nobscura_active_connections {}\n# TYPE obscura_frames_rejected counter\nobscura_frames_rejected {}\n# TYPE obscura_messages_relayed counter\nobscura_messages_relayed {}\n",
        state
            .metrics
            .active_connections
            .load(std::sync::atomic::Ordering::Relaxed),
        state
            .metrics
            .frames_rejected
            .load(std::sync::atomic::Ordering::Relaxed),
        state
            .metrics
            .messages_relayed
            .load(std::sync::atomic::Ordering::Relaxed),
    );
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body)
}

async fn websocket(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    ws.max_frame_size(state.config.max_proto_frame_bytes)
        .on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let connection_id = Uuid::new_v4();
    state.connection_opened();
    let (sender, mut receiver) = mpsc::channel::<Message>(32);
    let (mut ws_sender, mut ws_receiver) = socket.split();
    let writer = tokio::spawn(async move {
        while let Some(message) = receiver.recv().await {
            if ws_sender.send(message).await.is_err() {
                break;
            }
        }
    });
    let mut user_id = None;
    let mut registered_user_id = None;
    let mut session_token = None;
    info!(%connection_id, "websocket connected");

    loop {
        let message = tokio::select! {
            _ = state.shutdown.cancelled() => break,
            message = ws_receiver.next() => message,
        };
        let Some(Ok(message)) = message else {
            break;
        };
        match message {
            Message::Binary(frame) => {
                let previous_user = user_id;
                let response =
                    process_frame(&state, &mut user_id, &mut session_token, frame.as_ref()).await;
                if user_id.is_none() {
                    if let Some(previous_user) = previous_user {
                        state.remove_connection(previous_user, connection_id).await;
                        registered_user_id = None;
                    }
                }
                if registered_user_id != user_id {
                    if let Some(previous_user) = registered_user_id.take() {
                        state.remove_connection(previous_user, connection_id).await;
                    }
                    if let Some(current_user) = user_id {
                        state
                            .register_connection(current_user, connection_id, sender.clone())
                            .await;
                        registered_user_id = Some(current_user);
                    }
                }
                if sender
                    .send(Message::Binary(Bytes::from(response)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Ping(payload) => {
                if sender.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Message::Text(_) => break,
            Message::Pong(_) => {}
        }
    }
    if let Some(user_id) = registered_user_id {
        state.remove_connection(user_id, connection_id).await;
    }
    state.connection_closed();
    writer.abort();
    info!(%connection_id, "websocket disconnected");
}

async fn process_frame(
    state: &Arc<AppState>,
    user_id: &mut Option<Uuid>,
    session_token: &mut Option<String>,
    frame: &[u8],
) -> Vec<u8> {
    let envelope = match decode_envelope(frame, state.config.max_proto_frame_bytes) {
        Ok(envelope) => envelope,
        Err(error) => {
            state.frame_rejected();
            return protocol::error_response(
                Uuid::new_v4().as_bytes().to_vec(),
                "INVALID_FRAME",
                &error.to_string(),
                false,
            );
        }
    };
    let request_id = envelope.request_id.clone();
    let payload = envelope.payload.expect("validated envelope payload");
    if let Some(current_user) = *user_id {
        if !matches!(&payload, Payload::LogoutRequest(_)) {
            let Some(token) = session_token.as_deref() else {
                *user_id = None;
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "session is no longer active",
                    false,
                );
            };
            match repository::authenticate(&state.db, token).await {
                Ok(session) if session.user_id == current_user => {}
                _ => {
                    *user_id = None;
                    *session_token = None;
                    return protocol::error_response(
                        request_id,
                        "UNAUTHORIZED",
                        "session is expired or revoked",
                        false,
                    );
                }
            }
        }
    }
    match payload {
        Payload::RegisterRequest(request) => {
            if user_id.is_some() {
                return protocol::error_response(
                    request_id,
                    "ALREADY_AUTHENTICATED",
                    "connection is already authenticated",
                    false,
                );
            }
            if let Err(error) = validate_credentials(&request.username, &request.password) {
                return protocol::error_response(request_id, "INVALID_INPUT", error, false);
            }
            match repository::register(
                &state.db,
                &request.username,
                &request.password,
                state.config.session_ttl_hours,
            )
            .await
            {
                Ok((id, token, expires)) => {
                    authenticate_response(user_id, session_token, id, token, expires, request_id)
                        .await
                }
                Err(RegisterError::UsernameTaken) => protocol::error_response(
                    request_id,
                    "USERNAME_TAKEN",
                    "username is already registered",
                    false,
                ),
                Err(error) => {
                    error!(?error, "registration failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "request could not be completed",
                        true,
                    )
                }
            }
        }
        Payload::LoginRequest(request) => {
            if user_id.is_some() {
                return protocol::error_response(
                    request_id,
                    "ALREADY_AUTHENTICATED",
                    "connection is already authenticated",
                    false,
                );
            }
            if let Err(error) = validate_credentials(&request.username, &request.password) {
                return protocol::error_response(request_id, "INVALID_INPUT", error, false);
            }
            if !state
                .allow_login_attempt(&request.username.to_lowercase())
                .await
            {
                return protocol::error_response(
                    request_id,
                    "RATE_LIMITED",
                    "too many login attempts",
                    true,
                );
            }
            match repository::login(
                &state.db,
                &request.username,
                &request.password,
                state.config.session_ttl_hours,
            )
            .await
            {
                Ok((id, token, expires)) => {
                    authenticate_response(user_id, session_token, id, token, expires, request_id)
                        .await
                }
                Err(LoginError::InvalidCredentials) => protocol::error_response(
                    request_id,
                    "INVALID_CREDENTIALS",
                    "invalid username or password",
                    false,
                ),
                Err(error) => {
                    error!(?error, "login failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "request could not be completed",
                        true,
                    )
                }
            }
        }
        Payload::AuthenticateRequest(request) => {
            if user_id.is_some() {
                return protocol::error_response(
                    request_id,
                    "ALREADY_AUTHENTICATED",
                    "connection is already authenticated",
                    false,
                );
            }
            match repository::authenticate(&state.db, &request.access_token).await {
                Ok(authenticated) => {
                    *user_id = Some(authenticated.user_id);
                    *session_token = Some(request.access_token);
                    protocol::response(
                        request_id,
                        Payload::AuthResponse(v1::AuthResponse {
                            user_id: authenticated.user_id.to_string(),
                            access_token: String::new(),
                            expires_at_unix: authenticated.expires_at.timestamp(),
                        }),
                    )
                }
                Err(_) => protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "invalid or expired session",
                    false,
                ),
            }
        }
        Payload::LogoutRequest(_) => {
            let Some(_) = user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let Some(token) = session_token.take() else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "session token unavailable",
                    false,
                );
            };
            match repository::revoke(&state.db, &token).await {
                Ok(()) => {
                    *user_id = None;
                    *session_token = None;
                    protocol::response(
                        request_id,
                        Payload::AckResponse(v1::AckResponse { accepted: true }),
                    )
                }
                Err(error) => {
                    error!(?error, "session revocation failed");
                    protocol::error_response(request_id, "INTERNAL_ERROR", "logout failed", true)
                }
            }
        }
        Payload::SendMessage(request) => {
            let Some(sender_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            if let Err(error) = obscura_messaging::validate_ciphertext(
                &request.ciphertext,
                state.config.max_proto_frame_bytes,
            ) {
                return protocol::error_response(
                    request_id,
                    "INVALID_CIPHERTEXT",
                    &error.to_string(),
                    false,
                );
            }
            let conversation_id = match Uuid::parse_str(&request.conversation_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_CONVERSATION_ID",
                        "conversation_id must be a UUID",
                        false,
                    );
                }
            };
            match repository::insert_message(
                &state.db,
                sender_id,
                conversation_id,
                &request.ciphertext,
            )
            .await
            {
                Ok(message) => {
                    let recipients = repository::conversation_recipient_ids(
                        &state.db,
                        conversation_id,
                        sender_id,
                    )
                    .await
                    .unwrap_or_default();
                    let delivery = protocol::response(
                        message.message_id.as_bytes().to_vec(),
                        Payload::MessageReceived(v1::MessageReceived {
                            message: Some(to_proto_message(message.clone())),
                        }),
                    );
                    state
                        .send_to_users(&recipients, Message::Binary(Bytes::from(delivery)))
                        .await;
                    state.message_relayed();
                    protocol::response(
                        request_id,
                        Payload::SendMessageResponse(v1::SendMessageResponse {
                            message_id: message.message_id.to_string(),
                            created_at_unix_ms: message.created_at.timestamp_millis(),
                            sequence_number: message.sequence_number,
                        }),
                    )
                }
                Err(MessageError::NotMember) => protocol::error_response(
                    request_id,
                    "FORBIDDEN",
                    "not a conversation member",
                    false,
                ),
                Err(error) => {
                    error!(?error, "message insertion failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "message could not be stored",
                        true,
                    )
                }
            }
        }
        Payload::SyncRequest(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let limit = i64::from(request.limit.clamp(1, 100));
            match repository::sync_messages(
                &state.db,
                user_id,
                limit,
                state.config.max_proto_frame_bytes.saturating_sub(1024),
            )
            .await
            {
                Ok(messages) => protocol::response(
                    request_id,
                    Payload::SyncResponse(v1::SyncResponse {
                        messages: messages.into_iter().map(to_proto_message).collect(),
                    }),
                ),
                Err(error) => {
                    error!(?error, "message synchronization failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "messages could not be synchronized",
                        true,
                    )
                }
            }
        }
        Payload::ConversationHistoryRequest(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let conversation_id = match Uuid::parse_str(&request.conversation_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_CONVERSATION_ID",
                        "conversation_id must be a UUID",
                        false,
                    );
                }
            };
            if request.after_sequence < 0 {
                return protocol::error_response(
                    request_id,
                    "INVALID_CURSOR",
                    "after_sequence cannot be negative",
                    false,
                );
            }
            let limit = i64::from(request.limit.clamp(1, 100));
            match repository::conversation_history(
                &state.db,
                user_id,
                conversation_id,
                request.after_sequence,
                limit,
                state.config.max_proto_frame_bytes.saturating_sub(1024),
            )
            .await
            {
                Ok(Some(messages)) => {
                    let next_sequence = messages
                        .last()
                        .map_or(request.after_sequence, |message| message.sequence_number);
                    protocol::response(
                        request_id,
                        Payload::ConversationHistoryResponse(v1::ConversationHistoryResponse {
                            messages: messages.into_iter().map(to_proto_message).collect(),
                            next_sequence,
                        }),
                    )
                }
                Ok(None) => protocol::error_response(
                    request_id,
                    "FORBIDDEN",
                    "not a conversation member",
                    false,
                ),
                Err(error) => {
                    error!(?error, "conversation history lookup failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "conversation history unavailable",
                        true,
                    )
                }
            }
        }
        Payload::AckRequest(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let message_id = match Uuid::parse_str(&request.message_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_MESSAGE_ID",
                        "message_id must be a UUID",
                        false,
                    );
                }
            };
            match repository::acknowledge(&state.db, user_id, message_id).await {
                Ok(Some(sender_id)) => {
                    let update = protocol::response(
                        Uuid::new_v4().as_bytes().to_vec(),
                        Payload::DeliveryUpdate(v1::DeliveryUpdate {
                            message_id: message_id.to_string(),
                            recipient_user_id: user_id.to_string(),
                            acknowledged_at_unix_ms: chrono::Utc::now().timestamp_millis(),
                        }),
                    );
                    state
                        .send_to_users(&[sender_id], Message::Binary(Bytes::from(update)))
                        .await;
                    protocol::response(
                        request_id,
                        Payload::AckResponse(v1::AckResponse { accepted: true }),
                    )
                }
                Ok(None) => protocol::response(
                    request_id,
                    Payload::AckResponse(v1::AckResponse { accepted: false }),
                ),
                Err(error) => {
                    error!(?error, "message acknowledgment failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "acknowledgment failed",
                        true,
                    )
                }
            }
        }
        Payload::CreateDirectConversation(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let peer_id = match Uuid::parse_str(&request.peer_user_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_USER_ID",
                        "peer_user_id must be a UUID",
                        false,
                    );
                }
            };
            match repository::create_direct_conversation(&state.db, user_id, peer_id).await {
                Ok(conversation_id) => protocol::response(
                    request_id,
                    Payload::ConversationResponse(v1::ConversationResponse {
                        conversation_id: conversation_id.to_string(),
                    }),
                ),
                Err(repository::ConversationError::InvalidPeer) => protocol::error_response(
                    request_id,
                    "INVALID_PEER",
                    "peer user does not exist",
                    false,
                ),
                Err(error) => {
                    error!(?error, "direct conversation creation failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "conversation could not be created",
                        true,
                    )
                }
            }
        }
        Payload::FindUserRequest(request) => {
            let Some(_) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            if request.username.trim().is_empty() || request.username.len() > 64 {
                return protocol::error_response(
                    request_id,
                    "INVALID_USERNAME",
                    "username is invalid",
                    false,
                );
            }
            match repository::find_user(&state.db, &request.username).await {
                Ok(Some((user_id, username))) => protocol::response(
                    request_id,
                    Payload::FindUserResponse(v1::FindUserResponse {
                        user_id: user_id.to_string(),
                        username,
                    }),
                ),
                Ok(None) => protocol::error_response(
                    request_id,
                    "USER_NOT_FOUND",
                    "user was not found",
                    false,
                ),
                Err(error) => {
                    error!(?error, "user lookup failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "user lookup unavailable",
                        true,
                    )
                }
            }
        }
        Payload::ListConversationsRequest(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let limit = i64::from(request.limit.clamp(1, 100));
            match repository::list_conversations(&state.db, user_id, limit).await {
                Ok(conversations) => protocol::response(
                    request_id,
                    Payload::ListConversationsResponse(v1::ListConversationsResponse {
                        conversations: conversations
                            .into_iter()
                            .map(|conversation| v1::ConversationSummary {
                                conversation_id: conversation.conversation_id.to_string(),
                                kind: conversation.kind,
                                member_user_ids: conversation
                                    .member_user_ids
                                    .into_iter()
                                    .map(|id| id.to_string())
                                    .collect(),
                                group_metadata_ciphertext: conversation
                                    .group_metadata_ciphertext
                                    .unwrap_or_default(),
                            })
                            .collect(),
                    }),
                ),
                Err(error) => {
                    error!(?error, "conversation listing failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "conversations unavailable",
                        true,
                    )
                }
            }
        }
        Payload::CreateGroup(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            if let Err(error) = obscura_messaging::validate_ciphertext(
                &request.metadata_ciphertext,
                state.config.max_proto_frame_bytes,
            ) {
                return protocol::error_response(
                    request_id,
                    "INVALID_CIPHERTEXT",
                    &error.to_string(),
                    false,
                );
            }
            match repository::create_group(&state.db, user_id, &request.metadata_ciphertext).await {
                Ok(group_id) => {
                    let event = protocol::response(
                        Uuid::new_v4().as_bytes().to_vec(),
                        Payload::GroupEvent(v1::GroupEvent {
                            group_id: group_id.to_string(),
                            event_type: v1::GroupEventType::GroupCreated as i32,
                            actor_user_id: user_id.to_string(),
                            affected_user_id: String::new(),
                            created_at_unix_ms: chrono::Utc::now().timestamp_millis(),
                            sequence_number: 1,
                            event_ciphertext: request.metadata_ciphertext.clone(),
                        }),
                    );
                    state
                        .send_to_users(&[user_id], Message::Binary(Bytes::from(event)))
                        .await;
                    protocol::response(
                        request_id,
                        Payload::GroupResponse(v1::GroupResponse {
                            group_id: group_id.to_string(),
                            accepted: true,
                        }),
                    )
                }
                Err(error) => {
                    error!(?error, "group creation failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "group could not be created",
                        true,
                    )
                }
            }
        }
        Payload::UpdateGroupMetadata(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let group_id = match Uuid::parse_str(&request.group_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_GROUP_ID",
                        "group_id must be a UUID",
                        false,
                    );
                }
            };
            if let Err(error) = obscura_messaging::validate_ciphertext(
                &request.metadata_ciphertext,
                state.config.max_proto_frame_bytes,
            ) {
                return protocol::error_response(
                    request_id,
                    "INVALID_CIPHERTEXT",
                    &error.to_string(),
                    false,
                );
            }
            if request.group_event_ciphertext.is_empty()
                || request.group_event_ciphertext.len() > state.config.max_proto_frame_bytes
            {
                return protocol::error_response(
                    request_id,
                    "INVALID_GROUP_EVENT",
                    "group event ciphertext is invalid",
                    false,
                );
            }
            match repository::update_group_metadata(
                &state.db,
                user_id,
                group_id,
                &request.metadata_ciphertext,
                &request.group_event_ciphertext,
            )
            .await
            {
                Ok(accepted) => {
                    if let Some(ref event_record) = accepted {
                        let recipients = repository::group_member_ids(&state.db, group_id)
                            .await
                            .unwrap_or_default();
                        let event = protocol::response(
                            Uuid::new_v4().as_bytes().to_vec(),
                            Payload::GroupEvent(v1::GroupEvent {
                                group_id: group_id.to_string(),
                                event_type: group_event_kind(&event_record.event_type),
                                actor_user_id: event_record
                                    .actor_user_id
                                    .map_or_else(String::new, |id| id.to_string()),
                                affected_user_id: event_record
                                    .affected_user_id
                                    .map_or_else(String::new, |id| id.to_string()),
                                created_at_unix_ms: event_record.created_at.timestamp_millis(),
                                sequence_number: event_record.sequence_number,
                                event_ciphertext: event_record
                                    .event_ciphertext
                                    .clone()
                                    .unwrap_or_default(),
                            }),
                        );
                        state
                            .send_to_users(&recipients, Message::Binary(Bytes::from(event)))
                            .await;
                    }
                    protocol::response(
                        request_id,
                        Payload::GroupResponse(v1::GroupResponse {
                            group_id: group_id.to_string(),
                            accepted: accepted.is_some(),
                        }),
                    )
                }
                Err(error) => {
                    error!(?error, "group metadata update failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "group metadata could not be updated",
                        true,
                    )
                }
            }
        }
        Payload::InviteGroupMember(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let group_id = match Uuid::parse_str(&request.group_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_GROUP_ID",
                        "group_id must be a UUID",
                        false,
                    );
                }
            };
            let invited_user_id = match Uuid::parse_str(&request.user_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_USER_ID",
                        "user_id must be a UUID",
                        false,
                    );
                }
            };
            if request.group_event_ciphertext.is_empty()
                || request.group_event_ciphertext.len() > state.config.max_proto_frame_bytes
            {
                return protocol::error_response(
                    request_id,
                    "INVALID_GROUP_EVENT",
                    "group event ciphertext is invalid",
                    false,
                );
            }
            match repository::invite_group_member(
                &state.db,
                user_id,
                group_id,
                invited_user_id,
                &request.role,
                &request.group_event_ciphertext,
            )
            .await
            {
                Ok(event_record) => {
                    if let Some(event_record) = &event_record {
                        let recipients = repository::group_member_ids(&state.db, group_id)
                            .await
                            .unwrap_or_default();
                        let mut recipients = recipients;
                        if !recipients.contains(&invited_user_id) {
                            recipients.push(invited_user_id);
                        }
                        let event = protocol::response(
                            Uuid::new_v4().as_bytes().to_vec(),
                            Payload::GroupEvent(v1::GroupEvent {
                                group_id: group_id.to_string(),
                                event_type: group_event_kind(&event_record.event_type),
                                actor_user_id: event_record
                                    .actor_user_id
                                    .map_or_else(String::new, |id| id.to_string()),
                                affected_user_id: event_record
                                    .affected_user_id
                                    .map_or_else(String::new, |id| id.to_string()),
                                created_at_unix_ms: event_record.created_at.timestamp_millis(),
                                sequence_number: event_record.sequence_number,
                                event_ciphertext: event_record
                                    .event_ciphertext
                                    .clone()
                                    .unwrap_or_default(),
                            }),
                        );
                        state
                            .send_to_users(&recipients, Message::Binary(Bytes::from(event)))
                            .await;
                    }
                    protocol::response(
                        request_id,
                        Payload::GroupResponse(v1::GroupResponse {
                            group_id: group_id.to_string(),
                            accepted: event_record.is_some(),
                        }),
                    )
                }
                Err(error) => {
                    error!(?error, "group invitation failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "group invitation failed",
                        true,
                    )
                }
            }
        }
        Payload::RemoveGroupMember(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let group_id = match Uuid::parse_str(&request.group_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_GROUP_ID",
                        "group_id must be a UUID",
                        false,
                    );
                }
            };
            let removed_user_id = match Uuid::parse_str(&request.user_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_USER_ID",
                        "user_id must be a UUID",
                        false,
                    );
                }
            };
            if request.group_event_ciphertext.is_empty()
                || request.group_event_ciphertext.len() > state.config.max_proto_frame_bytes
            {
                return protocol::error_response(
                    request_id,
                    "INVALID_GROUP_EVENT",
                    "group event ciphertext is invalid",
                    false,
                );
            }
            match repository::remove_group_member(
                &state.db,
                user_id,
                group_id,
                removed_user_id,
                &request.group_event_ciphertext,
            )
            .await
            {
                Ok(event_record) => {
                    if let Some(event_record) = &event_record {
                        let recipients = repository::group_member_ids(&state.db, group_id)
                            .await
                            .unwrap_or_default();
                        let mut recipients = recipients;
                        if !recipients.contains(&removed_user_id) {
                            recipients.push(removed_user_id);
                        }
                        let event = protocol::response(
                            Uuid::new_v4().as_bytes().to_vec(),
                            Payload::GroupEvent(v1::GroupEvent {
                                group_id: group_id.to_string(),
                                event_type: group_event_kind(&event_record.event_type),
                                actor_user_id: event_record
                                    .actor_user_id
                                    .map_or_else(String::new, |id| id.to_string()),
                                affected_user_id: event_record
                                    .affected_user_id
                                    .map_or_else(String::new, |id| id.to_string()),
                                created_at_unix_ms: event_record.created_at.timestamp_millis(),
                                sequence_number: event_record.sequence_number,
                                event_ciphertext: event_record
                                    .event_ciphertext
                                    .clone()
                                    .unwrap_or_default(),
                            }),
                        );
                        state
                            .send_to_users(&recipients, Message::Binary(Bytes::from(event)))
                            .await;
                    }
                    protocol::response(
                        request_id,
                        Payload::GroupResponse(v1::GroupResponse {
                            group_id: group_id.to_string(),
                            accepted: event_record.is_some(),
                        }),
                    )
                }
                Err(error) => {
                    error!(?error, "group member removal failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "group member removal failed",
                        true,
                    )
                }
            }
        }
        Payload::SyncGroupEventsRequest(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let group_id = match Uuid::parse_str(&request.group_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_GROUP_ID",
                        "group_id must be a UUID",
                        false,
                    );
                }
            };
            if request.after_sequence < 0 {
                return protocol::error_response(
                    request_id,
                    "INVALID_CURSOR",
                    "after_sequence cannot be negative",
                    false,
                );
            }
            let limit = i64::from(request.limit.clamp(1, 100));
            match repository::sync_group_events(
                &state.db,
                user_id,
                group_id,
                request.after_sequence,
                limit,
                state.config.max_proto_frame_bytes.saturating_sub(1024),
            )
            .await
            {
                Ok(Some(events)) => {
                    let next_sequence = events
                        .last()
                        .map_or(request.after_sequence, |event| event.sequence_number);
                    protocol::response(
                        request_id,
                        Payload::SyncGroupEventsResponse(v1::SyncGroupEventsResponse {
                            events: events
                                .into_iter()
                                .map(|event| v1::GroupEvent {
                                    group_id: event.group_id.to_string(),
                                    event_type: group_event_kind(&event.event_type),
                                    actor_user_id: event
                                        .actor_user_id
                                        .map_or_else(String::new, |id| id.to_string()),
                                    affected_user_id: event
                                        .affected_user_id
                                        .map_or_else(String::new, |id| id.to_string()),
                                    created_at_unix_ms: event.created_at.timestamp_millis(),
                                    sequence_number: event.sequence_number,
                                    event_ciphertext: event.event_ciphertext.unwrap_or_default(),
                                })
                                .collect(),
                            next_sequence,
                        }),
                    )
                }
                Ok(None) => {
                    protocol::error_response(request_id, "FORBIDDEN", "not a group member", false)
                }
                Err(error) => {
                    error!(?error, "group event synchronization failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "group events could not be synchronized",
                        true,
                    )
                }
            }
        }
        Payload::RegisterDevice(request) => {
            let Some(user_id) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            if request.name.trim().is_empty()
                || request.name.len() > 128
                || request.one_time_prekeys.len() > 1000
                || request.identity_public_key.is_empty()
                || request.identity_public_key.len() > 4096
                || request.identity_signature.is_empty()
                || request.identity_signature.len() > 4096
                || request.signed_prekey.is_empty()
                || request.signed_prekey.len() > 4096
                || request.signed_prekey_signature.is_empty()
                || request.signed_prekey_signature.len() > 4096
                || request
                    .one_time_prekeys
                    .iter()
                    .any(|key| key.is_empty() || key.len() > 4096)
                || request.identity_algorithm.is_empty()
                || request.identity_algorithm.len() > 64
            {
                return protocol::error_response(
                    request_id,
                    "INVALID_KEY_MATERIAL",
                    "public key material or device name is invalid",
                    false,
                );
            }
            match repository::register_device(
                &state.db,
                user_id,
                repository::DeviceRegistration {
                    name: &request.name,
                    identity_public_key: &request.identity_public_key,
                    identity_algorithm: &request.identity_algorithm,
                    identity_signature: &request.identity_signature,
                    signed_prekey: &request.signed_prekey,
                    signed_prekey_signature: &request.signed_prekey_signature,
                    one_time_prekeys: &request.one_time_prekeys,
                },
            )
            .await
            {
                Ok(device_id) => protocol::response(
                    request_id,
                    Payload::DeviceResponse(v1::DeviceResponse {
                        device_id: device_id.to_string(),
                        accepted: true,
                    }),
                ),
                Err(error) => {
                    error!(?error, "public device key registration failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "public keys could not be registered",
                        true,
                    )
                }
            }
        }
        Payload::PrekeyBundleRequest(request) => {
            let Some(_) = *user_id else {
                return protocol::error_response(
                    request_id,
                    "UNAUTHORIZED",
                    "authentication required",
                    false,
                );
            };
            let requested_user = match Uuid::parse_str(&request.user_id) {
                Ok(id) => id,
                Err(_) => {
                    return protocol::error_response(
                        request_id,
                        "INVALID_USER_ID",
                        "user_id must be a UUID",
                        false,
                    );
                }
            };
            let requested_device = if request.device_id.is_empty() {
                None
            } else {
                match Uuid::parse_str(&request.device_id) {
                    Ok(id) => Some(id),
                    Err(_) => {
                        return protocol::error_response(
                            request_id,
                            "INVALID_DEVICE_ID",
                            "device_id must be a UUID",
                            false,
                        );
                    }
                }
            };
            match repository::claim_prekey_bundle(&state.db, requested_user, requested_device).await
            {
                Ok(Some(bundle)) => protocol::response(
                    request_id,
                    Payload::PrekeyBundleResponse(v1::PrekeyBundleResponse {
                        user_id: bundle.user_id.to_string(),
                        device_id: bundle.device_id.to_string(),
                        identity_public_key: bundle.identity_public_key,
                        identity_algorithm: bundle.identity_algorithm,
                        identity_signature: bundle.identity_signature.unwrap_or_default(),
                        signed_prekey: bundle.signed_prekey,
                        signed_prekey_signature: bundle.signed_prekey_signature,
                        one_time_prekey_id: bundle
                            .one_time_prekey_id
                            .map_or_else(String::new, |id| id.to_string()),
                        one_time_prekey: bundle.one_time_prekey.unwrap_or_default(),
                    }),
                ),
                Ok(None) => protocol::error_response(
                    request_id,
                    "PREKEY_BUNDLE_UNAVAILABLE",
                    "no active device key bundle is available",
                    true,
                ),
                Err(error) => {
                    error!(?error, "public prekey bundle lookup failed");
                    protocol::error_response(
                        request_id,
                        "INTERNAL_ERROR",
                        "key bundle could not be retrieved",
                        true,
                    )
                }
            }
        }
        Payload::AuthResponse(_)
        | Payload::SendMessageResponse(_)
        | Payload::SyncResponse(_)
        | Payload::AckResponse(_)
        | Payload::MessageReceived(_)
        | Payload::ConversationResponse(_)
        | Payload::GroupResponse(_)
        | Payload::GroupEvent(_)
        | Payload::DeviceResponse(_)
        | Payload::PrekeyBundleResponse(_)
        | Payload::DeliveryUpdate(_)
        | Payload::SyncGroupEventsResponse(_)
        | Payload::FindUserResponse(_)
        | Payload::ListConversationsResponse(_)
        | Payload::ConversationHistoryResponse(_)
        | Payload::Error(_) => protocol::error_response(
            request_id,
            "INVALID_REQUEST",
            "response and error messages cannot be sent as requests",
            false,
        ),
    }
}

async fn authenticate_response(
    user_id: &mut Option<Uuid>,
    session_token: &mut Option<String>,
    id: Uuid,
    token: String,
    expires: chrono::DateTime<chrono::Utc>,
    request_id: Vec<u8>,
) -> Vec<u8> {
    *user_id = Some(id);
    *session_token = Some(token.clone());
    protocol::response(
        request_id,
        Payload::AuthResponse(v1::AuthResponse {
            user_id: id.to_string(),
            access_token: token,
            expires_at_unix: expires.timestamp(),
        }),
    )
}

fn validate_credentials(username: &str, password: &str) -> Result<(), &'static str> {
    if !(3..=64).contains(&username.chars().count()) {
        return Err("username must contain 3 to 64 characters");
    }
    if !(12..=256).contains(&password.chars().count()) {
        return Err("password must contain 12 to 256 characters");
    }
    Ok(())
}

fn to_proto_message(message: repository::StoredMessage) -> v1::EncryptedMessage {
    v1::EncryptedMessage {
        message_id: message.message_id.to_string(),
        conversation_id: message.conversation_id.to_string(),
        sender_id: message.sender_id.to_string(),
        ciphertext: message.ciphertext,
        created_at_unix_ms: message.created_at.timestamp_millis(),
        sequence_number: message.sequence_number,
    }
}

fn group_event_kind(event_type: &str) -> i32 {
    match event_type {
        "created" => v1::GroupEventType::GroupCreated as i32,
        "metadata_updated" => v1::GroupEventType::GroupMetadataUpdated as i32,
        "member_invited" => v1::GroupEventType::GroupMemberInvited as i32,
        "member_removed" => v1::GroupEventType::GroupMemberRemoved as i32,
        _ => v1::GroupEventType::Unspecified as i32,
    }
}

#[cfg(test)]
mod tests {
    use super::{group_event_kind, validate_credentials};

    #[test]
    fn credential_policy_rejects_short_and_overlong_inputs() {
        assert!(validate_credentials("ab", "long-enough-password").is_err());
        assert!(validate_credentials("alice", "short").is_err());
        assert!(validate_credentials("alice", "long-enough-password").is_ok());
    }

    #[test]
    fn group_event_names_map_to_stable_wire_enum_values() {
        use obscura_common::proto::v1::GroupEventType;
        assert_eq!(
            group_event_kind("created"),
            GroupEventType::GroupCreated as i32
        );
        assert_eq!(
            group_event_kind("member_removed"),
            GroupEventType::GroupMemberRemoved as i32
        );
        assert_eq!(
            group_event_kind("unknown"),
            GroupEventType::Unspecified as i32
        );
    }
}

#[cfg(test)]
mod database_integration_tests {
    use super::repository;
    use chrono::Utc;
    use sqlx::PgPool;
    use uuid::Uuid;

    async fn test_pool() -> PgPool {
        let url =
            std::env::var("DATABASE_URL").expect("DATABASE_URL is required for integration tests");
        let pool = obscura_database::connect(&url, 4).await.unwrap();
        obscura_database::migrate(&pool).await.unwrap();
        pool
    }

    async fn seed_user(pool: &PgPool, username: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, username_normalized, password_hash) VALUES ($1, $2, $3, 'test-hash')")
            .bind(id).bind(username).bind(username.to_lowercase()).execute(pool).await.unwrap();
        id
    }

    async fn clean_test_rows(pool: &PgPool) {
        sqlx::query("TRUNCATE audit_events, message_delivery, messages, group_events, group_members, groups, conversation_members, conversations, one_time_prekeys, signed_prekeys, identity_keys, user_sessions, devices, users CASCADE")
            .execute(pool).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL; run make integration-test"]
    async fn direct_message_relay_is_ciphertext_ordered_and_member_scoped() {
        let pool = test_pool().await;
        clean_test_rows(&pool).await;
        let alice = seed_user(&pool, &format!("alice-{}", Uuid::new_v4())).await;
        let bob = seed_user(&pool, &format!("bob-{}", Uuid::new_v4())).await;
        let outsider = seed_user(&pool, &format!("outsider-{}", Uuid::new_v4())).await;
        let conversation_id = repository::create_direct_conversation(&pool, alice, bob)
            .await
            .unwrap();

        let first = repository::insert_message(&pool, alice, conversation_id, b"ciphertext-1")
            .await
            .unwrap();
        let second = repository::insert_message(&pool, alice, conversation_id, b"ciphertext-2")
            .await
            .unwrap();
        assert_eq!(first.sequence_number + 1, second.sequence_number);

        let batch = repository::sync_messages(&pool, bob, 10, 65_000)
            .await
            .unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].ciphertext, b"ciphertext-1");
        assert_eq!(batch[1].ciphertext, b"ciphertext-2");
        assert_eq!(
            repository::sync_messages(&pool, bob, 10, 65_000)
                .await
                .unwrap()
                .len(),
            0
        );
        sqlx::query("UPDATE message_delivery SET delivery_claimed_at = now() - interval '61 seconds' WHERE recipient_id = $1 AND delivered_at IS NULL")
            .bind(bob).execute(&pool).await.unwrap();
        assert_eq!(
            repository::sync_messages(&pool, bob, 10, 65_000)
                .await
                .unwrap()
                .len(),
            2
        );

        assert!(
            repository::conversation_history(&pool, outsider, conversation_id, 0, 100, 65_000)
                .await
                .unwrap()
                .is_none()
        );
        let sender = repository::acknowledge(&pool, bob, first.message_id)
            .await
            .unwrap();
        assert_eq!(sender, Some(alice));
        let delivery = sqlx::query_as::<_, (Option<chrono::DateTime<Utc>>, Option<chrono::DateTime<Utc>>)>(
            "SELECT delivered_at, read_at FROM message_delivery WHERE message_id = $1 AND recipient_id = $2",
        ).bind(first.message_id).bind(bob).fetch_one(&pool).await.unwrap();
        assert!(delivery.0.is_some());
        assert!(
            delivery.1.is_some(),
            "acknowledgment records the read receipt"
        );
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL; run make integration-test"]
    async fn removed_group_member_gets_only_their_removal_event() {
        let pool = test_pool().await;
        clean_test_rows(&pool).await;
        let owner = seed_user(&pool, &format!("owner-{}", Uuid::new_v4())).await;
        let member = seed_user(&pool, &format!("member-{}", Uuid::new_v4())).await;
        let group = repository::create_group(&pool, owner, b"encrypted group metadata")
            .await
            .unwrap();
        let invite = repository::invite_group_member(
            &pool,
            owner,
            group,
            member,
            "member",
            b"encrypted join event",
        )
        .await
        .unwrap();
        assert!(invite.is_some());
        let removal = repository::remove_group_member(
            &pool,
            owner,
            group,
            member,
            b"encrypted removal event",
        )
        .await
        .unwrap();
        assert!(removal.is_some());
        let events = repository::sync_group_events(&pool, member, group, 0, 100, 65_000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "member_removed");
        assert_eq!(
            events[0].event_ciphertext.as_deref(),
            Some(&b"encrypted removal event"[..])
        );
        assert!(
            repository::sync_group_events(&pool, owner, group, 0, 100, 65_000)
                .await
                .unwrap()
                .is_some()
        );
    }
}
