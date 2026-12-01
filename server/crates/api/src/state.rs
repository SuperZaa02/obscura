use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use axum::extract::ws::Message;
use sqlx::PgPool;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::Config;

pub type ConnectionSender = tokio::sync::mpsc::Sender<Message>;
pub type ConnectionRegistry = Arc<Mutex<HashMap<Uuid, HashMap<Uuid, ConnectionSender>>>>;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub connections: ConnectionRegistry,
    pub login_attempts: Arc<Mutex<HashMap<String, AttemptWindow>>>,
    pub global_login_window: Arc<Mutex<AttemptWindow>>,
    pub metrics: Arc<Metrics>,
    pub shutdown: CancellationToken,
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub active_connections: AtomicU64,
    pub frames_rejected: AtomicU64,
    pub messages_relayed: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct AttemptWindow {
    pub started_at: Instant,
    pub attempts: u32,
}

impl AppState {
    pub fn new(config: Config, db: PgPool) -> Self {
        Self {
            config: Arc::new(config),
            db,
            connections: Arc::new(Mutex::new(HashMap::new())),
            login_attempts: Arc::new(Mutex::new(HashMap::new())),
            global_login_window: Arc::new(Mutex::new(AttemptWindow {
                started_at: Instant::now(),
                attempts: 0,
            })),
            metrics: Arc::new(Metrics::default()),
            shutdown: CancellationToken::new(),
        }
    }

    pub async fn allow_login_attempt(&self, key: &str) -> bool {
        {
            let mut global = self.global_login_window.lock().await;
            let now = Instant::now();
            if now.duration_since(global.started_at).as_secs() >= 60 {
                global.started_at = now;
                global.attempts = 0;
            }
            if global.attempts >= self.config.login_attempts_per_minute.saturating_mul(100) {
                return false;
            }
            global.attempts += 1;
        }
        let mut attempts = self.login_attempts.lock().await;
        let now = Instant::now();
        attempts.retain(|_, window| now.duration_since(window.started_at).as_secs() < 60);
        if !attempts.contains_key(key) && attempts.len() >= 10_000 {
            return false;
        }
        let entry = attempts.entry(key.to_owned()).or_insert(AttemptWindow {
            started_at: now,
            attempts: 0,
        });
        if now.duration_since(entry.started_at).as_secs() >= 60 {
            entry.started_at = now;
            entry.attempts = 0;
        }
        if entry.attempts >= self.config.login_attempts_per_minute {
            return false;
        }
        entry.attempts += 1;
        true
    }

    pub async fn register_connection(
        &self,
        user_id: Uuid,
        connection_id: Uuid,
        sender: ConnectionSender,
    ) {
        self.connections
            .lock()
            .await
            .entry(user_id)
            .or_default()
            .insert(connection_id, sender);
    }

    pub async fn remove_connection(&self, user_id: Uuid, connection_id: Uuid) {
        let mut connections = self.connections.lock().await;
        if let Some(user_connections) = connections.get_mut(&user_id) {
            user_connections.remove(&connection_id);
            if user_connections.is_empty() {
                connections.remove(&user_id);
            }
        }
    }

    pub async fn send_to_users(&self, user_ids: &[Uuid], message: Message) {
        let senders = {
            let connections = self.connections.lock().await;
            user_ids
                .iter()
                .filter_map(|user_id| connections.get(user_id))
                .flat_map(|connections| connections.values().cloned())
                .collect::<Vec<_>>()
        };
        for sender in senders {
            // Bounded channels apply backpressure by load shedding rather than blocking the
            // entire fanout on a slow client. Unacked records remain available through sync.
            if sender.try_send(message.clone()).is_err() {
                tracing::debug!("online delivery deferred to synchronization");
            }
        }
    }

    pub fn connection_opened(&self) {
        self.metrics
            .active_connections
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn connection_closed(&self) {
        self.metrics
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
    pub fn frame_rejected(&self) {
        self.metrics.frames_rejected.fetch_add(1, Ordering::Relaxed);
    }
    pub fn message_relayed(&self) {
        self.metrics
            .messages_relayed
            .fetch_add(1, Ordering::Relaxed);
    }
}
