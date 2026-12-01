use std::{env, num::ParseIntError};

use thiserror::Error;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: String,
    pub database_url: String,
    pub database_max_connections: u32,
    pub session_ttl_hours: i64,
    pub max_proto_frame_bytes: usize,
    pub login_attempts_per_minute: u32,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing environment variable {0}")]
    Missing(&'static str),
    #[error("invalid value for {name}: {source}")]
    Invalid {
        name: &'static str,
        source: ParseIntError,
    },
    #[error("configuration values must use positive limits and a frame size of at least 64 bytes")]
    InvalidValue,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let config = Self {
            bind_addr: env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into()),
            database_url: env::var("DATABASE_URL")
                .map_err(|_| ConfigError::Missing("DATABASE_URL"))?,
            database_max_connections: parse("DATABASE_MAX_CONNECTIONS", 20)?,
            session_ttl_hours: parse("SESSION_TTL_HOURS", 720)?,
            max_proto_frame_bytes: parse("MAX_PROTO_FRAME_BYTES", 65_536)?,
            login_attempts_per_minute: parse("LOGIN_ATTEMPTS_PER_MINUTE", 10)?,
        };
        if config.database_max_connections == 0
            || config.session_ttl_hours <= 0
            || config.max_proto_frame_bytes < 64
            || config.login_attempts_per_minute == 0
        {
            return Err(ConfigError::InvalidValue);
        }
        Ok(config)
    }
}

fn parse<T>(name: &'static str, default: T) -> Result<T, ConfigError>
where
    T: std::str::FromStr<Err = ParseIntError>,
{
    env::var(name)
        .map(|value| {
            value
                .parse()
                .map_err(|source| ConfigError::Invalid { name, source })
        })
        .unwrap_or(Ok(default))
}
