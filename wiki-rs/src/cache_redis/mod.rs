#![forbid(unsafe_code)]

pub mod invalidation;
pub mod jobs;
pub mod keys;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::time::timeout;
use tracing::warn;

use keys::RedisKey;

const REDIS_OP_TIMEOUT: Duration = Duration::from_millis(250);

/// Non-authoritative Redis cache/session/queue adapter.
/// Any read failure degrades gracefully to `None` so PostgreSQL serves the request without 500s.
#[derive(Clone)]
pub struct RedisCache {
    manager: Option<ConnectionManager>,
    available: Arc<AtomicBool>,
}

impl RedisCache {
    pub async fn connect(redis_url: &str) -> Self {
        let Ok(client) = redis::Client::open(redis_url) else {
            warn!("Invalid REDIS_URL format; operating without Redis cache");
            return Self::disconnected();
        };

        let result = timeout(Duration::from_secs(2), ConnectionManager::new(client)).await;
        match result {
            Ok(Ok(manager)) => Self {
                manager: Some(manager),
                available: Arc::new(AtomicBool::new(true)),
            },
            _ => Self::disconnected(),
        }
    }

    pub fn disconnected() -> Self {
        Self {
            manager: None,
            available: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_available(&self) -> bool {
        self.available.load(Ordering::Relaxed)
    }

    pub async fn get_json<T: DeserializeOwned>(&self, key: &RedisKey) -> Option<T> {
        let mut conn = self.manager.clone()?;
        let res: Result<Result<Option<String>, redis::RedisError>, _> =
            timeout(REDIS_OP_TIMEOUT, conn.get(key.as_str())).await;

        match res {
            Ok(Ok(Some(raw))) => {
                self.available.store(true, Ordering::Relaxed);
                serde_json::from_str(&raw).ok()
            }
            Ok(Ok(None)) => {
                self.available.store(true, Ordering::Relaxed);
                None
            }
            _ => {
                self.available.store(false, Ordering::Relaxed);
                None
            }
        }
    }

    pub async fn set_json<T: Serialize>(
        &self,
        key: &RedisKey,
        value: &T,
        ttl_seconds: u64,
    ) -> Result<(), ()> {
        let mut conn = self.manager.clone().ok_or(())?;
        let payload = serde_json::to_string(value).map_err(|_| ())?;
        let res = timeout(
            REDIS_OP_TIMEOUT,
            conn.set_ex::<_, _, ()>(key.as_str(), payload, ttl_seconds),
        )
        .await;

        match res {
            Ok(Ok(())) => {
                self.available.store(true, Ordering::Relaxed);
                Ok(())
            }
            _ => {
                self.available.store(false, Ordering::Relaxed);
                Err(())
            }
        }
    }

    pub async fn del(&self, keys: &[RedisKey]) {
        let Some(mut conn) = self.manager.clone() else {
            return;
        };
        if keys.is_empty() {
            return;
        }
        let raw_keys: Vec<&str> = keys.iter().map(RedisKey::as_str).collect();
        let res = timeout(REDIS_OP_TIMEOUT, conn.del::<_, usize>(raw_keys)).await;
        match res {
            Ok(Ok(_)) => self.available.store(true, Ordering::Relaxed),
            _ => self.available.store(false, Ordering::Relaxed),
        }
    }

    pub async fn incr_with_ttl(&self, key: &RedisKey, ttl_seconds: i64) -> Option<u64> {
        let mut conn = self.manager.clone()?;
        let mut pipe = redis::pipe();
        pipe.incr(key.as_str(), 1u64)
            .expire(key.as_str(), ttl_seconds);
        let res: Result<Result<(u64, i64), redis::RedisError>, _> =
            timeout(REDIS_OP_TIMEOUT, pipe.query_async(&mut conn)).await;
        match res {
            Ok(Ok((count, _))) => {
                self.available.store(true, Ordering::Relaxed);
                Some(count)
            }
            _ => {
                self.available.store(false, Ordering::Relaxed);
                None
            }
        }
    }

    pub async fn push_job(&self, key: &RedisKey, payload: &str) {
        let Some(mut conn) = self.manager.clone() else {
            return;
        };
        let _ = timeout(
            REDIS_OP_TIMEOUT,
            conn.rpush::<_, _, ()>(key.as_str(), payload),
        )
        .await;
    }

    pub async fn pop_job(&self, key: &RedisKey) -> Option<String> {
        let mut conn = self.manager.clone()?;
        let res: Result<Result<Option<String>, redis::RedisError>, _> =
            timeout(REDIS_OP_TIMEOUT, conn.lpop(key.as_str(), None)).await;
        match res {
            Ok(Ok(val)) => {
                self.available.store(true, Ordering::Relaxed);
                val
            }
            _ => {
                self.available.store(false, Ordering::Relaxed);
                None
            }
        }
    }
}
