#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::cache_redis::{keys::RedisKey, RedisCache};
use crate::error::AppError;

#[derive(Debug, Clone, Copy)]
pub enum RateBucket {
    Login,
    Mutation,
    Read,
}

/// Fixed-window rate limiter backed by Redis counters (`wiki:v1:rl:<bucket>:<hash>:<window>`).
/// On Redis outage:
/// - `Read` degrades gracefully (fail-open) so articles stay readable.
/// - `Login` and `Mutation` fall back to a bounded in-memory limiter (no brute-force bypass).
#[derive(Clone)]
pub struct RateLimiter {
    redis: RedisCache,
    login_limit: u64,
    mutation_limit: u64,
    read_limit: u64,
    fallback: Arc<Mutex<HashMap<String, (u64, Instant)>>>,
}

impl RateLimiter {
    pub fn new(redis: RedisCache, login_limit: u64, mutation_limit: u64, read_limit: u64) -> Self {
        Self {
            redis,
            login_limit,
            mutation_limit,
            read_limit,
            fallback: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn check(&self, bucket: RateBucket, client_key: &str) -> Result<(), AppError> {
        let (bucket_name, limit) = match bucket {
            RateBucket::Login => ("login", self.login_limit),
            RateBucket::Mutation => ("mutation", self.mutation_limit),
            RateBucket::Read => ("read", self.read_limit),
        };

        let key_hash = hash_subject(client_key);
        let window_minute = chrono::Utc::now().timestamp() / 60;
        let redis_key = RedisKey::rate_limit(bucket_name, &key_hash, window_minute);

        if let Some(count) = self.redis.incr_with_ttl(&redis_key, 120).await {
            if count > limit {
                return Err(AppError::RateLimited);
            }
            return Ok(());
        }

        // Redis is unreachable: fail-open for reads, in-memory fallback for login/mutations
        if matches!(bucket, RateBucket::Read) {
            return Ok(());
        }

        let map_key = format!("{bucket_name}:{key_hash}");
        let mut guard = self.fallback.lock().await;
        let now = Instant::now();
        if guard.len() > 10_000 {
            guard.retain(|_, (_, exp)| *exp > now);
        }

        let entry = guard
            .entry(map_key)
            .or_insert((0, now + Duration::from_secs(60)));
        if entry.1 <= now {
            *entry = (0, now + Duration::from_secs(60));
        }
        entry.0 = entry.0.saturating_add(1);
        if entry.0 > limit {
            return Err(AppError::RateLimited);
        }
        Ok(())
    }
}

fn hash_subject(subject: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(subject.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..12])
}
