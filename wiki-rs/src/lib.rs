#![forbid(unsafe_code)]

//! Oplot Wiki library crate composing domain, security, auth, PostgreSQL, Redis, and HTTP API layers.

pub mod api;
pub mod auth;
pub mod cache_redis;
pub mod config;
pub mod domain;
pub mod error;
pub mod security;
pub mod storage_pg;

use std::sync::Arc;

use cache_redis::{invalidation::CacheInvalidator, RedisCache};
use config::AppConfig;
use security::rate_limit::RateLimiter;
use storage_pg::PgStorage;

/// Shared immutable application state injected into Axum handlers.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub pg: PgStorage,
    pub redis: RedisCache,
    pub invalidator: CacheInvalidator,
    pub rate_limiter: RateLimiter,
}

impl AppState {
    pub fn new(config: AppConfig, pg: PgStorage, redis: RedisCache) -> Self {
        let invalidator = CacheInvalidator::new(redis.clone());
        let rate_limiter = RateLimiter::new(
            redis.clone(),
            config.rate_limit_login_per_min,
            config.rate_limit_mutation_per_min,
            config.rate_limit_read_per_min,
        );
        Self {
            config: Arc::new(config),
            pg,
            redis,
            invalidator,
            rate_limiter,
        }
    }
}
