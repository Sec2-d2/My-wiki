#![forbid(unsafe_code)]

use crate::cache_redis::{keys::RedisKey, RedisCache};
use crate::domain::types::{PageId, Slug};

/// Single centralized cache invalidation point for every mutation touching pages,
/// hierarchy, tags, or links. Never call `redis.del` ad-hoc from HTTP handlers.
#[derive(Clone)]
pub struct CacheInvalidator {
    redis: RedisCache,
}

impl CacheInvalidator {
    pub fn new(redis: RedisCache) -> Self {
        Self { redis }
    }

    /// Invalidates page cache, optional previous slug (on rename), navigation tree,
    /// recent list, popular list, and enqueues link reindexing.
    pub async fn on_page_changed(&self, page_id: PageId, slug: &Slug, previous_slug: Option<&Slug>) {
        let mut keys = vec![
            RedisKey::page(slug),
            RedisKey::tree(),
            RedisKey::recent_pages(),
            RedisKey::popular_pages(),
        ];
        if let Some(prev) = previous_slug {
            if prev != slug {
                keys.push(RedisKey::page(prev));
            }
        }
        self.redis.del(&keys).await;
        self.redis
            .push_job(&RedisKey::reindex_queue(), &page_id.0.to_string())
            .await;
    }

    pub async fn on_page_deleted(&self, slug: &Slug) {
        let keys = vec![
            RedisKey::page(slug),
            RedisKey::tree(),
            RedisKey::recent_pages(),
            RedisKey::popular_pages(),
        ];
        self.redis.del(&keys).await;
    }
}
