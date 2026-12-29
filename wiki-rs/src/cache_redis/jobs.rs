#![forbid(unsafe_code)]

use std::time::Duration;

use tokio::time::sleep;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::cache_redis::{keys::RedisKey, RedisCache};
use crate::domain::types::PageId;
use crate::storage_pg::PgStorage;

/// Background worker draining `wiki:v1:jobs:reindex` to resolve `target_page_id`
/// for wiki-links inside PostgreSQL. Safe if Redis drops jobs: links are already persisted
/// atomically during page writes and reconciled periodically.
pub struct ReindexWorker;

impl ReindexWorker {
    pub async fn run(pg: PgStorage, redis: RedisCache) {
        let queue_key = RedisKey::reindex_queue();
        loop {
            match redis.pop_job(&queue_key).await {
                Some(raw_id) => {
                    if let Ok(uuid) = Uuid::parse_str(raw_id.trim()) {
                        if let Err(err) = pg.reconcile_backlinks_for(PageId(uuid)).await {
                            warn!(error = %err, page_id = %uuid, "Backlink reconciliation failed");
                        } else {
                            debug!(page_id = %uuid, "Reconciled backlinks");
                        }
                    }
                }
                None => {
                    sleep(Duration::from_millis(750)).await;
                }
            }
        }
    }
}
