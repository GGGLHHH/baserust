//! 缓存存储([`CacheStore`])的 **Redis 实现**:多个实例共用一份,改了数据在哪个实例删都管用。

use std::time::Duration;

use async_trait::async_trait;

use crate::infra::redis_client::RedisClient;
use crate::kernel::app_error::AppError;
use crate::kernel::cache::{CacheKey, CacheStore};

/// Redis 里的缓存(键 = `<前缀>:cache:<CacheKey>`)。
pub struct RedisCacheStore {
    client: RedisClient,
}

impl RedisCacheStore {
    #[must_use]
    pub fn new(client: RedisClient) -> Self {
        Self { client }
    }

    fn key(&self, key: &str) -> String {
        self.client.key(&format!("cache:{key}"))
    }
}

#[async_trait]
impl CacheStore for RedisCacheStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        self.client
            .query(redis::cmd("GET").arg(self.key(key)))
            .await
    }

    async fn set(&self, key: &str, value: &[u8], ttl: Duration) -> Result<(), AppError> {
        // 有效期至少 1 毫秒:Redis 不收 0。
        let ttl = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
        let mut command = redis::cmd("SET");
        command.arg(self.key(key)).arg(value).arg("PX").arg(ttl);
        self.client.query(&command).await
    }

    async fn delete(&self, keys: &[CacheKey]) -> Result<(), AppError> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut command = redis::cmd("UNLINK");
        for key in keys {
            command.arg(self.key(key.as_str()));
        }
        self.client.query(&command).await
    }
}
