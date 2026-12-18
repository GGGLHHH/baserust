//! 缓存存储的**进程内存**实现:没配 `REDIS_URL` 时用(开发、测试、单实例)。多个实例各存一份,改了数据只删得掉自己这份。

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use super::app_error::AppError;
use super::cache::{CacheKey, CacheStore};

/// 最多存多少个键。满了先清过期的,还是满就整个清空 —— 缓存丢了能重新取,不值得为它做淘汰算法。
const MAX_ENTRIES: usize = 10_000;

struct Entry {
    value: Vec<u8>,
    expires_at: Instant,
}

/// 进程内存里的缓存。
#[derive(Default)]
pub struct InMemoryCacheStore {
    entries: Mutex<HashMap<String, Entry>>,
}

impl InMemoryCacheStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 锁中毒(只可能来自临界区里的 panic)→ 当作存储不可用,调用方去源头取。
    fn lock(&self) -> Result<MutexGuard<'_, HashMap<String, Entry>>, AppError> {
        self.entries.lock().map_err(|_| AppError::Unavailable)
    }
}

#[async_trait]
impl CacheStore for InMemoryCacheStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        let now = Instant::now();
        Ok(self
            .lock()?
            .get(key)
            .filter(|entry| now < entry.expires_at)
            .map(|entry| entry.value.clone()))
    }

    async fn set(&self, key: &str, value: &[u8], ttl: Duration) -> Result<(), AppError> {
        let now = Instant::now();
        let mut entries = self.lock()?;
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(key) {
            entries.retain(|_, entry| now < entry.expires_at);
            if entries.len() >= MAX_ENTRIES {
                entries.clear();
            }
        }
        entries.insert(
            key.to_owned(),
            Entry {
                value: value.to_vec(),
                expires_at: now + ttl,
            },
        );
        Ok(())
    }

    async fn delete(&self, keys: &[CacheKey]) -> Result<(), AppError> {
        let mut entries = self.lock()?;
        for key in keys {
            entries.remove(key.as_str());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tokio::time;

    use super::*;

    #[tokio::test]
    async fn stays_bounded_when_full_of_live_entries() {
        let store = InMemoryCacheStore::new();
        let ttl = Duration::from_secs(60);
        for index in 0..=MAX_ENTRIES {
            store.set(&format!("k{index}"), b"v", ttl).await.unwrap();
        }
        assert!(store.lock().unwrap().len() <= MAX_ENTRIES);
        let last = store.get(&format!("k{MAX_ENTRIES}")).await.unwrap();
        assert_eq!(last, Some(b"v".to_vec()), "刚写的那个还在");
    }

    #[tokio::test(start_paused = true)]
    async fn expired_entries_make_room_before_live_ones_are_dropped() {
        let store = InMemoryCacheStore::new();
        for index in 0..MAX_ENTRIES - 1 {
            store
                .set(&format!("old{index}"), b"v", Duration::from_secs(1))
                .await
                .unwrap();
        }
        store
            .set("live", b"v", Duration::from_secs(60))
            .await
            .unwrap();
        time::advance(Duration::from_secs(1)).await;
        store
            .set("new", b"v", Duration::from_secs(60))
            .await
            .unwrap();
        assert!(store.get("live").await.unwrap().is_some());
        assert_eq!(store.lock().unwrap().len(), 2);
    }
}
