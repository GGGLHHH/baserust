use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::{task, time};
use uuid::Uuid;

use super::*;
use crate::kernel::in_memory_cache_store::InMemoryCacheStore;
use crate::kernel::tenant_id::DEFAULT_TENANT_ID;

const TTL: Duration = Duration::from_secs(30);

fn key(id: &str) -> CacheKey {
    CacheKey::new_with_tenant("test-v1", DEFAULT_TENANT_ID, id)
}

/// 每次都报错的存储(= Redis 挂了)。
struct BrokenStore;

#[async_trait]
impl CacheStore for BrokenStore {
    async fn get(&self, _key: &str) -> Result<Option<Vec<u8>>, AppError> {
        Err(AppError::Unavailable)
    }
    async fn set(&self, _key: &str, _value: &[u8], _ttl: Duration) -> Result<(), AppError> {
        Err(AppError::Unavailable)
    }
    async fn delete(&self, _keys: &[CacheKey]) -> Result<(), AppError> {
        Err(AppError::Unavailable)
    }
}

/// 数着被调用几次的源头。
#[derive(Default)]
struct Source {
    calls: AtomicUsize,
}

impl Source {
    async fn load(&self, value: &str) -> Result<String, AppError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        time::sleep(Duration::from_millis(20)).await;
        Ok(value.to_owned())
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn memory() -> Cache {
    Cache::new(Arc::new(InMemoryCacheStore::new()))
}

#[tokio::test(start_paused = true)]
async fn loads_once_until_it_expires() {
    let (cache, source) = (memory(), Source::default());
    for _ in 0..3 {
        let value = cache.get_or_load(&key("a"), TTL, source.load("x")).await;
        assert_eq!(value.unwrap(), "x");
    }
    assert_eq!(source.calls(), 1);
    time::advance(TTL).await;
    cache
        .get_or_load(&key("a"), TTL, source.load("x"))
        .await
        .unwrap();
    assert_eq!(source.calls(), 2, "过期后重新取");
}

#[tokio::test]
async fn invalidate_forces_a_reload() {
    let (cache, source) = (memory(), Source::default());
    cache
        .get_or_load(&key("a"), TTL, source.load("old"))
        .await
        .unwrap();
    cache
        .get_or_load(&key("b"), TTL, source.load("b"))
        .await
        .unwrap();
    cache.invalidate(&[key("a")]).await;
    let value = cache.get_or_load(&key("a"), TTL, source.load("new")).await;
    assert_eq!(value.unwrap(), "new");
    cache
        .get_or_load(&key("b"), TTL, source.load("b"))
        .await
        .unwrap();
    assert_eq!(source.calls(), 3, "别的键不受影响");
}

#[tokio::test]
async fn concurrent_misses_load_once() {
    let (cache, source) = (memory(), Arc::new(Source::default()));
    let requests: Vec<_> = (0..20)
        .map(|_| {
            let (cache, source) = (cache.clone(), source.clone());
            task::spawn(async move { cache.get_or_load(&key("hot"), TTL, source.load("x")).await })
        })
        .collect();
    for request in requests {
        assert_eq!(request.await.unwrap().unwrap(), "x");
    }
    assert_eq!(source.calls(), 1);
}

/// 存储挂了:照常去源头取,而且不排队 —— 20 个并发请求的总时间约等于一个的时间。
#[tokio::test(start_paused = true)]
async fn broken_store_falls_back_to_the_source_without_queueing() {
    let cache = Cache::new(Arc::new(BrokenStore));
    let source = Arc::new(Source::default());
    let started = time::Instant::now();
    let requests: Vec<_> = (0..20)
        .map(|_| {
            let (cache, source) = (cache.clone(), source.clone());
            task::spawn(async move { cache.get_or_load(&key("hot"), TTL, source.load("x")).await })
        })
        .collect();
    for request in requests {
        assert_eq!(request.await.unwrap().unwrap(), "x");
    }
    assert_eq!(source.calls(), 20);
    assert!(started.elapsed() < Duration::from_millis(40));
    cache.invalidate(&[key("hot")]).await; // 不 panic、不报错
}

#[tokio::test]
async fn load_errors_are_returned_and_not_cached() {
    let cache = memory();
    let failed: Result<String, AppError> = cache
        .get_or_load(&key("a"), TTL, async { Err(AppError::NotFound) })
        .await;
    assert!(matches!(failed, Err(AppError::NotFound)));
    let value = cache
        .get_or_load(&key("a"), TTL, async { Ok("x".to_owned()) })
        .await;
    assert_eq!(value.unwrap(), "x");
}

#[tokio::test]
async fn absence_is_cached_too() {
    let cache = memory();
    let missing: Option<String> = cache
        .get_or_load(&key("a"), TTL, async { Ok(None) })
        .await
        .unwrap();
    assert_eq!(missing, None);
    let again: Option<String> = cache
        .get_or_load(&key("a"), TTL, async {
            panic!("已经知道没有,不该再取")
        })
        .await
        .unwrap();
    assert_eq!(again, None);
}

/// 存着的内容结构不对(比如旧版本写的)→ 当没有,重新取并覆盖。
#[tokio::test]
async fn undecodable_content_is_reloaded() {
    let store = Arc::new(InMemoryCacheStore::new());
    store
        .set(key("a").as_str(), b"{not json", TTL)
        .await
        .unwrap();
    let cache = Cache::new(store.clone());
    let value = cache
        .get_or_load(&key("a"), TTL, async { Ok("x".to_owned()) })
        .await;
    assert_eq!(value.unwrap(), "x");
    assert_eq!(
        store.get(key("a").as_str()).await.unwrap(),
        Some(b"\"x\"".to_vec())
    );
}

#[test]
fn keys_separate_tenants_and_global_data() {
    let other: TenantId = TenantId::try_new(Uuid::from_u128(2)).unwrap();
    let mine = CacheKey::new_with_tenant("drama-v1", DEFAULT_TENANT_ID, "7");
    assert_ne!(mine, CacheKey::new_with_tenant("drama-v1", other, "7"));
    assert_ne!(mine, CacheKey::new_global("drama-v1", "7"));
    assert_eq!(
        CacheKey::new_global("site-host-v1", "a.com").as_str(),
        "site-host-v1:global:a.com"
    );
}
