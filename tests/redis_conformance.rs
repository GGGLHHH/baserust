//! 打真 Redis 的测试:缓存存储、按 IP 限流、断线后的行为。`just test-redis`(先 `just up` 起 redis)。
//! 短信验证码的 Redis 实现在 `phone_code_store_conformance`。
#![cfg(feature = "redis-conformance")]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use std::{env, slice};

use baserust::infra::redis_cache_store::RedisCacheStore;
use baserust::infra::redis_client::RedisClient;
use baserust::infra::request_limiter::{
    RequestDecision, RequestLimiter, RequestQuota, SharedQuota,
};
use baserust::kernel::app_error::AppError;
use baserust::kernel::cache::{Cache, CacheKey, CacheStore};
use baserust::kernel::tenant_id::DEFAULT_TENANT_ID;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::{io, task, time};
use uuid::Uuid;

fn redis_url() -> String {
    env::var("REDIS_URL").unwrap_or_else(|_| "redis://localhost:2225/0".to_owned())
}

/// 每个客户端一个独立的前缀:测试之间、重复运行之间互不影响。
pub fn client() -> RedisClient {
    RedisClient::try_new(&redis_url(), &format!("test-{}", Uuid::new_v4())).unwrap()
}

#[tokio::test]
async fn cache_store_round_trips_expires_and_deletes() {
    let store = RedisCacheStore::new(client());
    let (first, second) = (
        CacheKey::new_with_tenant("t-v1", DEFAULT_TENANT_ID, "a"),
        CacheKey::new_global("t-v1", "b"),
    );
    let ttl = Duration::from_secs(30);
    assert_eq!(store.get(first.as_str()).await.unwrap(), None);
    // 任意字节都原样回来(不是只能存文本)
    let bytes = [0_u8, 159, 146, 150, b'\r', b'\n'];
    store.set(first.as_str(), &bytes, ttl).await.unwrap();
    assert_eq!(
        store.get(first.as_str()).await.unwrap(),
        Some(bytes.to_vec())
    );
    store.set(first.as_str(), b"new", ttl).await.unwrap();
    assert_eq!(
        store.get(first.as_str()).await.unwrap(),
        Some(b"new".to_vec())
    );

    store
        .set(second.as_str(), b"x", Duration::from_millis(100))
        .await
        .unwrap();
    time::sleep(Duration::from_millis(200)).await;
    assert_eq!(store.get(second.as_str()).await.unwrap(), None, "过期");

    store.set(second.as_str(), b"x", ttl).await.unwrap();
    store
        .delete(&[first.clone(), second.clone()])
        .await
        .unwrap();
    assert_eq!(store.get(first.as_str()).await.unwrap(), None);
    assert_eq!(store.get(second.as_str()).await.unwrap(), None);
    store.delete(&[first]).await.unwrap(); // 不存在的跳过
    store.delete(&[]).await.unwrap();
}

/// 两个实例(两条连接、同一个前缀)共用一份缓存:一个删了,另一个马上重新取。
#[tokio::test]
async fn instances_share_the_cache() {
    let prefix = format!("test-{}", Uuid::new_v4());
    let instance = || {
        let client = RedisClient::try_new(&redis_url(), &prefix).unwrap();
        Cache::new(Arc::new(RedisCacheStore::new(client)))
    };
    let (first, second) = (instance(), instance());
    let key = CacheKey::new_global("t-v1", "shared");
    let ttl = Duration::from_secs(30);
    let loaded = first.get_or_load(&key, ttl, async { Ok(1) }).await.unwrap();
    assert_eq!(loaded, 1);
    let hit: i32 = second
        .get_or_load(&key, ttl, async {
            panic!("应该命中第一个实例存的")
        })
        .await
        .unwrap();
    assert_eq!(hit, 1);
    first.invalidate(slice::from_ref(&key)).await;
    let reloaded = second
        .get_or_load(&key, ttl, async { Ok(2) })
        .await
        .unwrap();
    assert_eq!(reloaded, 2);
}

fn limiter(client: &RedisClient, scope: &'static str) -> RequestLimiter {
    RequestLimiter::new(
        RequestQuota::new(5, 4),
        Some(SharedQuota {
            client: client.clone(),
            scope,
        }),
    )
}

/// 两个实例共用一份额度:容量 4,两边加起来放 4 个;每 200 毫秒补一个;别的 IP、别的角色各算各的。
#[tokio::test]
async fn instances_share_the_request_quota() {
    let client = client();
    let (first, second) = (limiter(&client, "app"), limiter(&client, "app"));
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    for limiter in [&first, &second, &first, &second] {
        assert_eq!(limiter.check(ip).await, RequestDecision::Allowed);
    }
    for limiter in [&first, &second] {
        let RequestDecision::Limited { retry_after } = limiter.check(ip).await else {
            panic!("额度用完了,应该被限");
        };
        assert!(
            retry_after > Duration::ZERO && retry_after <= Duration::from_millis(200),
            "{retry_after:?}"
        );
    }
    let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(first.check(other).await, RequestDecision::Allowed);
    let idm = limiter(&client, "idm");
    assert_eq!(idm.check(ip).await, RequestDecision::Allowed);

    time::sleep(Duration::from_millis(220)).await;
    assert_eq!(second.check(ip).await, RequestDecision::Allowed, "补了一个");
    assert!(matches!(
        first.check(ip).await,
        RequestDecision::Limited { .. }
    ));
}

/// 夹在中间的转发:关掉它 = Redis 断线,再起来 = 恢复(不动真的 Redis)。
async fn forward(listener: TcpListener, target: String) {
    while let Ok((mut inbound, _)) = listener.accept().await {
        let target = target.clone();
        task::spawn(async move {
            if let Ok(mut outbound) = TcpStream::connect(target).await {
                let _ = io::copy_bidirectional(&mut inbound, &mut outbound).await;
            }
        });
    }
}

/// 断线:命令报 `Unavailable`、很快失败;恢复之后自己连上,不用重启。
#[tokio::test]
async fn recovers_after_redis_comes_back() {
    let url = redis_url();
    let (head, database) = url.rsplit_once('/').expect("REDIS_URL 要带库号");
    let (credentials, address) = match head.trim_start_matches("redis://").rsplit_once('@') {
        Some((credentials, address)) => (format!("{credentials}@"), address),
        None => (String::new(), head.trim_start_matches("redis://")),
    };
    let target = address.to_owned();
    let start = |listener: TcpListener| -> JoinHandle<()> {
        task::spawn(forward(listener, target.clone()))
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    // 一开始就连不上:先占住端口再放掉
    drop(listener);
    let client = RedisClient::try_new(
        &format!("redis://{credentials}127.0.0.1:{port}/{database}"),
        &format!("test-{}", Uuid::new_v4()),
    )
    .unwrap();
    let store = RedisCacheStore::new(client.clone());
    assert!(matches!(store.get("k").await, Err(AppError::Unavailable)));
    assert!(client.ping().await.is_err());

    // Redis 起来了
    let forwarder = start(TcpListener::bind(("127.0.0.1", port)).await.unwrap());
    let recovered = time::timeout(Duration::from_secs(10), async {
        while store.get("k").await.is_err() {
            time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(recovered.is_ok(), "10 秒内应该自己连上");
    forwarder.abort();
}
