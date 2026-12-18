//! 短信验证码状态存储的契约:**一份契约,内存与 Redis 双实现各跑一遍**(防漂移)。
//! Redis 入口:`just test-redis`(`--features redis-conformance`,先 `just up` 起 redis)。
//!
//! 用真实时间、很短的窗口:Redis 用自己的时钟,没法拨快。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use baserust::features::phone_login::{
    CodeReservation, InMemoryPhoneCodeStore, PhoneCodeLimits, PhoneCodeStore,
};
use baserust::kernel::app_error::AppError;
use tokio::{task, time};
use uuid::Uuid;

/// 每次用不同的号码:Redis 里的数据跨测试留着。
fn phone() -> String {
    let digits = Uuid::new_v4().as_u128() % 1_000_000_000_000;
    format!("+86{digits:012}")
}

fn random_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(Uuid::new_v4().as_u128() as u32))
}

/// 窗口都短到测得起;要哪条限额生效,用例自己改那一项。
fn loose() -> PhoneCodeLimits {
    PhoneCodeLimits {
        code_ttl: Duration::from_secs(30),
        max_attempts: 3,
        resend_interval: Duration::ZERO,
        per_phone_window: Duration::from_secs(30),
        per_phone_sends: 100,
        per_ip_window: Duration::from_secs(30),
        per_ip_sends: 100,
    }
}

async fn send(
    store: &dyn PhoneCodeStore,
    phone: &str,
    ip_key: IpAddr,
    code: &str,
    limits: &PhoneCodeLimits,
) -> bool {
    let reservation = CodeReservation {
        phone,
        ip_key,
        code,
    };
    match store.reserve(reservation, limits).await {
        Ok(()) => true,
        Err(AppError::RateLimited) => false,
        Err(other) => panic!("意外的错误:{other:?}"),
    }
}

async fn redeem(store: &dyn PhoneCodeStore, phone: &str, code: &str) -> bool {
    match store.redeem(phone, code, loose().max_attempts).await {
        Ok(()) => true,
        Err(AppError::InvalidCredentials) => false,
        Err(other) => panic!("意外的错误:{other:?}"),
    }
}

async fn contract(store: Arc<dyn PhoneCodeStore>) {
    let limits = loose();
    let repo = &*store;

    // 1. 发的码能用一次;没发过的、别的号码的不行
    let (first, other) = (phone(), phone());
    assert!(!redeem(repo, &first, "123456").await, "没发过");
    assert!(send(repo, &first, random_ip(), "123456", &limits).await);
    assert!(!redeem(repo, &other, "123456").await, "别的号码");
    assert!(redeem(repo, &first, "123456").await);
    assert!(!redeem(repo, &first, "123456").await, "用过就作废");

    // 2. 新的顶掉旧的,错误次数重新算
    let number = phone();
    assert!(send(repo, &number, random_ip(), "111111", &limits).await);
    assert!(!redeem(repo, &number, "000000").await);
    assert!(!redeem(repo, &number, "000000").await);
    assert!(send(repo, &number, random_ip(), "222222", &limits).await);
    assert!(!redeem(repo, &number, "111111").await, "旧的不认了");
    assert!(!redeem(repo, &number, "000000").await);
    assert!(redeem(repo, &number, "222222").await, "新码只错了 2 次");

    // 3. 错满 3 次作废
    let number = phone();
    assert!(send(repo, &number, random_ip(), "123456", &limits).await);
    for _ in 0..3 {
        assert!(!redeem(repo, &number, "000000").await);
    }
    assert!(!redeem(repo, &number, "123456").await, "错满了,对的也不认");

    // 4. discard 只作废指定的那个
    let number = phone();
    assert!(send(repo, &number, random_ip(), "123456", &limits).await);
    repo.discard(&number, "999999").await.unwrap();
    assert!(redeem(repo, &number, "123456").await, "不是它,不动");
    assert!(send(repo, &number, random_ip(), "123456", &limits).await);
    repo.discard(&number, "123456").await.unwrap();
    assert!(!redeem(repo, &number, "123456").await);

    // 5. 过期
    let number = phone();
    let short_lived = PhoneCodeLimits {
        code_ttl: Duration::from_millis(100),
        ..limits
    };
    assert!(send(repo, &number, random_ip(), "123456", &short_lived).await);
    time::sleep(Duration::from_millis(200)).await;
    assert!(!redeem(repo, &number, "123456").await, "过期了");

    // 6. 同一号码的最小间隔
    let spaced = PhoneCodeLimits {
        resend_interval: Duration::from_millis(400),
        ..limits
    };
    let number = phone();
    assert!(send(repo, &number, random_ip(), "111111", &spaced).await);
    assert!(!send(repo, &number, random_ip(), "222222", &spaced).await);
    assert!(
        redeem(repo, &number, "111111").await,
        "被拒的发送不动原来的码"
    );
    time::sleep(Duration::from_millis(500)).await;
    assert!(send(repo, &number, random_ip(), "222222", &spaced).await);

    // 7. 同一号码窗口内的次数;滑出窗口又能发
    let daily = PhoneCodeLimits {
        per_phone_sends: 2,
        per_phone_window: Duration::from_millis(600),
        ..limits
    };
    let number = phone();
    assert!(send(repo, &number, random_ip(), "111111", &daily).await);
    assert!(send(repo, &number, random_ip(), "111111", &daily).await);
    assert!(!send(repo, &number, random_ip(), "111111", &daily).await);
    time::sleep(Duration::from_millis(700)).await;
    assert!(send(repo, &number, random_ip(), "111111", &daily).await);

    // 8. 同一 IP 的次数;因号码被拒的不占 IP 的额度
    let per_ip = PhoneCodeLimits {
        per_ip_sends: 2,
        resend_interval: Duration::from_secs(30),
        ..limits
    };
    let (address, number) = (random_ip(), phone());
    assert!(send(repo, &number, address, "111111", &per_ip).await);
    assert!(!send(repo, &number, address, "111111", &per_ip).await);
    assert!(send(repo, &phone(), address, "111111", &per_ip).await);
    assert!(!send(repo, &phone(), address, "111111", &per_ip).await);
    assert!(send(repo, &phone(), random_ip(), "111111", &per_ip).await);

    // 9. 原子性:并发用同一个码只有一个成功;并发发码不超限额
    let number = phone();
    assert!(send(repo, &number, random_ip(), "123456", &limits).await);
    let attempts: Vec<_> = (0..20)
        .map(|_| {
            let (store, number) = (store.clone(), number.clone());
            task::spawn(async move { redeem(&*store, &number, "123456").await })
        })
        .collect();
    let mut accepted = 0;
    for attempt in attempts {
        accepted += usize::from(attempt.await.unwrap());
    }
    assert_eq!(accepted, 1, "一个验证码只能用一次");
    let capped = PhoneCodeLimits {
        per_ip_sends: 5,
        ..limits
    };
    let address = random_ip();
    let sends: Vec<_> = (0..20)
        .map(|_| {
            let store = store.clone();
            task::spawn(async move { send(&*store, &phone(), address, "123456", &capped).await })
        })
        .collect();
    let mut sent = 0;
    for attempt in sends {
        sent += usize::from(attempt.await.unwrap());
    }
    assert_eq!(sent, 5);
}

#[tokio::test]
async fn memory_phone_code_store_conforms() {
    contract(Arc::new(InMemoryPhoneCodeStore::new())).await;
}

#[cfg(feature = "redis-conformance")]
#[tokio::test]
async fn redis_phone_code_store_conforms() {
    use baserust::features::phone_login::adapters::RedisPhoneCodeStore;

    let store = RedisPhoneCodeStore::new(super::redis_conformance::client());
    contract(Arc::new(store)).await;
}
