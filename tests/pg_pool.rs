//! 连接池的超时与保活策略(`infra::pg::connect_pool`)打真 PG:
//! 池满了几秒内报 `PoolTimedOut`(而不是等满 30 秒)、请求路径的语句有时限而后台池没有、后台池等锁有时限、`LISTEN` 连接不受语句时限
//! 影响、空闲的死连接在交给调用方之前被换掉。
//!
//! 仅 `--features pg-conformance`(`just test-pg`)。只用 app 运行时账号连共享测试库,不建表、不留数据。
#![cfg(feature = "pg-conformance")]

use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};

use baserust::features::widget::{BrokerEventBus, EventBus, WidgetEvent};
use baserust::infra::pg::{self, PoolTuning, PoolUsage};
use baserust::kernel::tenant_id::TenantId;
use sqlx::PgPool;
use tokio::sync::watch;
use tokio::time;
use uuid::Uuid;

fn app_url() -> String {
    env::var("APP_DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| "postgres://app:pwd@localhost:5821/baserust?sslmode=disable".to_owned())
}

/// 请求路径的生产取值,只把要测的那个时限调短(测试不能真等 5 秒 / 35 秒)。
fn request_tuning() -> PoolTuning {
    PoolTuning::for_usage(PoolUsage::Request)
}

async fn pool(max_connections: u32, tuning: PoolTuning) -> PgPool {
    pg::connect_pool(&app_url(), max_connections, tuning)
        .await
        .expect("连 app 运行时账号(先 just up + just migrate)")
}

async fn backend_pid(pool: &PgPool) -> Result<i32, sqlx::Error> {
    sqlx::query_scalar("select pg_backend_pid()")
        .fetch_one(pool)
        .await
}

/// 从池外另开一条连接,把指定后端杀掉(同一个账号可以终止自己的后端)—— 模拟数据库重启 / 网络把连接掐断。
async fn terminate_backend(pid: i32) {
    let admin = pool(1, PoolTuning::for_usage(PoolUsage::Background)).await;
    let terminated: bool = sqlx::query_scalar("select pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(&admin)
        .await
        .expect("终止后端");
    assert!(terminated, "后端 {pid} 应被终止");
    admin.close().await;
}

/// 池里的连接都被占着:等到 `acquire_timeout` 就报 `PoolTimedOut`,并且认得出来(HTTP 侧据此回 503)。
#[tokio::test]
async fn exhausted_pool_fails_fast_with_pool_timeout() {
    // 第一条连接也受这个时限管(建连接算在等连接里):太短的话,机器忙的时候连第一条都来不及建。
    let tuning = PoolTuning {
        acquire_timeout: Duration::from_secs(1),
        ..request_tuning()
    };
    let pool = pool(1, tuning).await;
    let held = pool.acquire().await.expect("第一条连接");

    let started = Instant::now();
    let error = pool.acquire().await.expect_err("池已满,不该拿到连接");
    let waited = started.elapsed();
    assert!(
        matches!(error, sqlx::Error::PoolTimedOut),
        "应是 PoolTimedOut: {error:?}"
    );
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(4),
        "应在 acquire_timeout 前后放弃,实际等了 {waited:?}"
    );
    assert!(pg::is_pool_timeout(&anyhow::Error::from(error)));

    drop(held);
    backend_pid(&pool).await.expect("连接还回去之后照常可用");
    pool.close().await;
}

/// 请求路径的池:超过语句时限的语句被数据库取消(SQLSTATE 57014);后台池不设时限,同样的语句跑得完。
#[tokio::test]
async fn request_pool_cancels_slow_statements_but_background_pool_does_not() {
    let tuning = PoolTuning {
        statement_timeout: Some(Duration::from_millis(300)),
        ..request_tuning()
    };
    let request = pool(1, tuning).await;
    let started = Instant::now();
    let error = sqlx::query("select pg_sleep(5)")
        .execute(&request)
        .await
        .expect_err("超过语句时限应被取消");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "应在时限前后被取消,不是等语句跑完"
    );
    let code = error
        .as_database_error()
        .and_then(|database_error| database_error.code().map(|code| code.into_owned()));
    assert_eq!(
        code.as_deref(),
        Some("57014"),
        "应是 query_canceled: {error:?}"
    );
    backend_pid(&request)
        .await
        .expect("语句被取消后连接照常可用");
    request.close().await;

    let background = pool(1, PoolTuning::for_usage(PoolUsage::Background)).await;
    let limit: String = sqlx::query_scalar("show statement_timeout")
        .fetch_one(&background)
        .await
        .expect("读 statement_timeout");
    assert_eq!(limit, "0", "后台池不设语句时限");
    sqlx::query("select pg_sleep(0.6)")
        .execute(&background)
        .await
        .expect("后台池上的慢语句应跑完");
    background.close().await;
}

/// 生产取值真的落到了连接上(启动参数里的 `statement_timeout`)。
#[tokio::test]
async fn request_pool_applies_the_production_statement_timeout() {
    let pool = pool(1, request_tuning()).await;
    let limit: String = sqlx::query_scalar("show statement_timeout")
        .fetch_one(&pool)
        .await
        .expect("读 statement_timeout");
    assert_eq!(limit, "35s");
    pool.close().await;
}

/// `LISTEN` 连接(事件总线的后台任务用,连接参数和请求路径的池一样)等通知的时间不算语句执行:等得比语句时限久,
/// 照样收得到事件。
#[tokio::test]
async fn listen_connection_outlives_the_statement_timeout() {
    let tuning = PoolTuning {
        statement_timeout: Some(Duration::from_millis(300)),
        ..request_tuning()
    };
    let pool = pool(2, tuning).await;
    let bus = Arc::new(BrokerEventBus::new_with_postgres(pool.clone()));
    let (shutdown, receiver) = watch::channel(false);
    let receiving = tokio::spawn(bus.clone().run(receiver));
    // 共享测试库上别的测试也在往同一个频道发事件:用自己的租户,只收自己的。
    let tenant = TenantId::try_new(Uuid::now_v7()).unwrap();
    let mut subscription = bus.subscribe(tenant).await.expect("订阅");

    time::sleep(Duration::from_millis(1200)).await;
    let event = WidgetEvent::Deleted {
        tenant_id: tenant,
        id: Uuid::now_v7(),
        created_by: None,
    };
    bus.publish(event.clone()).await;
    let received = time::timeout(Duration::from_secs(5), subscription.recv())
        .await
        .expect("5 秒内应收到事件")
        .expect("订阅不应被语句时限断开");
    assert_eq!(*received, event);
    shutdown.send(true).unwrap();
    receiving.await.unwrap();
    pool.close().await;
}

/// 后台池等别人的锁有时限:拿着锁的那个挂住了,后台任务要报错、留下日志,不能无声无息地一直停在那条语句上。
#[tokio::test]
async fn background_statement_gives_up_on_a_lock_that_is_never_released() {
    let key: i64 = rand_key();
    let holder = pool(1, PoolTuning::for_usage(PoolUsage::Background)).await;
    let mut held = holder.begin().await.expect("开事务");
    sqlx::query("select pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&mut *held)
        .await
        .expect("占住锁");

    let tuning = PoolTuning {
        lock_timeout: Some(Duration::from_millis(300)),
        ..PoolTuning::for_usage(PoolUsage::Background)
    };
    let waiting = pool(1, tuning).await;
    let started = Instant::now();
    let refused = sqlx::query("select pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&waiting)
        .await
        .expect_err("锁一直没放");
    let code = refused
        .as_database_error()
        .and_then(|error| error.code().map(|code| code.into_owned()));
    assert_eq!(code.as_deref(), Some("55P03"), "{refused}");
    assert!(started.elapsed() < Duration::from_secs(10), "没有按时放弃");

    held.rollback().await.expect("放开锁");
    sqlx::query("select pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&waiting)
        .await
        .expect("锁放了就拿得到");
    waiting.close().await;
    holder.close().await;
}

/// 不和别的测试撞的 advisory lock 编号。
fn rand_key() -> i64 {
    let bytes = Uuid::now_v7().into_bytes();
    i64::from_be_bytes(bytes[8..].try_into().expect("8 字节"))
}

/// 空闲超过 `ping_idle_after` 的连接,取出来之前先 ping:对端已经断开的(数据库重启过)被悄悄换成新连接,
/// 调用方看不到错误。
#[tokio::test]
async fn dead_idle_connection_is_replaced_before_it_reaches_the_caller() {
    let tuning = PoolTuning {
        ping_idle_after: Duration::from_millis(100),
        ..request_tuning()
    };
    let pool = pool(1, tuning).await;
    let first = backend_pid(&pool).await.expect("第一次查询");
    terminate_backend(first).await;
    time::sleep(Duration::from_millis(300)).await;

    let second = backend_pid(&pool)
        .await
        .expect("死连接应在交给调用方之前被换掉");
    assert_ne!(second, first, "应换成了新连接");
    pool.close().await;
}

/// 刚用过(空闲不到 `ping_idle_after`)的连接免检 —— 这是省掉每次往返的代价:它要是恰好在这段时间里断了,
/// 下一条语句会报错;但坏连接随即被丢弃,再下一条就恢复。生产取值是 1 秒,数据库重启不可能在 1 秒内完成,
/// 所以实际只有重启瞬间正在执行的请求会受影响。
#[tokio::test]
async fn recently_used_connection_skips_the_ping_and_recovers_after_one_error() {
    let tuning = PoolTuning {
        ping_idle_after: Duration::from_secs(60),
        ..request_tuning()
    };
    let pool = pool(1, tuning).await;
    let first = backend_pid(&pool).await.expect("第一次查询");
    terminate_backend(first).await;

    backend_pid(&pool)
        .await
        .expect_err("免检的连接已经断了,这一条语句会报错");
    let recovered = backend_pid(&pool).await.expect("坏连接已丢弃,下一条恢复");
    assert_ne!(recovered, first);
    pool.close().await;
}
