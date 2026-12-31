//! EventBus 契约:**一份契约,内存、PG、NATS 三种实现各跑一遍**(镜像 widget_repo_conformance,防漂移)。
//! PG 入口:`cargo test --features pg-conformance --test conformance event_bus_conformance::`(用 `just test-pg`);
//! NATS 入口:`--features nats-conformance`(用 `just test-nats`)。
//!
//! 共用的 PG 频道 / NATS subject 上可能有别的测试在发事件,所以每个用例都用自己的新租户,只看自己的事件。

use std::time::Duration;

use baserust::features::widget::{EventBus, EventSubscription, MemoryEventBus, WidgetEvent};
use baserust::kernel::tenant_id::TenantId;
use tokio::time::timeout;
use uuid::Uuid;

fn fresh_tenant() -> TenantId {
    TenantId::try_new(Uuid::now_v7()).unwrap()
}

/// 契约用 Deleted:payload 最小,id 就分得清是哪一条。
fn deleted(tenant_id: TenantId) -> WidgetEvent {
    WidgetEvent::Deleted {
        tenant_id,
        id: Uuid::now_v7(),
        created_by: None,
    }
}

/// 5s 内必须收到下一条事件,而且就是 `expected`。
async fn expect_next(subscription: &mut dyn EventSubscription, expected: &WidgetEvent) {
    let got = timeout(Duration::from_secs(5), subscription.recv())
        .await
        .expect("5s 内应收到事件")
        .expect("总线不应关闭");
    assert_eq!(*got, *expected);
}

/// 契约本体:订阅后发布必达 / 多订阅各收一份 / 订阅前发布的收不到(无回放)/ 按租户分发。
async fn event_bus_contract(bus: &dyn EventBus) {
    let tenant = fresh_tenant();
    // 1. 订阅后发布 → 收到
    let mut subscription = bus.subscribe(tenant).await.expect("订阅应成功");
    let event = deleted(tenant);
    bus.publish(event.clone()).await;
    expect_next(&mut *subscription, &event).await;

    // 2. 两个订阅各收一份(广播,非竞争消费)
    let mut first = bus.subscribe(tenant).await.unwrap();
    let mut second = bus.subscribe(tenant).await.unwrap();
    let event = deleted(tenant);
    bus.publish(event.clone()).await;
    expect_next(&mut *first, &event).await;
    expect_next(&mut *second, &event).await;

    // 3. 无回放:晚订阅者收不到旧事件 —— 新订阅后再发一条,第一条就是它(而非前面两条)
    let mut late = bus.subscribe(tenant).await.unwrap();
    let event = deleted(tenant);
    bus.publish(event.clone()).await;
    expect_next(&mut *late, &event).await;

    // 4. 按租户分发,租户和 owner 随负载原样往返(PG NOTIFY / NATS 要经 JSON 序列化):先发给 other、再发给 tenant,
    //    两边都只收到自己的那条 —— tenant 的订阅者读到的第一条不是 other 的,说明没送来。
    let other = fresh_tenant();
    let mut other_subscription = bus.subscribe(other).await.unwrap();
    let for_other = WidgetEvent::Deleted {
        tenant_id: other,
        id: Uuid::now_v7(),
        created_by: Some("u".into()),
    };
    let for_tenant = deleted(tenant);
    bus.publish(for_other.clone()).await;
    bus.publish(for_tenant.clone()).await;
    expect_next(&mut *other_subscription, &for_other).await;
    expect_next(&mut *late, &for_tenant).await;
    let nothing_more = timeout(Duration::from_millis(100), other_subscription.recv()).await;
    assert!(nothing_more.is_err(), "别的租户的事件不该送来");
}

/// 顺序:同一个发布方连着发的事件,每个订阅者都按发的顺序、一条不少地收到。
async fn events_keep_their_order(bus: &dyn EventBus) {
    let tenant = fresh_tenant();
    let mut first = bus.subscribe(tenant).await.unwrap();
    let mut second = bus.subscribe(tenant).await.unwrap();
    let sent: Vec<WidgetEvent> = (0..50).map(|_| deleted(tenant)).collect();
    for event in &sent {
        bus.publish(event.clone()).await;
    }
    for subscription in [&mut first, &mut second] {
        for expected in &sent {
            expect_next(&mut **subscription, expected).await;
        }
    }
}

#[tokio::test]
async fn memory_satisfies_event_bus_contract() {
    event_bus_contract(&MemoryEventBus::new()).await;
}

#[tokio::test]
async fn memory_events_keep_their_order() {
    events_keep_their_order(&MemoryEventBus::new()).await;
}

/// Lagged 不断流(进程内分发专属,PG / NATS 也经它):
/// 容量 64,灌 200 条不读 → 订阅者掉队;之后 recv 应跳过丢失的返回后段事件,而非 None/挂死。
#[tokio::test]
async fn memory_lagged_subscriber_skips_and_continues() {
    let bus = MemoryEventBus::new();
    let tenant = fresh_tenant();
    let mut subscription = bus.subscribe(tenant).await.unwrap();
    for _ in 0..199 {
        bus.publish(deleted(tenant)).await;
    }
    let last = deleted(tenant);
    bus.publish(last.clone()).await;
    // 前 136 条被挤掉;能一路读到最后一条 = 掉队后仍在流上
    let mut got_last = false;
    for _ in 0..64 {
        let got = timeout(Duration::from_secs(5), subscription.recv())
            .await
            .unwrap()
            .expect("掉队不应关闭流");
        if *got == last {
            got_last = true;
            break;
        }
    }
    assert!(got_last, "应能读到掉队后仍保留的最后一条");
}

/// 跨实例的总线(PG / NATS)共用的测试件。
#[cfg(any(feature = "pg-conformance", feature = "nats-conformance"))]
mod broker {
    use std::sync::Arc;

    use baserust::features::widget::BrokerEventBus;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;

    /// 频道上可能出现的坏负载:不是 JSON、不认识的事件类型、没带租户、租户是 nil。
    pub const BAD_PAYLOADS: [&str; 4] = [
        "not json",
        r#"{"type":"exploded","tenant_id":"00000000-0000-0000-0000-000000000001"}"#,
        r#"{"type":"deleted","id":"00000000-0000-0000-0000-000000000001","created_by":null}"#,
        r#"{"type":"deleted","tenant_id":"00000000-0000-0000-0000-000000000000","id":"00000000-0000-0000-0000-000000000001","created_by":null}"#,
    ];

    /// 总线 + 它的后台任务(生产里由 `Supervisor` 起)。
    pub struct Running {
        pub bus: Arc<BrokerEventBus>,
        shutdown: watch::Sender<bool>,
        task: JoinHandle<()>,
    }

    impl Running {
        pub fn start(bus: BrokerEventBus) -> Self {
            let bus = Arc::new(bus);
            let (shutdown, receiver) = watch::channel(false);
            let task = tokio::spawn(bus.clone().run(receiver));
            Self {
                bus,
                shutdown,
                task,
            }
        }

        /// 关停:后台任务收到信号就该返回。
        pub async fn stop(self) {
            self.shutdown.send(true).unwrap();
            self.task.await.unwrap();
        }
    }
}

// ── 入口 2:PG(需 --features pg-conformance + DATABASE_URL 连 app role + 跑着的 pg)──
#[cfg(feature = "pg-conformance")]
mod pg {
    use super::broker::{BAD_PAYLOADS, Running};
    use super::*;
    use baserust::features::widget::BrokerEventBus;
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;
    use std::future;
    use tokio::io::copy_bidirectional;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;
    use tokio::task::{JoinHandle, JoinSet};
    use tokio::time;

    /// pg_notify 不碰任何表 → 免迁移;`#[sqlx::test]` 的临时库即可。LISTEN / NOTIFY 不需要表权限,
    /// owner / 运行时账号行为一样,这里直接用 sqlx::test 给的池。
    #[sqlx::test(migrations = false)]
    async fn pg_satisfies_event_bus_contract(pool: PgPool) {
        let running = Running::start(BrokerEventBus::new_with_postgres(pool));
        event_bus_contract(&*running.bus).await;
        running.stop().await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_events_keep_their_order(pool: PgPool) {
        let running = Running::start(BrokerEventBus::new_with_postgres(pool));
        events_keep_their_order(&*running.bus).await;
        running.stop().await;
    }

    /// 坏负载跳过,不断流:后面的好事件照收。
    #[sqlx::test(migrations = false)]
    async fn pg_bad_payloads_are_skipped(pool: PgPool) {
        let running = Running::start(BrokerEventBus::new_with_postgres(pool.clone()));
        let tenant = fresh_tenant();
        let mut subscription = running.bus.subscribe(tenant).await.unwrap();
        for payload in BAD_PAYLOADS {
            sqlx::query("select pg_notify('widget_events', $1)")
                .bind(payload)
                .execute(&pool)
                .await
                .unwrap();
        }
        let good = deleted(tenant);
        running.bus.publish(good.clone()).await;
        expect_next(&mut *subscription, &good).await;
        running.stop().await;
    }

    /// 监听的连接断了(数据库重启、被管理员断开):断开期间的事件补不回来,所以现有的流马上结束 —— 浏览器重连后重新拉列表 ——
    /// 而不是接上之后装作没断过。重新订阅要等重新连上才返回,返回之后的事件一条不漏。
    #[sqlx::test(migrations = false)]
    async fn pg_a_lost_connection_ends_the_streams(pool: PgPool) {
        let running = Running::start(BrokerEventBus::new_with_postgres(pool.clone()));
        let tenant = fresh_tenant();
        let mut subscription = running.bus.subscribe(tenant).await.unwrap();
        let killed: Vec<bool> = sqlx::query_scalar(
            "select pg_terminate_backend(pid) from pg_stat_activity \
              where datname = current_database() and pid <> pg_backend_pid() and query ilike 'listen %'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(killed, [true], "应该正好有一条连接在监听");
        let ended = timeout(Duration::from_secs(5), subscription.recv()).await;
        assert!(ended.expect("流应该马上结束").is_none());

        let mut again = running.bus.subscribe(tenant).await.unwrap();
        let event = deleted(tenant);
        running.bus.publish(event.clone()).await;
        expect_next(&mut *again, &event).await;
        running.stop().await;
    }

    /// 总线和 Postgres 之间的一段网络,可以把现有的连接**静默掐掉**:两头都不关,只是谁也收不到对方的东西 —— NAT、负载均衡丢掉闲久了的
    /// 连接就是这样。之后新来的连接照常转发。
    struct Network {
        port: u16,
        cut: watch::Sender<()>,
        forwarding: JoinHandle<()>,
    }

    impl Network {
        async fn start(upstream: String) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let cut = watch::Sender::new(());
            let sender = cut.clone();
            let forwarding = tokio::spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    let (mut near, _) = listener.accept().await.unwrap();
                    let mut far = TcpStream::connect(&upstream).await.unwrap();
                    let mut cut = sender.subscribe();
                    connections.spawn(async move {
                        tokio::select! {
                            _ = copy_bidirectional(&mut near, &mut far) => {}
                            _ = cut.changed() => future::pending().await,
                        }
                    });
                }
            });
            Self {
                port,
                cut,
                forwarding,
            }
        }
    }

    impl Drop for Network {
        fn drop(&mut self) {
            self.forwarding.abort();
        }
    }

    /// 连接被静默掐掉,没有任何动静:二十秒之内也要发现,然后和上面一样 —— 流结束,重连,重新订阅照常。不然整个进程再也收不到事件,
    /// 刷新页面也没用。
    #[sqlx::test(migrations = false)]
    async fn pg_a_silently_lost_connection_is_noticed(pool: PgPool) {
        let options = pool.connect_options().as_ref().clone();
        let upstream = format!("{}:{}", options.get_host(), options.get_port());
        let network = Network::start(upstream).await;
        let proxied =
            PgPoolOptions::new().connect_lazy_with(options.host("127.0.0.1").port(network.port));
        let running = Running::start(BrokerEventBus::new_with_postgres(proxied.clone()));
        let tenant = fresh_tenant();
        let mut subscription = running.bus.subscribe(tenant).await.unwrap();

        network.cut.send(()).unwrap();
        // 不真等:时钟停住,谁都没事可做的时候自己往前跳到下一个定时器。
        time::pause();
        let ended = timeout(Duration::from_secs(21), subscription.recv()).await;
        assert!(ended.expect("二十秒之内应该发现").is_none());
        time::resume();

        let mut again = running.bus.subscribe(tenant).await.unwrap();
        let event = deleted(tenant);
        running.bus.publish(event.clone()).await;
        expect_next(&mut *again, &event).await;
        running.stop().await;
        proxied.close().await;
    }

    /// **SSE 开得再多,数据库也只多一条连接**:请求路径的池只有 1 条连接,开 50 个订阅照样不碰它 —— 每个订阅各占一条的话,
    /// 第二个订阅就取不到连接了,业务查询也一样。
    #[sqlx::test(migrations = false)]
    async fn pg_subscriptions_share_one_connection_outside_the_pool(pool: PgPool) {
        let request_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        let running = Running::start(BrokerEventBus::new_with_postgres(request_pool.clone()));
        let tenant = fresh_tenant();
        let mut subscriptions = Vec::new();
        for _ in 0..50 {
            subscriptions.push(running.bus.subscribe(tenant).await.unwrap());
        }
        let listening: i64 = sqlx::query_scalar(
            "select count(*) from pg_stat_activity \
              where datname = current_database() and pid <> pg_backend_pid() and query ilike 'listen %'",
        )
        .fetch_one(&request_pool)
        .await
        .expect("请求路径的连接还在");
        assert_eq!(listening, 1);
        let event = deleted(tenant);
        running.bus.publish(event.clone()).await;
        for subscription in &mut subscriptions {
            expect_next(&mut **subscription, &event).await;
        }
        running.stop().await;
    }
}

// ── 入口 3:NATS(需 --features nats-conformance + 跑着的 nats,`just up` 含;用 `just test-nats`)──
#[cfg(feature = "nats-conformance")]
mod nats {
    use super::broker::{BAD_PAYLOADS, Running};
    use super::*;
    use baserust::features::widget::BrokerEventBus;
    use std::env;

    /// `NATS_URL` 可覆盖(默认本地 compose 的主机端口 2224)。
    fn nats_url() -> String {
        env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:2224".to_owned())
    }

    async fn start() -> Running {
        let bus = BrokerEventBus::try_new_with_nats(&nats_url())
            .await
            .expect("需要跑着的 NATS(先 just up)");
        Running::start(bus)
    }

    /// core NATS 契约同一份。
    #[tokio::test]
    async fn nats_satisfies_event_bus_contract() {
        let running = start().await;
        event_bus_contract(&*running.bus).await;
        running.stop().await;
    }

    #[tokio::test]
    async fn nats_events_keep_their_order() {
        let running = start().await;
        events_keep_their_order(&*running.bus).await;
        running.stop().await;
    }

    /// 坏负载跳过,不断流:后面的好事件照收。
    #[tokio::test]
    async fn nats_bad_payloads_are_skipped() {
        let running = start().await;
        let tenant = fresh_tenant();
        let mut subscription = running.bus.subscribe(tenant).await.unwrap();
        let client = async_nats::connect(nats_url()).await.unwrap();
        for payload in BAD_PAYLOADS {
            client
                .publish("widget.events", payload.into())
                .await
                .unwrap();
        }
        client.flush().await.unwrap();
        let good = deleted(tenant);
        running.bus.publish(good.clone()).await;
        expect_next(&mut *subscription, &good).await;
        running.stop().await;
    }
}
