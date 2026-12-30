//! EventBus 契约:**一份契约,memory 与 PG 双实现各跑一遍**(镜像 widget_repo_conformance,防漂移)。
//! PG 入口:`cargo test --features pg-conformance --test event_bus_conformance`(用 `just test-pg`)。

use baserust::features::widget::EventSubscription;
use std::time::Duration;

use baserust::features::widget::{EventBus, MemoryEventBus, WidgetEvent};
use baserust::kernel::tenant_id::{DEFAULT_TENANT_ID, TenantId};
use tokio::time::{self, timeout};
use uuid::Uuid;

/// 契约里发事件用的租户(默认租户;第 4 条用例另起一个租户验证租户随负载往返)。
fn tenant() -> TenantId {
    DEFAULT_TENANT_ID
}

/// 5s 内必须收到一条事件,且是 `Deleted{expected}`(契约用 Deleted:payload 最小,断言只看 id)。
async fn expect_deleted(subscription: &mut dyn EventSubscription, expected: Uuid) {
    let got = timeout(Duration::from_secs(5), subscription.recv())
        .await
        .expect("5s 内应收到事件")
        .expect("总线不应关闭");
    match got {
        WidgetEvent::Deleted { id, .. } => assert_eq!(id, expected),
        other => panic!("期待 Deleted,得到 {other:?}"),
    }
}

/// 契约本体:订阅后发布必达 / 多订阅各收一份 / 订阅前发布的收不到(无回放)。
/// 连接预算:PG 侧每条订阅占 1 连接 + publish 临时 1 条;`#[sqlx::test]` pool 上限 5 ——
/// 本契约恰好 4 订阅,再加订阅会让 PG 入口卡在 acquire(内存侧照常绿)。加用例前先算这笔账。
async fn event_bus_contract(bus: &dyn EventBus) {
    // 1. 订阅后发布 → 收到
    let mut subscription = bus.subscribe().await.expect("订阅应成功");
    let id1 = Uuid::now_v7();
    bus.publish(WidgetEvent::Deleted {
        tenant_id: tenant(),
        id: id1,
        created_by: None,
    })
    .await;
    expect_deleted(&mut *subscription, id1).await;

    // 2. 两个订阅各收一份(广播,非竞争消费)
    let mut first = bus.subscribe().await.unwrap();
    let mut second = bus.subscribe().await.unwrap();
    let id2 = Uuid::now_v7();
    bus.publish(WidgetEvent::Deleted {
        tenant_id: tenant(),
        id: id2,
        created_by: None,
    })
    .await;
    expect_deleted(&mut *first, id2).await;
    expect_deleted(&mut *second, id2).await;

    // 3. 无回放:晚订阅者收不到旧事件 —— 新订阅后发 id3,第一条即 id3(而非 id1/id2)
    let mut late = bus.subscribe().await.unwrap();
    let id3 = Uuid::now_v7();
    bus.publish(WidgetEvent::Deleted {
        tenant_id: tenant(),
        id: id3,
        created_by: None,
    })
    .await;
    expect_deleted(&mut *late, id3).await;

    // 4. 租户随负载往返(PG NOTIFY / NATS 要经 JSON 序列化):订阅侧拿到的 tenant_id 等于发布时的,
    //    SSE 才能按它先过滤租户。用一个非默认租户,防「反序列化时落到默认值」也能蒙混过关。
    let other = TenantId::try_new(Uuid::now_v7()).unwrap();
    let id4 = Uuid::now_v7();
    bus.publish(WidgetEvent::Deleted {
        tenant_id: other,
        id: id4,
        created_by: Some("u".into()),
    })
    .await;
    let got = timeout(Duration::from_secs(5), late.recv())
        .await
        .expect("5s 内应收到事件")
        .expect("总线不应关闭");
    assert_eq!(
        got,
        WidgetEvent::Deleted {
            tenant_id: other,
            id: id4,
            created_by: Some("u".into()),
        },
        "租户与 owner 都要原样过总线"
    );
}

/// 一个新租户:共用的 PG 频道 / NATS subject 上可能有别的测试在发事件,按租户就分得清哪些是自己的。
fn fresh_tenant() -> TenantId {
    TenantId::try_new(Uuid::now_v7()).unwrap()
}

fn deleted(tenant_id: TenantId, id: Uuid) -> WidgetEvent {
    WidgetEvent::Deleted {
        tenant_id,
        id,
        created_by: None,
    }
}

/// 5s 内等到 `tenant` 的下一条事件,别的租户的跳过。
async fn next_of(subscription: &mut dyn EventSubscription, tenant: TenantId) -> WidgetEvent {
    timeout(Duration::from_secs(5), async {
        loop {
            let event = subscription.recv().await.expect("总线不应关闭");
            if event.tenant_id() == tenant {
                return event;
            }
        }
    })
    .await
    .expect("5s 内应收到事件")
}

/// 顺序:同一个发布方连着发的事件,每个订阅者都按发的顺序、一条不少地收到。
async fn events_keep_their_order(bus: &dyn EventBus) {
    let tenant = fresh_tenant();
    let mut first = bus.subscribe().await.unwrap();
    let mut second = bus.subscribe().await.unwrap();
    let sent: Vec<WidgetEvent> = (0..50).map(|_| deleted(tenant, Uuid::now_v7())).collect();
    for event in &sent {
        bus.publish(event.clone()).await;
    }
    for subscription in [&mut first, &mut second] {
        for expected in &sent {
            assert_eq!(next_of(&mut **subscription, tenant).await, *expected);
        }
    }
}

#[tokio::test]
async fn memory_events_keep_their_order() {
    events_keep_their_order(&MemoryEventBus::new()).await;
}

/// 频道上可能出现的坏负载:不是 JSON、不认识的事件类型、没带租户、租户是 nil。
#[cfg(any(feature = "pg-conformance", feature = "nats-conformance"))]
const BAD_PAYLOADS: [&str; 4] = [
    "not json",
    r#"{"type":"exploded","tenant_id":"00000000-0000-0000-0000-000000000001"}"#,
    r#"{"type":"deleted","id":"00000000-0000-0000-0000-000000000001","created_by":null}"#,
    r#"{"type":"deleted","tenant_id":"00000000-0000-0000-0000-000000000000","id":"00000000-0000-0000-0000-000000000001","created_by":null}"#,
];

#[tokio::test]
async fn memory_satisfies_event_bus_contract() {
    event_bus_contract(&MemoryEventBus::new()).await;
}

/// Lagged 不断流(memory 专属:pg 无掉队概念,不进共享契约):
/// 容量 64,灌 200 条不读 → 订阅者掉队;之后 recv 应跳过丢失的返回后段事件,而非 None/挂死。
#[tokio::test]
async fn memory_lagged_subscriber_skips_and_continues() {
    let bus = MemoryEventBus::new();
    let mut subscription = bus.subscribe().await.unwrap();
    let last = Uuid::now_v7();
    for _ in 0..199 {
        bus.publish(WidgetEvent::Deleted {
            tenant_id: tenant(),
            id: Uuid::now_v7(),
            created_by: None,
        })
        .await;
    }
    bus.publish(WidgetEvent::Deleted {
        tenant_id: tenant(),
        id: last,
        created_by: None,
    })
    .await;
    // 前 136 条被挤掉;能一路读到最后一条 = 掉队后仍在流上
    let mut got_last = false;
    for _ in 0..64 {
        match timeout(Duration::from_secs(5), subscription.recv())
            .await
            .unwrap()
        {
            Some(WidgetEvent::Deleted { id, .. }) if id == last => {
                got_last = true;
                break;
            }
            Some(_) => continue,
            None => panic!("掉队不应关闭流"),
        }
    }
    assert!(got_last, "应能读到掉队后仍保留的最后一条");
}

// ── 入口 2:PG(需 --features pg-conformance + DATABASE_URL 连 app role + 跑着的 pg)──
#[cfg(feature = "pg-conformance")]
mod pg {
    use super::*;
    use baserust::features::widget::PgEventBus;
    use sqlx::PgPool;

    /// pg_notify 不碰任何表 → 免迁移;`#[sqlx::test]` 的临时库即可。LISTEN / NOTIFY 不需要表权限,
    /// owner / 运行时账号行为一样,这里直接用 sqlx::test 给的池(连接预算见文件头)。
    #[sqlx::test(migrations = false)]
    async fn pg_satisfies_event_bus_contract(pool: PgPool) {
        event_bus_contract(&PgEventBus::new(pool)).await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_events_keep_their_order(pool: PgPool) {
        events_keep_their_order(&PgEventBus::new(pool)).await;
    }

    /// 坏负载跳过,不断流:后面的好事件照收。
    #[sqlx::test(migrations = false)]
    async fn pg_bad_payloads_are_skipped(pool: PgPool) {
        let bus = PgEventBus::new(pool.clone());
        let mut subscription = bus.subscribe().await.unwrap();
        for payload in BAD_PAYLOADS {
            sqlx::query("select pg_notify('widget_events', $1)")
                .bind(payload)
                .execute(&pool)
                .await
                .unwrap();
        }
        let good = deleted(fresh_tenant(), Uuid::now_v7());
        bus.publish(good.clone()).await;
        assert_eq!(next_of(&mut *subscription, good.tenant_id()).await, good);
    }

    /// 监听的连接被掐断:自动重连、流不断(断开期间的事件丢了就丢了,契约如此)。
    #[sqlx::test(migrations = false)]
    async fn pg_subscription_survives_a_dropped_connection(pool: PgPool) {
        let bus = PgEventBus::new(pool.clone());
        let tenant = fresh_tenant();
        let mut subscription = bus.subscribe().await.unwrap();
        let receiving = tokio::spawn(async move { next_of(&mut *subscription, tenant).await });
        let killed: Vec<bool> = sqlx::query_scalar(
            "select pg_terminate_backend(pid) from pg_stat_activity \
              where datname = current_database() and pid <> pg_backend_pid() and query ilike 'listen %'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(killed, [true], "应该正好有一条连接在监听");
        // 重连要一点时间,期间发的收不到:隔一会儿发一条,直到收到为止(收不到由 next_of 的 5s 兜住)。
        while !receiving.is_finished() {
            bus.publish(deleted(tenant, Uuid::now_v7())).await;
            time::sleep(Duration::from_millis(100)).await;
        }
        receiving.await.expect("重连之后应继续收到事件");
    }
}

// ── 入口 3:NATS(需 --features nats-conformance + 跑着的 nats,`just up` 含;用 `just test-nats`)──
#[cfg(feature = "nats-conformance")]
mod nats {
    use super::*;
    use baserust::features::widget::NatsEventBus;
    use std::env;

    /// core NATS 契约同一份;`NATS_URL` 可覆盖(默认本地 compose 的主机端口 2224)。
    #[tokio::test]
    async fn nats_satisfies_event_bus_contract() {
        let url = env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:2224".to_owned());
        let bus = NatsEventBus::try_new(&url)
            .await
            .expect("需要跑着的 NATS(先 just up)");
        event_bus_contract(&bus).await;
    }

    #[tokio::test]
    async fn nats_events_keep_their_order() {
        let url = env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:2224".to_owned());
        let bus = NatsEventBus::try_new(&url)
            .await
            .expect("需要跑着的 NATS(先 just up)");
        events_keep_their_order(&bus).await;
    }

    /// 坏负载跳过,不断流:后面的好事件照收。
    #[tokio::test]
    async fn nats_bad_payloads_are_skipped() {
        let url = env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:2224".to_owned());
        let bus = NatsEventBus::try_new(&url)
            .await
            .expect("需要跑着的 NATS(先 just up)");
        let mut subscription = bus.subscribe().await.unwrap();
        let client = async_nats::connect(&url).await.unwrap();
        for payload in BAD_PAYLOADS {
            client
                .publish("widget.events", payload.into())
                .await
                .unwrap();
        }
        client.flush().await.unwrap();
        let good = deleted(fresh_tenant(), Uuid::now_v7());
        bus.publish(good.clone()).await;
        assert_eq!(next_of(&mut *subscription, good.tenant_id()).await, good);
    }
}
