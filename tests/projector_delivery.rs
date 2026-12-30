//! 两个 JetStream 投影器的**投递语义**(打真 NATS;仓储用内存实现,或会按编号出错的包装):
//! 积压消费完之后的结果 = 按流里的顺序逐条应用;毒消息跳过、不挡后面的;暂时故障时 search 投影器原地重试、
//! 不越过它,登录日志投影器不 ack、先走后面的、等重投;关停时没做完的不 ack,重启后接着来;SSE 只推真正落库的、按顺序。
//!
//! 这些用例不关心投影器一次取几条、怎么写库 —— 换掉内部做法(逐条 / 整批)都得照样过。
//!
//! 门 `nats-conformance`(`just test-nats`)。每个用例自建 durable,从「现在」开始收、ack 期限 2 秒(投影器遇到已有的
//! durable 直接用);流是共享的,别的用例发的事件也会进来,所以断言只看本用例自己的账号 / 编号。
#![cfg(feature = "nats-conformance")]

use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_nats::jetstream::consumer::{AckPolicy, DeliverPolicy, pull};
use async_nats::jetstream::{self, stream};
use async_trait::async_trait;
use baserust::features::auth_audit::adapters::auth_event_projector::AuthEventProjector;
use baserust::features::auth_audit::{
    AuthEventBus, AuthEventExclusion, AuthEventQuery, AuthEventRepo, AuthEventRow, AuthStats,
    InMemoryAuthEventRepo, NewAuthEvent,
};
use baserust::features::search::projector::Projector;
use baserust::features::search::{
    AccountCreated, AccountIndexRow, AccountUpdated, AdminUserIndexRow, InMemorySearchIndexRepo,
    IndexEvent, IndexQuery, IndexQueryResult, IndexSort, SearchIndexRepo, SequencedIndexEvent,
};
use baserust::infra::jet_stream_publisher::{DurableConsumer, JetStreamPublisher};
use baserust::infra::outbox::OutboundEvent;
use baserust::kernel::app_error::AppError;
use baserust::kernel::pagination::{Page, PageParams};
use baserust::kernel::sort_order::SortOrder;
use baserust::kernel::tenant_id::TenantId;
use baserust::kernel::time_range::TimeRange;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time as tokio_time;
use uuid::Uuid;

use crate::index_events::{Random, World, wire};

const SEARCH_SUBJECTS: [&str; 3] = ["events.idm.user.>", "events.idm.tenant.>", "events.app.>"];
const AUTH_SUBJECTS: [&str; 1] = ["events.idm.auth.>"];

fn nats_url() -> String {
    env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:2224".to_owned())
}

/// 一个用例的投递环境:发布端 + 自己的 durable。
struct Delivery {
    publisher: JetStreamPublisher,
    stream: stream::Stream,
    durable: String,
}

impl Delivery {
    /// 建好流和 durable。durable 先于事件建,所以后面发的一条不漏,历史消息一条不收。
    async fn new(name: &str, subjects: &[&str]) -> Self {
        let publisher = JetStreamPublisher::try_new(&nats_url())
            .await
            .expect("需要跑着的 NATS(先 just up)");
        let client = async_nats::connect(nats_url()).await.unwrap();
        let stream = jetstream::new(client)
            .get_stream("USER_SEARCH_EVENTS")
            .await
            .unwrap();
        let durable = format!("{name}_{}", Uuid::now_v7().simple());
        stream
            .create_consumer(pull::Config {
                durable_name: Some(durable.clone()),
                ack_policy: AckPolicy::Explicit,
                deliver_policy: DeliverPolicy::New,
                filter_subjects: subjects.iter().map(|s| (*s).to_owned()).collect(),
                ack_wait: Duration::from_secs(2),
                ..Default::default()
            })
            .await
            .unwrap();
        Self {
            publisher,
            stream,
            durable,
        }
    }

    /// 发一条原始消息;去重键每次都不同,所以「同一条事件再发一次」真的会再投递一次。
    async fn publish_raw(&self, subject: &str, payload: &[u8]) {
        let event_id = Uuid::now_v7().to_string();
        self.publisher
            .publish(OutboundEvent {
                subject,
                event_id: &event_id,
                payload,
            })
            .await
            .expect("发布");
    }

    /// 按 relay 的信封格式发一条事件。
    async fn publish(&self, schema: &str, event_type: &str, sequence: i64, data: &Value) {
        let envelope = json!({
            "event_id": format!("{schema}-{sequence}"), "schema": schema, "type": event_type,
            "aggregate_id": Uuid::now_v7(), "seq": sequence, "tenant_id": null, "data": data,
        });
        self.publish_raw(
            &format!("events.{schema}.{event_type}"),
            &serde_json::to_vec(&envelope).unwrap(),
        )
        .await;
    }

    async fn publish_event(&self, event: &SequencedIndexEvent) {
        let wire = wire(&event.event);
        self.publish(wire.schema, wire.event_type, event.sequence, &wire.data)
            .await;
    }

    fn consumer<'settings>(&'settings self, url: &'settings str) -> DurableConsumer<'settings> {
        DurableConsumer {
            nats_url: url,
            durable_name: &self.durable,
        }
    }

    async fn start_search(&self, repo: Arc<dyn SearchIndexRepo>) -> Running {
        let projector = Projector::try_new(self.consumer(&nats_url()), repo)
            .await
            .expect("装配 search 投影器");
        let (shutdown, receiver) = watch::channel(false);
        Running {
            shutdown,
            task: tokio::spawn(Arc::new(projector).run(receiver)),
        }
    }

    async fn start_auth(&self, repo: Arc<dyn AuthEventRepo>, bus: AuthEventBus) -> Running {
        let projector = AuthEventProjector::try_new(self.consumer(&nats_url()), repo, Some(bus))
            .await
            .expect("装配登录日志投影器");
        let (shutdown, receiver) = watch::channel(false);
        Running {
            shutdown,
            task: tokio::spawn(Arc::new(projector).run(receiver)),
        }
    }

    /// 还没处理完的条数:(没投递的, 投递了没确认的)。
    async fn backlog(&self) -> (u64, usize) {
        let mut consumer = self
            .stream
            .get_consumer::<pull::Config>(&self.durable)
            .await
            .unwrap();
        let info = consumer.info().await.unwrap();
        (info.num_pending, info.num_ack_pending)
    }

    /// 等到每一条都投递并确认。
    async fn wait_until_settled(&self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let backlog = self.backlog().await;
            if backlog == (0, 0) {
                return;
            }
            assert!(Instant::now() < deadline, "30 秒还没处理完:{backlog:?}");
            tokio_time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn finish(self, running: Running) {
        running.stop().await;
        let _ = self.stream.delete_consumer(&self.durable).await;
    }
}

/// 跑着的投影器。
struct Running {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Running {
    /// 关停,并要求它很快退出(进程关停时只等后台任务 5 秒)。
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        tokio_time::timeout(Duration::from_secs(3), self.task)
            .await
            .expect("关停后投影器应很快退出")
            .expect("投影器不该 panic");
    }
}

// ── search 投影器 ──

/// 给定编号的事件失败若干次之后才成功;另外记下每个编号**第一次成功**的先后。
#[derive(Default)]
struct FlakyIndex {
    inner: InMemorySearchIndexRepo,
    /// 编号 → 还要失败几次。
    failures: Mutex<HashMap<i64, u32>>,
    applied: Mutex<Vec<i64>>,
}

impl FlakyIndex {
    fn failing(sequence: i64, times: u32) -> Self {
        Self {
            failures: Mutex::new(HashMap::from([(sequence, times)])),
            ..Default::default()
        }
    }

    fn heal(&self) {
        self.failures.lock().unwrap().clear();
    }

    /// 这个编号还要失败 → 扣掉一次、报错。
    fn admit(&self, sequence: i64) -> Result<(), AppError> {
        let mut failures = self.failures.lock().unwrap();
        match failures.get_mut(&sequence) {
            Some(left) if *left > 0 => {
                *left -= 1;
                Err(AppError::Internal(anyhow::anyhow!("库暂时不可用")))
            }
            _ => {
                let mut applied = self.applied.lock().unwrap();
                if !applied.contains(&sequence) {
                    applied.push(sequence);
                }
                Ok(())
            }
        }
    }

    fn applied(&self) -> Vec<i64> {
        self.applied.lock().unwrap().clone()
    }
}

#[async_trait]
impl SearchIndexRepo for FlakyIndex {
    async fn apply_user_created(
        &self,
        account: AccountCreated<'_>,
        sequence: i64,
    ) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner.apply_user_created(account, sequence).await
    }

    async fn apply_user_updated(
        &self,
        account: AccountUpdated<'_>,
        sequence: i64,
    ) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner.apply_user_updated(account, sequence).await
    }

    async fn apply_roles_set(
        &self,
        user_id: Uuid,
        roles: &[String],
        sequence: i64,
    ) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner.apply_roles_set(user_id, roles, sequence).await
    }

    async fn apply_user_deleted(&self, user_id: Uuid, sequence: i64) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner.apply_user_deleted(user_id, sequence).await
    }

    async fn apply_profile_updated(
        &self,
        user_id: Uuid,
        display_name: Option<&str>,
        sequence: i64,
    ) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner
            .apply_profile_updated(user_id, display_name, sequence)
            .await
    }

    async fn apply_member_added(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        status: &str,
        roles: &[String],
        added_at: OffsetDateTime,
        sequence: i64,
    ) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner
            .apply_member_added(tenant, user_id, status, roles, added_at, sequence)
            .await
    }

    async fn apply_member_updated(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        status: &str,
        sequence: i64,
    ) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner
            .apply_member_updated(tenant, user_id, status, sequence)
            .await
    }

    async fn apply_member_roles_set(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        roles: &[String],
        sequence: i64,
    ) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner
            .apply_member_roles_set(tenant, user_id, roles, sequence)
            .await
    }

    async fn apply_member_removed(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        sequence: i64,
    ) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner
            .apply_member_removed(tenant, user_id, sequence)
            .await
    }

    async fn apply_tenant_deleted(&self, tenant: TenantId, sequence: i64) -> Result<(), AppError> {
        self.admit(sequence)?;
        self.inner.apply_tenant_deleted(tenant, sequence).await
    }

    /// 一批里有一条该失败 → 整批都不写(不扣次数,留给逐条重来时失败)。
    async fn apply_batch(&self, events: &[SequencedIndexEvent]) -> Result<(), AppError> {
        let failures = self.failures.lock().unwrap().clone();
        if events
            .iter()
            .any(|event| failures.get(&event.sequence).is_some_and(|left| *left > 0))
        {
            return Err(AppError::Internal(anyhow::anyhow!("库暂时不可用")));
        }
        for event in events {
            self.apply(event).await?;
        }
        Ok(())
    }

    async fn rebuild_accounts(&self, rows: &[AccountIndexRow]) -> Result<(), AppError> {
        self.inner.rebuild_accounts(rows).await
    }

    async fn rebuild_members(&self, rows: &[AdminUserIndexRow]) -> Result<(), AppError> {
        self.inner.rebuild_members(rows).await
    }

    async fn get_account(&self, user_id: Uuid) -> Result<Option<AccountIndexRow>, AppError> {
        self.inner.get_account(user_id).await
    }

    async fn get_member(
        &self,
        tenant: TenantId,
        user_id: Uuid,
    ) -> Result<Option<AdminUserIndexRow>, AppError> {
        self.inner.get_member(tenant, user_id).await
    }

    async fn query(
        &self,
        tenant: TenantId,
        filter: &IndexQuery,
        sort: IndexSort,
        order: SortOrder,
        page: &PageParams,
    ) -> Result<IndexQueryResult, AppError> {
        self.inner.query(tenant, filter, sort, order, page).await
    }

    async fn query_accounts(
        &self,
        filter: &IndexQuery,
        sort: IndexSort,
        order: SortOrder,
        page: &PageParams,
    ) -> Result<IndexQueryResult<AccountIndexRow>, AppError> {
        self.inner.query_accounts(filter, sort, order, page).await
    }
}

/// 只属于这一个用例的编号:别的用例发进同一个流的事件也会落到 `FlakyIndex`,编号不能撞。
fn fresh_sequence() -> i64 {
    (Uuid::now_v7().as_u128() % (1 << 61)) as i64
}

/// 几百条随机事件(同一账号连着几条、重投、乱序、整个组织删除)先积压、再消费:读模型和逐条应用的一模一样。
#[tokio::test(flavor = "multi_thread")]
async fn a_backlog_ends_up_like_one_by_one() {
    for (seed, count) in [(11, 1), (12, 2), (13, 200), (14, 731)] {
        let delivery = Delivery::new("backlog", &SEARCH_SUBJECTS).await;
        let world = World::new(12, 3);
        let events = world.random_events(&mut Random::new(seed), count);
        for event in &events {
            delivery.publish_event(event).await;
        }
        let repo = Arc::new(InMemorySearchIndexRepo::new());
        let running = delivery.start_search(repo.clone()).await;
        delivery.wait_until_settled().await;
        delivery.finish(running).await;
        assert_eq!(
            world.rows(repo.as_ref()).await,
            world.expected(&events).await,
            "seed={seed} count={count}"
        );
    }
}

/// 投影器跑着的时候一条一条来(平时的样子):每一条都马上落库,不等凑满一批。
#[tokio::test(flavor = "multi_thread")]
async fn a_single_event_is_not_held_back() {
    let delivery = Delivery::new("single", &SEARCH_SUBJECTS).await;
    let world = World::new(1, 1);
    let repo = Arc::new(InMemorySearchIndexRepo::new());
    let running = delivery.start_search(repo.clone()).await;
    for nth in 1..=3 {
        let event = SequencedIndexEvent {
            sequence: nth,
            event: IndexEvent::ProfileUpdated {
                user_id: world.users[0],
                display_name: Some(format!("第 {nth} 版")),
            },
        };
        let published = Instant::now();
        delivery.publish_event(&event).await;
        while repo
            .get_account(world.users[0])
            .await
            .unwrap()
            .and_then(|row| row.profile_sequence)
            != Some(nth)
        {
            assert!(
                published.elapsed() < Duration::from_secs(1),
                "第 {nth} 条 1 秒内没落库"
            );
            tokio_time::sleep(Duration::from_millis(5)).await;
        }
    }
    delivery.finish(running).await;
}

/// 暂时故障:原地重试,后面的不越过它(越过的话,它重投时会被水位守卫丢掉);成功之后接着往下走,一条不少。
#[tokio::test(flavor = "multi_thread")]
async fn a_transient_failure_is_retried_in_place() {
    let delivery = Delivery::new("transient", &SEARCH_SUBJECTS).await;
    let world = World::new(2, 1);
    let [first_user, second_user] = [world.users[0], world.users[1]];
    let base = fresh_sequence();
    let created = |user_id: Uuid, name: &str| IndexEvent::UserCreated {
        user_id,
        username: name.to_owned(),
        email: None,
        email_verified: false,
        roles: vec![],
        created_at: OffsetDateTime::UNIX_EPOCH,
    };
    let changes = [
        created(first_user, "first"),
        created(second_user, "second"),
        // 这一条先失败两次;它带来的邮箱只有它有,被越过就永远丢了。
        IndexEvent::UserUpdated {
            user_id: first_user,
            username: "first".to_owned(),
            email: Some("first@example.com".to_owned()),
            email_verified: true,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        },
        IndexEvent::RolesSet {
            user_id: first_user,
            roles: vec!["platform_admin".to_owned()],
        },
        IndexEvent::ProfileUpdated {
            user_id: second_user,
            display_name: Some("Second".to_owned()),
        },
    ];
    let events: Vec<SequencedIndexEvent> = (base..)
        .zip(changes)
        .map(|(sequence, event)| SequencedIndexEvent { sequence, event })
        .collect();
    for event in &events {
        delivery.publish_event(event).await;
    }
    let repo = Arc::new(FlakyIndex::failing(base + 2, 2));
    let running = delivery.start_search(repo.clone()).await;
    delivery.wait_until_settled().await;
    delivery.finish(running).await;

    let mine: Vec<i64> = repo
        .applied()
        .into_iter()
        .filter(|sequence| (base..base + 5).contains(sequence))
        .collect();
    assert_eq!(
        mine,
        (base..base + 5).collect::<Vec<_>>(),
        "后面的事件不能越过正在重试的那一条"
    );
    assert_eq!(
        world.rows(repo.as_ref()).await,
        world.expected(&events).await
    );
}

/// 解不开的消息(不是信封 / data 缺字段 / nil 组织):跳过并确认,前后的好消息照常落库。
#[tokio::test(flavor = "multi_thread")]
async fn poison_messages_are_skipped() {
    let delivery = Delivery::new("poison", &SEARCH_SUBJECTS).await;
    let world = World::new(6, 2);
    let events = world.random_events(&mut Random::new(21), 60);
    for (nth, event) in events.iter().enumerate() {
        match nth % 6 {
            1 => {
                delivery
                    .publish_raw("events.idm.user.created", b"not an envelope at all")
                    .await;
            }
            3 => {
                delivery
                    .publish("idm", "user.created", 5, &json!({ "missing": true }))
                    .await;
            }
            5 => {
                let nil_tenant = json!({ "tenant_id": Uuid::nil(), "user_id": world.users[0] });
                delivery
                    .publish("idm", "tenant.member_added", 1_000_000, &nil_tenant)
                    .await;
            }
            // 前向兼容:不认识的类型、与本投影无关的类型,都确认掉、什么也不改。
            _ => {
                delivery
                    .publish("idm", "tenant.created", 1_000_000, &json!({ "slug": "x" }))
                    .await;
            }
        }
        delivery.publish_event(event).await;
    }
    let repo = Arc::new(InMemorySearchIndexRepo::new());
    let running = delivery.start_search(repo.clone()).await;
    delivery.wait_until_settled().await;
    delivery.finish(running).await;
    assert_eq!(
        world.rows(repo.as_ref()).await,
        world.expected(&events).await
    );
}

/// 重试途中关停:马上退出,没做成的和它后面的都不确认;下一个投影器接着处理,最后一条不少。
#[tokio::test(flavor = "multi_thread")]
async fn unfinished_events_are_redelivered_after_a_restart() {
    let delivery = Delivery::new("restart", &SEARCH_SUBJECTS).await;
    // 一条事件一个账号:哪一条被错误地确认掉了,最后就缺哪个账号。
    let world = World::new(6, 1);
    let base = fresh_sequence();
    let events: Vec<SequencedIndexEvent> = (base..)
        .zip(&world.users)
        .map(|(sequence, user_id)| SequencedIndexEvent {
            sequence,
            event: IndexEvent::ProfileUpdated {
                user_id: *user_id,
                display_name: Some(format!("账号 {sequence}")),
            },
        })
        .collect();
    for event in &events {
        delivery.publish_event(event).await;
    }
    let repo = Arc::new(FlakyIndex::failing(base + 2, u32::MAX));
    let running = delivery.start_search(repo.clone()).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !repo.applied().contains(&(base + 1)) {
        assert!(Instant::now() < deadline, "应先做成前两条");
        tokio_time::sleep(Duration::from_millis(20)).await;
    }
    // 等它真的停在第三条上反复重试(1 秒内至少失败过一次)再关停。
    tokio_time::sleep(Duration::from_millis(300)).await;
    running.stop().await;
    assert!(!repo.applied().contains(&(base + 2)), "第三条还没做成");
    assert!(
        delivery.backlog().await.1 >= 4,
        "没做成的 4 条都不能确认(流里还可能夹着别的用例的事件)"
    );

    repo.heal();
    let running = delivery.start_search(repo.clone()).await;
    delivery.wait_until_settled().await;
    delivery.finish(running).await;
    assert_eq!(
        world.rows(repo.as_ref()).await,
        world.expected(&events).await
    );
}

// ── 登录日志投影器 ──

/// 给定编号的事件第一次写入失败(暂时故障),之后成功。
struct FlakyAuditLog {
    inner: InMemoryAuthEventRepo,
    fail_once: Mutex<HashSet<i64>>,
}

#[async_trait]
impl AuthEventRepo for FlakyAuditLog {
    async fn insert(&self, event: &NewAuthEvent) -> Result<bool, AppError> {
        if self.fail_once.lock().unwrap().remove(&event.event_sequence) {
            return Err(AppError::Internal(anyhow::anyhow!("库暂时不可用")));
        }
        self.inner.insert(event).await
    }

    /// 一批里有一条该失败 → 整批都不写(那一条先不算失败过,留给逐条重来时失败)。
    async fn insert_batch(&self, events: &[NewAuthEvent]) -> Result<Vec<bool>, AppError> {
        let fail_once = self.fail_once.lock().unwrap().clone();
        if events
            .iter()
            .any(|event| fail_once.contains(&event.event_sequence))
        {
            return Err(AppError::Internal(anyhow::anyhow!("库暂时不可用")));
        }
        self.inner.insert_batch(events).await
    }

    async fn list(
        &self,
        query: &AuthEventQuery,
        page: PageParams,
    ) -> Result<Page<AuthEventRow>, AppError> {
        self.inner.list(query, page).await
    }

    async fn delete_older_than(&self, cutoff: OffsetDateTime) -> Result<u64, AppError> {
        self.inner.delete_older_than(cutoff).await
    }

    async fn stats(
        &self,
        range: TimeRange,
        exclude: &AuthEventExclusion,
    ) -> Result<AuthStats, AppError> {
        self.inner.stats(range, exclude).await
    }
}

/// 登录成功事件的 data;`request_id` 带上次序,用来认出是哪一条。
fn login(user_id: Uuid, label: &str) -> Value {
    json!({
        "occurred_at": "2026-12-01T10:00:00Z", "channel": "public", "outcome": "success", "user_id": user_id,
        "actor": label, "ip": "10.0.0.1", "request_id": label,
    })
}

/// 收集某个账号的实时推送帧(actor 就是那条事件的标签)。
fn collect_frames(bus: &AuthEventBus, user_id: Uuid) -> Arc<Mutex<Vec<String>>> {
    let frames = Arc::new(Mutex::new(Vec::new()));
    let mut receiver = bus.subscribe();
    let sink = frames.clone();
    tokio::spawn(async move {
        loop {
            match receiver.recv().await {
                Ok(row) if row.user_id == Some(user_id) => {
                    sink.lock().unwrap().push(row.actor.unwrap_or_default());
                }
                Ok(_) => {}
                Err(RecvError::Lagged(count)) => panic!("推送掉了 {count} 帧"),
                Err(RecvError::Closed) => return,
            }
        }
    });
    frames
}

/// 列表里(id 倒序)某个账号的全部事件标签,翻成先后顺序。
async fn labels(repo: &dyn AuthEventRepo, user_id: Uuid) -> Vec<String> {
    let page = repo
        .list(
            &AuthEventQuery {
                user_id: Some(user_id),
                ..Default::default()
            },
            PageParams::Offset {
                page: 1,
                size: 10_000,
                with_total: false,
            },
        )
        .await
        .unwrap();
    let mut labels: Vec<String> = page
        .items
        .into_iter()
        .map(|row| row.actor.unwrap_or_default())
        .collect();
    labels.reverse();
    labels
}

/// 积压里夹着重复编号、解不开的、闭集外的、不认识的类型:每个编号只落一行、只推一帧(先来的那条),先后不变。
#[tokio::test(flavor = "multi_thread")]
async fn audit_backlog_lands_once_and_streams_in_order() {
    let delivery = Delivery::new("audit", &AUTH_SUBJECTS).await;
    let user_id = Uuid::now_v7();
    let base = fresh_sequence();
    let mut expected = Vec::new();
    for nth in 0..300 {
        let label = format!("event-{nth}");
        delivery
            .publish(
                "idm",
                "auth.login_succeeded",
                base + nth,
                &login(user_id, &label),
            )
            .await;
        expected.push(label);
        match nth % 7 {
            1 => {
                // 紧挨着的重投,和隔了很远的重投(内容不同,好认出落库的是先来的那条)
                for sequence in [base + nth, base + nth / 2] {
                    delivery
                        .publish(
                            "idm",
                            "auth.login_succeeded",
                            sequence,
                            &login(user_id, "again"),
                        )
                        .await;
                }
            }
            3 => {
                delivery
                    .publish_raw("events.idm.auth.login_succeeded", b"garbage")
                    .await
            }
            5 => {
                let mut bogus = login(user_id, "bogus");
                bogus["channel"] = json!("totally-bogus");
                delivery
                    .publish("idm", "auth.login_succeeded", base + 10_000 + nth, &bogus)
                    .await;
                delivery
                    .publish(
                        "idm",
                        "auth.from_the_future",
                        base + 20_000 + nth,
                        &login(user_id, "future"),
                    )
                    .await;
            }
            _ => {}
        }
    }
    let repo = Arc::new(InMemoryAuthEventRepo::new());
    let bus = AuthEventBus::new();
    let frames = collect_frames(&bus, user_id);
    let running = delivery.start_auth(repo.clone(), bus).await;
    delivery.wait_until_settled().await;
    delivery.finish(running).await;
    assert_eq!(labels(repo.as_ref(), user_id).await, expected);
    tokio_time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        *frames.lock().unwrap(),
        expected,
        "推送 = 真正落库的,按顺序"
    );
}

/// 暂时故障:失败的那条不确认、不推送,别的照常;重投之后补上,一条不多一条不少。
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_audit_insert_waits_for_redelivery() {
    let delivery = Delivery::new("audit_retry", &AUTH_SUBJECTS).await;
    let user_id = Uuid::now_v7();
    let base = fresh_sequence();
    for nth in 0..10 {
        delivery
            .publish(
                "idm",
                "auth.login_succeeded",
                base + nth,
                &login(user_id, &format!("event-{nth}")),
            )
            .await;
    }
    let repo = Arc::new(FlakyAuditLog {
        inner: InMemoryAuthEventRepo::new(),
        fail_once: Mutex::new(HashSet::from([base + 4])),
    });
    let bus = AuthEventBus::new();
    let frames = collect_frames(&bus, user_id);
    let running = delivery.start_auth(repo.clone(), bus).await;
    delivery.wait_until_settled().await;
    delivery.finish(running).await;
    tokio_time::sleep(Duration::from_millis(100)).await;
    let expected: Vec<String> = [0, 1, 2, 3, 5, 6, 7, 8, 9, 4]
        .map(|nth| format!("event-{nth}"))
        .to_vec();
    assert_eq!(
        *frames.lock().unwrap(),
        expected,
        "失败的那条先让后面的走,重投之后再推"
    );
    assert_eq!(labels(repo.as_ref(), user_id).await, expected);
}
