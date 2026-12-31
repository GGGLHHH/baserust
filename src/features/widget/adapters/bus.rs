//! widget 事件总线端口的**跨实例实现**:发布走外部 broker(NATS / PG NOTIFY),收回来的事件在进程内分发。
//! 单实例的内存实现在 `memory_event_bus`。
//!
//! **选择链(IoC,组合根 `AppState::try_new` 装配)**:`NATS_URL` 设了 → NATS(多实例默认);没设但有 app pool →
//! PG(已有 PG 不加组件的退路);都没有 → 内存总线(单实例兜底)。
//! 契约见 `ports::EventBus`(fire-and-forget、best-effort 无回放、按租户分发、掉队跳过)。
//!
//! **每个进程只订阅一份**:broker 那头的事件由一个后台任务([`BrokerEventBus::run`],经 `Supervisor` 起)收进来、解析一次,
//! 再由 [`MemoryEventBus`] 按租户分给各条 SSE 连接。解析次数不随连接数翻倍;别的租户的事件不会唤醒这条连接;
//! 走 PG 时也只占一条 `LISTEN` 连接,而且不从请求路径的池里拿。
//!
//! 负载格式 = HTTP 线格式 `adapters::http::dto::WidgetEvent`(SSE 帧与总线负载同一线格式):
//! 发布时领域事件 → DTO → JSON,收的时候反向,出这个文件的一律是领域事件。
//! **租户随负载走**(`tenant_id` 字段):外部的频道 / subject 不分租户(租户是运行期数据,频道是部署期常量),进了进程才按它分;
//! 负载里租户缺失 / 是 nil → 当坏 payload 跳过,绝不当成任何租户的事件。

use std::sync::Arc;
use std::time::Duration;

use async_nats::Client;
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::stream::{self, BoxStream};
use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::{Acquire, Connection, PgPool};
use tokio::sync::watch;
use tokio::time;

use super::http::dto::WidgetEvent as Wire;
use crate::features::widget::memory_event_bus::MemoryEventBus;
use crate::features::widget::ports::{EventBus, EventSubscription};
use crate::features::widget::widget_event::WidgetEvent;
use crate::infra::pg::PoolTuning;
use crate::infra::telemetry;
use crate::kernel::app_error::AppError;
use crate::kernel::tenant_id::TenantId;

/// 一种 broker 要会的两件事:发出去、收回来。
#[async_trait]
trait Broker: Send + Sync {
    /// 把一份负载发给所有实例(包括自己)。
    async fn send(&self, payload: String) -> anyhow::Result<()>;

    /// 开始收,返回之后发布的都收得到。流结束或出错 = 断了,要重新 `receive`。
    ///
    /// 断开期间的事件补不回来,所以断了就该让总线知道,别自己悄悄接上、装作没断过。NATS 的客户端做不到(它自己重连,窗口里的丢了就
    /// 丢了),PG 做得到。
    async fn receive(&self) -> anyhow::Result<BoxStream<'static, anyhow::Result<Bytes>>>;
}

/// 每条订阅最多攒多少条没读的;再多就掉队:跳过最旧的,不断流。和 async-nats 给每条订阅的默认缓冲一样大:批量改一万行就是一万条
/// 事件,一直在读的人也要一会儿才读得完。空着不占内存,攒着的只是指针(同租户的订阅共用同一份事件)。
const SUBSCRIBER_BACKLOG: usize = 65_536;

/// 上游断了之后,隔多久再试。
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// 经外部 broker 跨实例扇出的事件总线。
pub struct BrokerEventBus {
    broker: Box<dyn Broker>,
    /// 进程内的分发:后台任务收到的事件从这里分给各个订阅者。
    local: MemoryEventBus,
    /// 后台任务此刻是不是在收。
    receiving: watch::Sender<bool>,
}

impl BrokerEventBus {
    fn new(broker: impl Broker + 'static) -> Self {
        Self {
            broker: Box::new(broker),
            local: MemoryEventBus::new_with_capacity(SUBSCRIBER_BACKLOG),
            receiving: watch::Sender::new(false),
        }
    }

    /// 走 `pg_notify` / `LISTEN`(已有 PG、不想加 broker 时的多实例退路)。用给定的连接池发布;监听另开一条专用连接,
    /// 连接参数和池里的一样。
    #[must_use]
    pub fn new_with_postgres(pool: PgPool) -> Self {
        Self::new(PgNotify(pool))
    }

    /// 走 core NATS(多实例的默认后端)。启动期连接,fail-fast(NATS 挂着进程起不来 —— 同 DB pool 的哲学);之后客户端自动重连。
    pub async fn try_new_with_nats(url: &str) -> anyhow::Result<Self> {
        use anyhow::Context;

        let client = async_nats::connect(url)
            .await
            .with_context(|| format!("连接 NATS 失败: {url}"))?;
        Ok(Self::new(Nats(client)))
    }

    /// 后台任务:把 broker 那头的事件收进来分发,循环到 `shutdown` 置位为止。**不跑它,订阅者什么也收不到。**
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let receive_forever = async {
            loop {
                if let Err(error) = self.receive_until_broken().await {
                    tracing::warn!(error = %format!("{error:#}"), "收不到 widget 事件,稍后重连");
                }
                time::sleep(RECONNECT_DELAY).await;
            }
        };
        tokio::select! {
            () = receive_forever => {}
            _ = shutdown.wait_for(|stopping| *stopping) => {}
        }
    }

    /// 开始收,一直收到上游断掉(`Err`,或者客户端自己关闭 → `Ok`)。
    async fn receive_until_broken(&self) -> anyhow::Result<()> {
        let mut payloads = self.broker.receive().await?;
        let _receiving = Receiving::new(self);
        while let Some(payload) = payloads.next().await {
            // 坏 payload(未来版本混发 / 人为发的):跳过,不断流。
            if let Some(event) = decode(serde_json::from_slice(&payload?)) {
                self.local.publish(event).await;
                telemetry::task_ran("widget_event_receiver", None);
            }
        }
        Ok(())
    }
}

/// 「正在收」的标记。丢掉它(上游断了、关停)就不再是了,现有的订阅一起结束 —— SSE 流跟着结束,浏览器重连后会重新拉一遍列表;
/// 装作还活着的话,漏掉的事件没人知道。
struct Receiving<'a>(&'a BrokerEventBus);

impl<'a> Receiving<'a> {
    fn new(bus: &'a BrokerEventBus) -> Self {
        bus.receiving.send_replace(true);
        Self(bus)
    }
}

impl Drop for Receiving<'_> {
    fn drop(&mut self) {
        self.0.receiving.send_replace(false);
        self.0.local.disconnect_all();
    }
}

#[async_trait]
impl EventBus for BrokerEventBus {
    async fn publish(&self, event: WidgetEvent) {
        let payload = match serde_json::to_string(&Wire::from(event)) {
            Ok(json) => json,
            Err(error) => {
                tracing::warn!(error = %error, "widget 事件序列化失败,丢弃");
                return;
            }
        };
        if let Err(error) = self.broker.send(payload).await {
            // fire-and-forget 契约:失败只落日志,绝不上抛影响写操作。
            tracing::warn!(error = %format!("{error:#}"), "widget 事件发布失败");
        }
    }

    async fn subscribe(&self, tenant: TenantId) -> Result<Box<dyn EventSubscription>, AppError> {
        // 先登记、再确认上游在收:反过来的话,两步之间上游断了又连上,这条订阅会漏一段还不知道。
        let subscription = self.local.subscribe(tenant).await?;
        // 刚启动或正在重连就等一会儿;等不到 = broker 不可用 → 503,和取不到数据库连接时等一样久、报一样的错。
        let mut receiving = self.receiving.subscribe();
        let ready = receiving.wait_for(|receiving| *receiving);
        match time::timeout(PoolTuning::REQUEST_ACQUIRE_TIMEOUT, ready).await {
            Ok(Ok(_)) => Ok(subscription),
            Ok(Err(_)) | Err(_) => Err(AppError::Unavailable),
        }
    }
}

/// 总线负载 → 领域事件。形状不对(serde 失败)或租户非法(nil)→ `None`(落 warn,跳过)。
fn decode(parsed: Result<Wire, serde_json::Error>) -> Option<WidgetEvent> {
    match parsed.map(WidgetEvent::try_from) {
        Ok(Ok(event)) => Some(event),
        Ok(Err(error)) => {
            tracing::warn!(error = ?error, "widget 事件 payload 租户非法,跳过");
            None
        }
        Err(error) => {
            tracing::warn!(error = %error, "widget 事件 payload 非法,跳过");
            None
        }
    }
}

// ── PG:pg_notify / LISTEN ──
// 注意:发布走**自己的 pool 连接、独立 autocommit**,不在任何调用方事务里 ——
// 正确性来自 service 只在写成功后 publish。要"回滚不发幽灵事件"的事务性投递,
// 必须在写操作**同一事务连接**上 NOTIFY,本实现不做(需要时把 publish 挪进 repo 事务)。

/// 信任边界:NOTIFY 频道是**数据库级**(不受 schema/search_path 隔离),同库任何 role 都能
/// NOTIFY 本频道,订阅侧只校验形状(serde)不校验来源 —— 能连本库执行 SQL 即视为可信。
/// 事件仅 UI 提示、不回写状态,伪造后果止于展示;要跨信任域投递,换带鉴权的外部 broker。
const CHANNEL: &str = "widget_events";

/// 监听的连接闲了这么久,就问一声它还在不在。
const PING_IDLE_AFTER: Duration = Duration::from_secs(15);

/// 问了这么久没有回应,当它断了。
const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// 持请求路径的池:发布用它,监听照它的连接参数另开一条。
struct PgNotify(PgPool);

#[async_trait]
impl Broker for PgNotify {
    async fn send(&self, payload: String) -> anyhow::Result<()> {
        // ponytail: NOTIFY payload 上限 8000 字节(widget 事件几百字节,富余);超限升级路径 = 只发 id、订阅方回查。
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CHANNEL)
            .bind(payload)
            .execute(&self.0)
            .await?;
        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<BoxStream<'static, anyhow::Result<Bytes>>> {
        // LISTEN 要一直占着一条连接:从请求路径的池里拿,那个池就永远少一条(`DB_POOL_MAX=1` 时一条都不剩)。所以另开一条,
        // 放在只有它的池里(PgListener 只认池),不按空闲时间、存活时间回收。接收流丢掉,连接跟着关。
        let listen_pool = PgPoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .acquire_timeout(PoolTuning::REQUEST_ACQUIRE_TIMEOUT)
            .connect_lazy_with(self.0.connect_options().as_ref().clone());
        let mut listener = PgListener::connect_with(&listen_pool).await?;
        listener.listen(CHANNEL).await?;
        // 断了不许它自己重连:断开期间的事件丢了,得有人知道。
        listener.eager_reconnect(false);
        let payloads = stream::try_unfold(listener, async |mut listener| {
            let payload = next_payload(&mut listener).await?;
            Ok(Some((payload, listener)))
        });
        Ok(payloads.boxed())
    }
}

/// 等下一条通知;连接断了 → `Err`。
///
/// 断开不一定有动静:中间的 NAT、负载均衡把闲久了的连接悄悄丢掉,两头都还以为连着,只是再也收不到东西。所以闲着的时候隔一会儿 ping
/// 一下,这样连接也不至于闲到被丢。
async fn next_payload(listener: &mut PgListener) -> anyhow::Result<Bytes> {
    use anyhow::Context;

    loop {
        // 超时了再来不会丢通知:`try_recv` 读到一半的留在连接的缓冲里,ping 期间到的也攒着。
        if let Ok(received) = time::timeout(PING_IDLE_AFTER, listener.try_recv()).await {
            let notification = received?.context("监听的连接断了")?;
            return Ok(Bytes::copy_from_slice(notification.payload().as_bytes()));
        }
        let connection = Acquire::acquire(&mut *listener).await?;
        time::timeout(PING_TIMEOUT, connection.ping())
            .await
            .context("监听的连接没有回应")??;
    }
}

// ── NATS:多实例扇出的**默认后端**(选择链最高优先;生产常态用外部 broker)──
// core NATS(非 JetStream):语义与其余实现同契约 —— best-effort、无回放;
// 要持久化/回放/消费组上 JetStream,是另一个范式(事件表+游标的 broker 版)。

/// NATS subject(点分层级是 NATS 惯例;将来 `widget.*` 通配订阅留给消费方)。
const SUBJECT: &str = "widget.events";

/// ponytail: 脚手架连**无鉴权** NATS(compose 默认,内网/开发);网络可达即可发/订。
/// 跨信任域部署给 NATS 配 token/nkey(`ConnectOptions`)+ TLS。
struct Nats(Client);

#[async_trait]
impl Broker for Nats {
    async fn send(&self, payload: String) -> anyhow::Result<()> {
        // 入客户端发送缓冲即返回(自动 flush)。
        self.0.publish(SUBJECT, payload.into()).await?;
        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<BoxStream<'static, anyhow::Result<Bytes>>> {
        // 断线由 Client 自动重连、订阅存续(窗口内丢事件,best-effort);流结束说明客户端已关闭。
        let messages = self.0.subscribe(SUBJECT).await?;
        Ok(messages.map(|message| Ok(message.payload)).boxed())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures_util::stream;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use uuid::Uuid;

    use super::*;

    /// 假 broker:发出去的原样回到当前的接收流。测试可以掐断那条流,也可以让它连不上。
    #[derive(Clone, Default)]
    struct FakeBroker(Arc<FakeState>);

    #[derive(Default)]
    struct FakeState {
        /// 连得上的话,一共开过几条接收流。
        receives: AtomicUsize,
        /// 当前接收流的入口。
        upstream: Mutex<Upstream>,
    }

    #[derive(Default)]
    enum Upstream {
        #[default]
        Idle,
        Open(mpsc::UnboundedSender<anyhow::Result<Bytes>>),
        Down,
    }

    impl FakeBroker {
        /// 掐断当前的接收流;`then` = 之后的样子(连得上 / 连不上)。
        fn break_upstream(&self, then: Upstream) {
            let mut upstream = self.0.upstream.lock().unwrap();
            if let Upstream::Open(sender) = &*upstream {
                sender.send(Err(anyhow::anyhow!("断了"))).unwrap();
            }
            *upstream = then;
        }

        fn receives(&self) -> usize {
            self.0.receives.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Broker for FakeBroker {
        async fn send(&self, payload: String) -> anyhow::Result<()> {
            if let Upstream::Open(sender) = &*self.0.upstream.lock().unwrap() {
                sender.send(Ok(payload.into()))?;
            }
            Ok(())
        }

        async fn receive(&self) -> anyhow::Result<BoxStream<'static, anyhow::Result<Bytes>>> {
            let mut upstream = self.0.upstream.lock().unwrap();
            anyhow::ensure!(!matches!(*upstream, Upstream::Down), "连不上");
            let (sender, receiver) = mpsc::unbounded_channel();
            *upstream = Upstream::Open(sender);
            self.0.receives.fetch_add(1, Ordering::SeqCst);
            Ok(stream::unfold(receiver, async |mut receiver| {
                Some((receiver.recv().await?, receiver))
            })
            .boxed())
        }
    }

    /// 起一个总线和它的后台任务;`shutdown` 置位让任务收尾。
    struct Running {
        broker: FakeBroker,
        bus: Arc<BrokerEventBus>,
        shutdown: watch::Sender<bool>,
        task: JoinHandle<()>,
    }

    fn start(broker: FakeBroker) -> Running {
        let bus = Arc::new(BrokerEventBus::new(broker.clone()));
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(bus.clone().run(receiver));
        Running {
            broker,
            bus,
            shutdown,
            task,
        }
    }

    fn fresh_tenant() -> TenantId {
        TenantId::try_new(Uuid::now_v7()).unwrap()
    }

    fn deleted(tenant_id: TenantId) -> WidgetEvent {
        WidgetEvent::Deleted {
            tenant_id,
            id: Uuid::now_v7(),
            created_by: None,
        }
    }

    /// 不管开了多少条 SSE,上游只订阅一份;同租户的订阅者拿到的是同一份事件(只解析了一次),别的租户的一条都没有。
    #[tokio::test(start_paused = true)]
    async fn every_subscriber_shares_one_upstream_subscription() {
        let running = start(FakeBroker::default());
        let tenants = [fresh_tenant(), fresh_tenant()];
        let mut subscriptions = Vec::new();
        for i in 0..50 {
            let tenant = tenants[i % 2];
            let subscription = running.bus.subscribe(tenant).await.unwrap();
            subscriptions.push((tenant, subscription));
        }
        let events = tenants.map(deleted);
        for event in &events {
            running.bus.publish(event.clone()).await;
        }

        let mut received = Vec::new();
        for (tenant, subscription) in &mut subscriptions {
            let event = subscription.recv().await.unwrap();
            assert_eq!(event.tenant_id(), *tenant);
            let nothing_more = time::timeout(Duration::from_secs(60), subscription.recv()).await;
            assert!(nothing_more.is_err(), "别的租户的事件不该送来");
            received.push(event);
        }
        assert_eq!(running.broker.receives(), 1);
        for pair in received.windows(3) {
            assert!(Arc::ptr_eq(&pair[0], &pair[2]), "同租户的应是同一份");
        }
    }

    /// 上游断了:现有的流结束(不装作还活着);自动重连之后重新订阅照常。
    #[tokio::test(start_paused = true)]
    async fn a_broken_upstream_ends_the_streams_and_is_reopened() {
        let running = start(FakeBroker::default());
        let tenant = fresh_tenant();
        let mut subscription = running.bus.subscribe(tenant).await.unwrap();
        running.broker.break_upstream(Upstream::Idle);
        assert!(subscription.recv().await.is_none(), "流应该结束");

        let mut again = running.bus.subscribe(tenant).await.unwrap();
        assert_eq!(running.broker.receives(), 2);
        let event = deleted(tenant);
        running.bus.publish(event.clone()).await;
        assert_eq!(again.recv().await.as_deref(), Some(&event));
    }

    /// 一次来很多(批量改一万行就是一万条),读的人还没开始读:都攒着,按顺序一条不少。
    #[tokio::test(start_paused = true)]
    async fn a_burst_waits_for_a_slow_reader() {
        let running = start(FakeBroker::default());
        let tenant = fresh_tenant();
        let mut subscription = running.bus.subscribe(tenant).await.unwrap();
        let events: Vec<WidgetEvent> = (0..20_000).map(|_| deleted(tenant)).collect();
        for event in &events {
            running.bus.publish(event.clone()).await;
        }
        // 时钟停着,别的任务都没事可做了才会往前走 —— 睡醒的时候已经全部分发完了。
        time::sleep(Duration::from_secs(1)).await;
        for event in &events {
            let received = time::timeout(Duration::from_secs(1), subscription.recv()).await;
            assert_eq!(received.expect("一条都不该丢").as_deref(), Some(event));
        }
    }

    /// broker 一直连不上:订阅等一会儿就报「不可用」(503),不给一条永远收不到东西的流;恢复之后订阅成功。
    #[tokio::test(start_paused = true)]
    async fn subscribing_fails_while_the_broker_is_down() {
        let broker = FakeBroker::default();
        broker.break_upstream(Upstream::Down);
        let running = start(broker);
        let started = time::Instant::now();
        let refused = running.bus.subscribe(fresh_tenant()).await;
        assert!(matches!(refused, Err(AppError::Unavailable)));
        assert_eq!(started.elapsed(), PoolTuning::REQUEST_ACQUIRE_TIMEOUT);

        running.broker.break_upstream(Upstream::Idle);
        assert!(running.bus.subscribe(fresh_tenant()).await.is_ok());
    }

    /// 关停:后台任务马上返回,现有的流一起结束。
    #[tokio::test(start_paused = true)]
    async fn shutdown_stops_receiving_and_ends_the_streams() {
        let running = start(FakeBroker::default());
        let mut subscription = running.bus.subscribe(fresh_tenant()).await.unwrap();
        running.shutdown.send(true).unwrap();
        running.task.await.unwrap();
        assert!(subscription.recv().await.is_none());
    }
}
