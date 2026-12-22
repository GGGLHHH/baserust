//! JetStream 发布端 —— durable events(P1)的投递通道,relay(P3)拉 [`crate::infra::outbox::OutboxSource`]
//! 后调本模块发布。**与 `src/features/widget/adapters/bus.rs` 的 `NatsEventBus` 是两条平行路径,互不复用**:
//! 那条是 core NATS、fire-and-forget、无回放(SSE 场景够用);这条要durable(consumer 可回放)+
//! server 端去重(`Nats-Msg-Id`),所以上 JetStream —— 语义不同,故意不共享抽象。
//!
//! stream 名 `USER_SEARCH_EVENTS`,收敛 idm/app 两个 schema 的 outbox 事件(subject 前缀
//! `events.idm.>` / `events.app.>`,与 `outbox::build_outbox_item` 拼的 subject 对齐)。

use std::time::Duration;

use anyhow::Context;
use async_nats::jetstream::stream::Config as StreamConfig;
use async_nats::{HeaderMap, jetstream};
use async_trait::async_trait;

use crate::infra::outbox::{EventPublisher, OutboundEvent};

/// JetStream 流名。relay/projector 读同一个流,名字只在这定义一处。
pub(crate) const STREAM_NAME: &str = "USER_SEARCH_EVENTS";

/// 投影器要绑定的 durable pull consumer(`Projector::try_new` / `AuthEventProjector::try_new` 的入参):
/// 两个字符串按名字区分,不靠参数位置。
#[derive(Clone, Copy, Debug)]
pub struct DurableConsumer<'settings> {
    /// NATS 地址(`NATS_URL`)。
    pub nats_url: &'settings str,
    /// durable 名(同名即复用服务端已有的消费进度)。
    pub durable_name: &'settings str,
}

/// 保留窗口:7 天(P1 只保证近期可回放追赶;更长留给下游自己落地存储)。
const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// 流最多占多少磁盘,满了丢最旧的。流和数据库在同一块盘上,不封顶的话事件猛增时会把盘写满、连数据库一起停。
/// 正常几秒就消费完,要积压约 1 GB 才会丢。丢了的账号目录 / 成员索引用 `rebuild_search` 补;登录日志和项目自己的消费者
/// (如新账号的初始化)它补不了,要把发件箱(留 7 天)里那段的 `published_at` 改回 null 重发。
const MAX_BYTES: i64 = 1024 * 1024 * 1024;

/// server 端去重窗口:同一 `Nats-Msg-Id` 在此窗口内重复 publish 只落一次 —— relay 崩溃重试的安全网。
const DUPLICATE_WINDOW: Duration = Duration::from_secs(120);

/// JetStream 发布端。持有 `Context`(内部即 `Client` 的 Arc 句柄,廉价 Clone)。
pub struct JetStreamPublisher {
    context: jetstream::Context,
}

impl JetStreamPublisher {
    /// 启动期连接 + **幂等** ensure stream,fail-fast(同 `NatsEventBus::try_new` 的哲学:
    /// NATS 挂着进程起不来,好过带着一个连不上的发布端悄悄跑)。
    /// 流已存在就把配置更新成这里写的(改了保留窗口、上限,重启即生效),重复执行结果一样 —— 多进程/重启并发调用安全。
    pub async fn try_new(nats_url: &str) -> anyhow::Result<Self> {
        let client = async_nats::connect(nats_url)
            .await
            .with_context(|| format!("连接 NATS 失败: {nats_url}"))?;
        let context = jetstream::new(client);
        let config = StreamConfig {
            name: STREAM_NAME.to_owned(),
            subjects: vec!["events.idm.>".to_owned(), "events.app.>".to_owned()],
            max_age: MAX_AGE,
            max_bytes: MAX_BYTES,
            duplicate_window: DUPLICATE_WINDOW,
            ..Default::default()
        };
        if let Err(error) = context.create_or_update_stream(config).await {
            // 流在、只是配置没更新成(比如磁盘剩的不够 NATS 预留 1 GB):照旧能用,不因此让整个服务起不来。
            context
                .get_stream(STREAM_NAME)
                .await
                .with_context(|| format!("ensure JetStream 流 {STREAM_NAME} 失败: {error}"))?;
            tracing::warn!(%error, "更新 JetStream 流 {STREAM_NAME} 的配置失败,沿用现有配置");
        }
        Ok(Self { context })
    }

    /// 发布一条事件到 `event.subject`,带 `Nats-Msg-Id: event.event_id`(server 端去重键)。
    /// **等 ack**(而非 fire-and-forget):relay 要确认服务端已持久化才能推进水位线 /
    /// `mark_published`,发丢了下一轮还得能重投 —— 与 widget 那条总线的契约不同。
    pub async fn publish(&self, event: OutboundEvent<'_>) -> anyhow::Result<()> {
        let OutboundEvent {
            subject,
            event_id,
            payload,
        } = event;
        let mut headers = HeaderMap::new();
        headers.insert("Nats-Msg-Id", event_id);
        self.context
            .publish_with_headers(subject.to_owned(), headers, payload.to_vec().into())
            .await
            .with_context(|| format!("发布事件失败(subject={subject})"))?
            .await
            .with_context(|| format!("等待 JetStream ack 失败(subject={subject})"))?;
        Ok(())
    }
}

/// relay(`OutboxRelay`)靠这个 trait 脱离具体客户端单测;此处只转调上面的 inherent 方法。
#[async_trait]
impl EventPublisher for JetStreamPublisher {
    async fn publish(&self, event: OutboundEvent<'_>) -> anyhow::Result<()> {
        JetStreamPublisher::publish(self, event).await
    }
}
