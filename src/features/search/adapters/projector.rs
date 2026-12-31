//! projector(**驱动侧适配器**)—— JetStream durable pull consumer:解 P1 的 envelope(`infra::outbox::build_outbox_item`
//! 造的 `{event_id,schema,type,aggregate_id,seq,data}`)→ 按 `type` 路由到 [`SearchIndexRepo`] 对应的
//! 守卫 upsert → 成功才 ack(失败留给 JetStream 重投,幂等靠 repo 的 seq 水位吸收)。有积压时一批事件一个事务,
//! 整批失败退回逐条。
//!
//! [`Projector::apply_message`] 是纯路由逻辑,不碰 NATS —— 单测入口;`connect`/`run` 是唯一接 NATS 的地方。

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use async_nats::jetstream::consumer::{AckPolicy, Consumer, pull};
use async_nats::jetstream::{self, AckKind, Message};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use tokio::sync::watch;
// 别名:本文件还用着 `time` crate(`OffsetDateTime`)。
use tokio::time as tokio_time;
use tracing::Instrument;
use uuid::Uuid;

use crate::features::search::index_event::{IndexEvent, SequencedIndexEvent};
use crate::features::search::search_index_repo::SearchIndexRepo;
use crate::infra::jet_stream_publisher::{DurableConsumer, STREAM_NAME};
use crate::infra::message_batches::MessageBatches;
use crate::infra::monitor::ProjectorOutcome;
use crate::infra::telemetry;
use crate::kernel::app_error::AppError;
use crate::kernel::tenant_id::TenantId;

/// P1 envelope 的 wire 形状(见 `infra::outbox::build_outbox_item`),只声明本投影器读的字段(`event_id` /
/// `schema` / `aggregate_id` 等由 serde 忽略)。`data` 按 `r#type` 分支再解。
/// `tenant_id`(多租户)只有租户事件带;`user.*` / `profile.*` 没有,本投影器也不依赖它 —— 成员事件
/// 用 `data.tenant_id`(payload 是权威,信封上那份是它的拷贝)。
#[derive(Debug, Deserialize)]
struct Envelope {
    r#type: String,
    seq: i64,
    data: serde_json::Value,
}

/// 订阅的主题:idm 账号事件 + idm 租户 / 成员事件 + app 资料事件。**排除 events.idm.auth.>**(auth_audit
/// projector 的域,同一 stream 平行消费)。
const FILTER_SUBJECTS: [&str; 3] = ["events.idm.user.>", "events.idm.tenant.>", "events.app.>"];

#[derive(Debug, Deserialize)]
struct UserCreatedData {
    user_id: Uuid,
    username: String,
    email: Option<String>,
    email_verified: bool,
    roles: Vec<String>,
    created_at: OffsetDateTime,
}

/// `updated_at` = 改完后的账号更新时间(idm 0.11 起带;更早的事件没有 → 用事件时间)。
#[derive(Debug, Deserialize)]
struct UserUpdatedData {
    user_id: Uuid,
    username: String,
    email: Option<String>,
    email_verified: bool,
    #[serde(default)]
    updated_at: Option<OffsetDateTime>,
}

#[derive(Debug, Deserialize)]
struct RolesSetData {
    user_id: Uuid,
    roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DeletedData {
    user_id: Uuid,
}

#[derive(Debug, Deserialize)]
struct ProfileUpdatedData {
    user_id: Uuid,
    display_name: Option<String>,
}

/// `tenant.member_*` 的 data(idm `member_payload`):`status` / `roles` 视事件类型可缺;`added_at` 只有
/// `member_added` 带(idm 0.11 起;更早的事件没有 → 用事件时间)。
/// `tenant_id` 反序列化成 `TenantId`:nil → 解析失败 → 毒消息(nil 永远不是合法租户)。
#[derive(Debug, Deserialize)]
struct MemberData {
    tenant_id: TenantId,
    user_id: Uuid,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    roles: Option<Vec<String>>,
    #[serde(default)]
    added_at: Option<OffsetDateTime>,
}

/// `tenant.deleted` 的 data(只用得上 tenant_id)。
#[derive(Debug, Deserialize)]
struct TenantData {
    tenant_id: TenantId,
}

/// 成员事件里缺 status 时的默认(`member_added` 一定带;老格式兜底)。
const DEFAULT_MEMBER_STATUS: &str = "active";

/// 多久给手上的消息续一次 ack 期限。要比存量 durable 的 ack_wait(服务端默认 30s)短。
const PROGRESS_INTERVAL: Duration = Duration::from_secs(15);

/// JetStream durable pull consumer + 投影仓储。持有装配好的 consumer 句柄,`run` 消费到停。
pub struct Projector {
    /// durable 消费者名(指标 / 链路标签)。
    name: String,
    consumer: Consumer<pull::Config>,
    repo: Arc<dyn SearchIndexRepo>,
}

/// `apply_message` 的失败分类 —— 决定 ack 与否。
#[derive(Debug)]
enum ApplyError {
    /// **毒消息**:载荷永远无法投影(envelope 或 data 反序列化失败,如流里混入非本格式的消息)。
    /// 重投多少次都还是解不了 → **ack 跳过**(记 warn),否则死循环挤爆 max-ack-pending。
    /// 语义丢失由重建 bin 从源头补(投影是去规范化读模型,非真相源)。
    Poison(String),
    /// **暂时故障**:repo/DB 写失败(如库瞬时不可用)。是可恢复的 → **不 ack、等重投**,
    /// 幂等靠 repo 的 seq 水位吸收。不设 max-deliver:at-least-once 要无限重试到库恢复,绝不丢真事件。
    Transient(AppError),
}

impl Projector {
    /// 连 NATS + 绑定/创建 durable pull consumer(ack 显式)。`get_or_create_consumer` 幂等
    /// ——durable 已存在则直接绑定,不比对/不覆盖配置(与 `JetStreamPublisher::try_new` 同哲学)。
    pub async fn try_new(
        consumer: DurableConsumer<'_>,
        repo: Arc<dyn SearchIndexRepo>,
    ) -> anyhow::Result<Self> {
        use anyhow::Context;

        let DurableConsumer {
            nats_url,
            durable_name,
        } = consumer;

        let client = async_nats::connect(nats_url)
            .await
            .with_context(|| format!("连接 NATS 失败: {nats_url}"))?;
        let jetstream_context = jetstream::new(client);
        let stream = jetstream_context
            .get_stream(STREAM_NAME)
            .await
            .with_context(|| format!("获取 JetStream 流 {STREAM_NAME} 失败"))?;
        let desired = pull::Config {
            durable_name: Some(durable_name.to_owned()),
            ack_policy: AckPolicy::Explicit,
            // 只订阅本 projector 的域(见 FILTER_SUBJECTS);auth.* 归 auth_audit projector。
            filter_subjects: FILTER_SUBJECTS.iter().map(|s| (*s).to_owned()).collect(),
            // 盖过 run() 退避梯子的单次最长 sleep(512s)。存量 durable 的配置见下方的更新兜底;
            // run() 的退避另切 ≤15s 片、每片发 AckKind::Progress 续期。
            ack_wait: Duration::from_secs(600),
            ..Default::default()
        };
        let mut consumer = stream
            .get_or_create_consumer(durable_name, desired.clone())
            .await
            .with_context(|| format!("创建/绑定 durable consumer {durable_name} 失败"))?;
        // get_or_create 对已存在的 durable 只绑定、不更新配置。多租户之前建的 durable 只过滤
        // user.> / app.>,收不到 tenant.*(成员索引就永远是空的)→ 过滤主题不一致时更新它(NATS 2.10+
        // 允许改 filter_subjects)。没设过滤的老 durable 本就收全量,不动(auth.* 在 apply_message 顶部跳过)。
        let current = &consumer.cached_info().config;
        let has_filter = !current.filter_subjects.is_empty() || !current.filter_subject.is_empty();
        if has_filter && current.filter_subjects != desired.filter_subjects {
            match stream.update_consumer(desired).await {
                Ok(updated) => {
                    tracing::info!(
                        durable = durable_name,
                        "projector durable 的过滤主题已更新(加 tenant.*)"
                    );
                    consumer = updated;
                }
                Err(error) => tracing::warn!(
                    error = %error,
                    durable = durable_name,
                    "更新 projector durable 的过滤主题失败:收不到 tenant.* 事件,成员索引要靠 rebuild_search 回填"
                ),
            }
        }
        Ok(Self {
            name: durable_name.to_owned(),
            consumer,
            repo,
        })
    }

    /// 后台循环:拉消息(到手几条算几条,见 [`MessageBatches`])→ 应用 → 成功 ack,失败留待重投;`shutdown` 置位即退出。
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut batches = match MessageBatches::try_new(&self.consumer).await {
            Ok(batches) => batches,
            Err(error) => {
                tracing::warn!(error = %error, "projector 无法建立消息流,由看管者稍后重启");
                return;
            }
        };

        let mut pending_tick = tokio_time::interval(telemetry::CONSUMER_INFO_INTERVAL);
        loop {
            if *shutdown.borrow() {
                break;
            }

            tokio::select! {
                _ = pending_tick.tick() => {
                    telemetry::record_consumer_pending(&self.consumer, &self.name).await;
                }
                maybe = batches.next() => {
                    // 流自己结束 = 连接没了:返回,由看管者(app::supervisor)重启、重新建流。
                    let Some(messages) = maybe else { break };
                    self.process(&messages, &mut shutdown).await;
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    /// 处理一次取到手的消息:不止一条就整批应用(一个事务),失败再退回一条一条来 —— 哪一条重试、哪一条跳过,都由逐条那条路
    /// 决定,不连累别的。
    async fn process(&self, messages: &[Message], shutdown: &mut watch::Receiver<bool>) {
        if messages.len() > 1
            && let Some(outcomes) = self.apply_batch(messages).await
        {
            for (message, outcome) in messages.iter().zip(outcomes) {
                self.settle(message, outcome).await;
            }
            return;
        }
        for nth in 0..messages.len() {
            if *shutdown.borrow() {
                return; // 关停:剩下的不 ack,留待重投
            }
            let outcome = self.apply_retrying(&messages[nth..], shutdown).await;
            self.settle(&messages[nth], outcome).await;
        }
    }

    /// 整批解析、整批应用,全部成功才返回每条的结果;失败 → `None`,这时一条都没生效。
    async fn apply_batch(&self, messages: &[Message]) -> Option<Vec<ProjectorOutcome>> {
        let mut events = Vec::with_capacity(messages.len());
        let mut poisons = Vec::with_capacity(messages.len());
        for message in messages {
            match Self::parse_message(&message.payload, event_time(message)) {
                Ok(event) => {
                    events.extend(event);
                    poisons.push(None);
                }
                Err(why) => poisons.push(Some(why)),
            }
        }
        let applied = Self::keep_alive(messages, self.repo.apply_batch(&events))
            .instrument(telemetry::projector_span(&self.name))
            .await;
        if let Err(error) = applied {
            tracing::warn!(error = %error, events = events.len(), "projector 整批应用失败,退回逐条");
            return None;
        }
        let outcomes = poisons.into_iter().map(|poison| match poison {
            Some(why) => Self::skip_poison(&why),
            None => ProjectorOutcome::Ok,
        });
        Some(outcomes.collect())
    }

    /// 应用 `pending` 的第一条,暂时故障就地重试;`pending` 里后面的还没轮到,只是跟着续期。
    ///
    /// 成功 / 毒消息 → ack(毒消息永不可投,重投无意义、只会死循环);
    /// 暂时故障 → **原地重试、不前进**(保序):若跳过本条继续消费,同用户更大 seq
    /// 先落库推高水位后,ack_wait 重投的本条会被 `idm_seq <` 守卫丢弃,
    /// 其独有字段变更(如 email)静默永久丢失。
    /// 重试有上限:Transient 涵盖 repo 的一切错误,含永久性 DB 错(迁移漂移、
    /// 非法字节),无限重试会让单条坏消息冻结全 stream。指数退避 1s→512s
    /// (共 ~17min,盖住常规 DB 抖动/故障切换),仍失败按毒消息跳过 + error 级告警
    /// (数据可经 bin/rebuild_search 回填)。
    async fn apply_retrying(
        &self,
        pending: &[Message],
        shutdown: &mut watch::Receiver<bool>,
    ) -> ProjectorOutcome {
        let message = &pending[0];
        let mut attempt = 0u32;
        let span = telemetry::projector_span(&self.name);
        loop {
            let apply = Self::apply_message(&*self.repo, &message.payload, event_time(message));
            match Self::keep_alive(pending, apply)
                .instrument(span.clone())
                .await
            {
                Ok(()) => return ProjectorOutcome::Ok,
                Err(ApplyError::Poison(why)) => return Self::skip_poison(&why),
                Err(ApplyError::Transient(error)) if attempt >= 10 => {
                    tracing::error!(error = %error, attempt, "projector 重试超限,按毒消息跳过(投影缺口需 rebuild_search 回填)");
                    return ProjectorOutcome::Dropped;
                }
                Err(ApplyError::Transient(error)) => {
                    let backoff = Duration::from_secs(1 << attempt.min(9));
                    attempt += 1;
                    tracing::warn!(error = %error, attempt, ?backoff, "projector apply 暂时失败,退避后原地重试(保序)");
                    // 退避切成 ≤15s 片、每片先发 AckKind::Progress 续期(WIP):
                    // 不依赖服务端 ack_wait —— 存量 durable 的配置 get_or_create
                    // 不会更新,仍是默认 30s,整段长 sleep 会被判超时重投副本。
                    let mut remaining = backoff;
                    while !remaining.is_zero() {
                        let slice = remaining.min(PROGRESS_INTERVAL);
                        Self::extend_ack_deadline(pending).await;
                        tokio::select! {
                            _ = tokio_time::sleep(slice) => {}
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    return ProjectorOutcome::Shutdown; // 关停:不 ack,留待重投
                                }
                            }
                        }
                        remaining -= slice;
                    }
                }
            }
        }
    }

    fn skip_poison(why: &str) -> ProjectorOutcome {
        tracing::warn!(poison = %why, "projector 跳过不可投的毒消息(ack,不重投)");
        ProjectorOutcome::Poison
    }

    /// 一条消息处理完:计数、ack(被关停打断的不 ack)。
    async fn settle(&self, message: &Message, outcome: ProjectorOutcome) {
        telemetry::record_projector_message(&self.name, outcome, message);
        telemetry::task_ran("search_projector", None);
        if outcome != ProjectorOutcome::Shutdown
            && let Err(error) = message.ack().await
        {
            tracing::warn!(error = %error, "projector ack 失败");
        }
    }

    /// `work` 跑着的时候续着手上全部消息的 ack 期限:每 ≤15s 发一次 `AckKind::Progress`。
    /// 慢 apply(如 DB 故障切换时 sqlx 默认 acquire ~30s 阻塞)在存量 durable(get_or_create
    /// 不更新已存在配置,仍是默认 ack_wait=30s)下会被判超时重投副本 —— 与 [`Self::apply_retrying`] 里退避 sleep
    /// 段的续期同源防御,补上 apply 段这段窗口(见 review round-4)。
    async fn keep_alive<T>(messages: &[Message], work: impl Future<Output = T>) -> T {
        let mut work = pin!(work);
        loop {
            tokio::select! {
                result = &mut work => return result,
                _ = tokio_time::sleep(PROGRESS_INTERVAL) => Self::extend_ack_deadline(messages).await,
            }
        }
    }

    async fn extend_ack_deadline(messages: &[Message]) {
        for message in messages {
            if let Err(error) = message.ack_with(AckKind::Progress).await {
                tracing::warn!(error = %error, "ack Progress 续期失败(重投风险,幂等守卫兜底)");
            }
        }
    }

    /// 纯路由逻辑(单测入口,不碰 NATS):[`Self::parse_message`] → `repo.apply`(按种类转到对应的 `apply_*`)。
    /// 解不开 = [`ApplyError::Poison`](调用方 ack 跳过,永不可投);repo 写失败 = [`ApplyError::Transient`]
    /// (调用方不 ack、原地重试);与本投影无关的类型忽略(`Ok`)。
    async fn apply_message(
        repo: &dyn SearchIndexRepo,
        payload: &[u8],
        event_time: OffsetDateTime,
    ) -> Result<(), ApplyError> {
        let event = Self::parse_message(payload, event_time).map_err(ApplyError::Poison)?;
        match event {
            Some(event) => repo.apply(&event).await.map_err(ApplyError::Transient),
            None => Ok(()),
        }
    }

    /// 解 envelope → 按 `type` 分支解 `data`(`seq` 用 envelope 的、`user_id` 用 data 里的,= aggregate_id)。
    /// `event_time` = 事件时间(JetStream 收下消息的时刻):`user.updated` / `tenant.member_added` 的 payload
    /// 没有 `updated_at` / `added_at`(idm 0.11 之前发的老事件)时用它写账号更新时间 / 加入时间。
    /// 与本投影无关、或还不认识的类型(前向兼容)→ `None`;反序列化失败(envelope 或 data)→ `Err(原因)`。
    fn parse_message(
        payload: &[u8],
        event_time: OffsetDateTime,
    ) -> Result<Option<SequencedIndexEvent>, String> {
        let envelope: Envelope =
            serde_json::from_slice(payload).map_err(|e| format!("envelope 反序列化: {e}"))?;

        // auth.* 是 auth_audit projector 的域(同一 stream,它按 events.idm.auth.> 过滤消费)。
        // 本(user-search)projector 只管 user.*/profile.*;存量 durable 没设 filter_subjects
        // 时会一并收到 auth.* —— 显式静默跳过(ack),不当"未知类型"刷 debug。
        if envelope.r#type.starts_with("auth.") {
            return Ok(None);
        }

        let event_type = envelope.r#type.as_str();
        let event = match event_type {
            "user.created" => {
                let data: UserCreatedData = parse_data(event_type, envelope.data)?;
                IndexEvent::UserCreated {
                    user_id: data.user_id,
                    username: data.username,
                    email: data.email,
                    email_verified: data.email_verified,
                    roles: data.roles,
                    created_at: data.created_at,
                }
            }
            "user.updated" => {
                let data: UserUpdatedData = parse_data(event_type, envelope.data)?;
                IndexEvent::UserUpdated {
                    user_id: data.user_id,
                    username: data.username,
                    email: data.email,
                    email_verified: data.email_verified,
                    updated_at: data.updated_at.unwrap_or(event_time),
                }
            }
            "user.roles_set" => {
                let data: RolesSetData = parse_data(event_type, envelope.data)?;
                IndexEvent::RolesSet {
                    user_id: data.user_id,
                    roles: data.roles,
                }
            }
            "user.deleted" => {
                let data: DeletedData = parse_data(event_type, envelope.data)?;
                IndexEvent::UserDeleted {
                    user_id: data.user_id,
                }
            }
            "profile.updated" => {
                let data: ProfileUpdatedData = parse_data(event_type, envelope.data)?;
                IndexEvent::ProfileUpdated {
                    user_id: data.user_id,
                    display_name: data.display_name,
                }
            }
            // ── 租户成员(多租户):成员索引一行 = 一个成员关系 ──
            "tenant.member_added" => {
                let data: MemberData = parse_data(event_type, envelope.data)?;
                IndexEvent::MemberAdded {
                    tenant: data.tenant_id,
                    user_id: data.user_id,
                    status: data
                        .status
                        .unwrap_or_else(|| DEFAULT_MEMBER_STATUS.to_owned()),
                    roles: data.roles.unwrap_or_default(),
                    added_at: data.added_at.unwrap_or(event_time),
                }
            }
            "tenant.member_updated" => {
                let data: MemberData = parse_data(event_type, envelope.data)?;
                IndexEvent::MemberUpdated {
                    tenant: data.tenant_id,
                    user_id: data.user_id,
                    status: data
                        .status
                        .ok_or_else(|| "tenant.member_updated data: 缺 status".to_owned())?,
                }
            }
            "tenant.member_roles_set" => {
                let data: MemberData = parse_data(event_type, envelope.data)?;
                IndexEvent::MemberRolesSet {
                    tenant: data.tenant_id,
                    user_id: data.user_id,
                    roles: data
                        .roles
                        .ok_or_else(|| "tenant.member_roles_set data: 缺 roles".to_owned())?,
                }
            }
            "tenant.member_removed" => {
                let data: MemberData = parse_data(event_type, envelope.data)?;
                IndexEvent::MemberRemoved {
                    tenant: data.tenant_id,
                    user_id: data.user_id,
                }
            }
            "tenant.deleted" => {
                let data: TenantData = parse_data(event_type, envelope.data)?;
                IndexEvent::TenantDeleted {
                    tenant: data.tenant_id,
                }
            }
            // 租户建 / 改名 / 停用:成员索引不存租户信息,不用投影(停用租户的成员照样在列表里)。
            "tenant.created" | "tenant.updated" => return Ok(None),
            other => {
                tracing::debug!(
                    event_type = other,
                    "projector 遇到未知事件类型,忽略(前向兼容)"
                );
                return Ok(None);
            }
        };
        Ok(Some(SequencedIndexEvent {
            sequence: envelope.seq,
            event,
        }))
    }
}

/// 解某种事件的 data;解不开 = 毒消息。
fn parse_data<T: DeserializeOwned>(event_type: &str, data: serde_json::Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|e| format!("{event_type} data: {e}"))
}

/// 事件时间 = JetStream 收下这条消息的时刻(信封里没有发生时刻):老事件缺 updated_at / added_at 时用它代替。
fn event_time(message: &Message) -> OffsetDateTime {
    message
        .info()
        .map_or_else(|_| OffsetDateTime::now_utc(), |info| info.published)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use serde_json::json;

    use super::*;
    use crate::features::search::InMemorySearchIndexRepo;
    use crate::features::search::model::{
        AccountCreated, AccountIndexRow, AccountUpdated, AdminUserIndexRow, IndexQuery,
        IndexQueryResult, IndexSort,
    };
    use crate::infra::offline_jet_stream;
    use crate::kernel::pagination::PageParams;
    use crate::kernel::sort_order::SortOrder;

    fn created_at_fixture() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("有效时间戳")
    }

    /// 事件时间(JetStream 收下消息的时刻)的固定值:payload 缺 updated_at / added_at 时的替补。
    fn event_time_fixture() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("有效时间戳")
    }

    #[tokio::test]
    async fn user_created_upserts_username_and_seq() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        let envelope = json!({
            "schema": "idm",
            "type": "user.created",
            "aggregate_id": user_id,
            "seq": 5,
            "data": {
                "user_id": user_id,
                "username": "alice",
                "email": null,
                "email_verified": false,
                "roles": ["user"],
                "created_at": created_at_fixture(),
            }
        });

        Projector::apply_message(
            &repo,
            &serde_json::to_vec(&envelope).unwrap(),
            event_time_fixture(),
        )
        .await
        .unwrap();

        let row = repo.get_account(user_id).await.unwrap().expect("行已写入");
        assert_eq!(row.username.as_deref(), Some("alice"));
        assert_eq!(row.idm_sequence, Some(5));
        assert!(!row.deleted);
    }

    #[tokio::test]
    async fn profile_updated_upserts_display_name_and_profile_seq() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        let envelope = json!({
            "schema": "app",
            "type": "profile.updated",
            "aggregate_id": user_id,
            "seq": 2,
            "data": { "user_id": user_id, "display_name": "D" }
        });

        Projector::apply_message(
            &repo,
            &serde_json::to_vec(&envelope).unwrap(),
            event_time_fixture(),
        )
        .await
        .unwrap();

        let row = repo.get_account(user_id).await.unwrap().expect("行已写入");
        assert_eq!(row.display_name.as_deref(), Some("D"));
        assert_eq!(row.profile_sequence, Some(2));
    }

    #[tokio::test]
    async fn roles_set_upserts_roles() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        let envelope = json!({
            "schema": "idm",
            "type": "user.roles_set",
            "aggregate_id": user_id,
            "seq": 8,
            "data": { "user_id": user_id, "roles": ["admin"] }
        });

        Projector::apply_message(
            &repo,
            &serde_json::to_vec(&envelope).unwrap(),
            event_time_fixture(),
        )
        .await
        .unwrap();

        let row = repo.get_account(user_id).await.unwrap().expect("行已写入");
        assert_eq!(row.roles, vec!["admin".to_string()]);
    }

    #[tokio::test]
    async fn user_deleted_marks_deleted() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        let envelope = json!({
            "schema": "idm",
            "type": "user.deleted",
            "aggregate_id": user_id,
            "seq": 9,
            "data": { "user_id": user_id }
        });

        Projector::apply_message(
            &repo,
            &serde_json::to_vec(&envelope).unwrap(),
            event_time_fixture(),
        )
        .await
        .unwrap();

        let row = repo.get_account(user_id).await.unwrap().expect("行已写入");
        assert!(row.deleted);
    }

    #[tokio::test]
    async fn unknown_type_is_ok_and_noop() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        let envelope = json!({
            "schema": "idm",
            "type": "foo.bar",
            "aggregate_id": user_id,
            "seq": 1,
            "data": { "whatever": "value" }
        });

        Projector::apply_message(
            &repo,
            &serde_json::to_vec(&envelope).unwrap(),
            event_time_fixture(),
        )
        .await
        .unwrap();

        assert!(repo.get_account(user_id).await.unwrap().is_none());
    }

    /// auth.* 属 auth_audit projector 的域(同一 stream 平行消费):user-search projector
    /// 顶部显式跳过 —— 不落库、不当"未知类型"刷 debug(存量 durable 无 filter_subjects 时的兜底)。
    #[tokio::test]
    async fn auth_events_are_skipped_noop() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        let envelope = json!({
            "schema": "idm",
            "type": "auth.login_succeeded",
            "aggregate_id": user_id,
            "seq": 1,
            "data": { "occurred_at": "2026-07-12T10:00:00Z", "channel": "public", "outcome": "success" }
        });

        Projector::apply_message(
            &repo,
            &serde_json::to_vec(&envelope).unwrap(),
            event_time_fixture(),
        )
        .await
        .unwrap();

        assert!(repo.get_account(user_id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn stale_seq_is_skipped_by_repo_guard() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        let created = json!({
            "schema": "idm",
            "type": "user.created",
            "aggregate_id": user_id,
            "seq": 5,
            "data": {
                "user_id": user_id,
                "username": "alice",
                "email": null,
                "email_verified": false,
                "roles": ["user"],
                "created_at": created_at_fixture(),
            }
        });
        Projector::apply_message(
            &repo,
            &serde_json::to_vec(&created).unwrap(),
            event_time_fixture(),
        )
        .await
        .unwrap();

        // 陈旧 seq(3 < 已应用的 5):守卫应跳过,username 不变。
        let stale_update = json!({
            "schema": "idm",
            "type": "user.updated",
            "aggregate_id": user_id,
            "seq": 3,
            "data": {
                "user_id": user_id,
                "username": "bob",
                "email": null,
                "email_verified": false,
            }
        });
        Projector::apply_message(
            &repo,
            &serde_json::to_vec(&stale_update).unwrap(),
            event_time_fixture(),
        )
        .await
        .unwrap();

        let row = repo.get_account(user_id).await.unwrap().expect("行已写入");
        assert_eq!(row.username.as_deref(), Some("alice"));
        assert_eq!(row.idm_sequence, Some(5));
    }

    #[tokio::test]
    async fn known_type_with_bad_data_is_poison() {
        let repo = InMemorySearchIndexRepo::new();
        let envelope = json!({
            "schema": "idm",
            "type": "user.created",
            "aggregate_id": Uuid::now_v7(),
            "seq": 1,
            "data": { "missing": "required fields" }
        });

        let result = Projector::apply_message(
            &repo,
            &serde_json::to_vec(&envelope).unwrap(),
            event_time_fixture(),
        )
        .await;

        assert!(
            matches!(result, Err(ApplyError::Poison(_))),
            "已知 type 的坏 data 应判毒消息(ack 跳过),而非暂时故障"
        );
    }

    #[tokio::test]
    async fn garbage_payload_is_poison_not_transient() {
        // 流里混入非 envelope 格式的消息(如 smoke 测试载荷 / 别的 producer)→ 判毒消息,
        // 调用方 ack 跳过、不死循环重投(bug 修复前会撑爆 max-ack-pending 挡真事件)。
        let repo = InMemorySearchIndexRepo::new();
        let result =
            Projector::apply_message(&repo, b"not an envelope at all", event_time_fixture()).await;
        assert!(
            matches!(result, Err(ApplyError::Poison(_))),
            "非 envelope 载荷应判毒消息"
        );
    }

    /// 只数投影器怎么落库:每次整批几条(逐条的记 `None`)。
    #[derive(Default)]
    struct WriteLog {
        writes: Mutex<Vec<Option<usize>>>,
    }

    /// 投影器只用 `apply` / `apply_batch`,端口里的其余方法(列在后面)谁调谁 panic。
    macro_rules! write_log {
        ($(fn $unused:ident($($kind:ty),*) -> $output:ty;)*) => {
            #[async_trait]
            impl SearchIndexRepo for WriteLog {
                async fn apply(&self, _: &SequencedIndexEvent) -> Result<(), AppError> {
                    self.writes.lock().unwrap().push(None);
                    Ok(())
                }

                async fn apply_batch(&self, events: &[SequencedIndexEvent]) -> Result<(), AppError> {
                    self.writes.lock().unwrap().push(Some(events.len()));
                    Ok(())
                }

                $(async fn $unused(&self, $(_: $kind),*) -> Result<$output, AppError> {
                    unreachable!("投影器用不到")
                })*
            }
        };
    }

    write_log! {
        fn apply_user_created(AccountCreated<'_>, i64) -> ();
        fn apply_user_updated(AccountUpdated<'_>, i64) -> ();
        fn apply_roles_set(Uuid, &[String], i64) -> ();
        fn apply_user_deleted(Uuid, i64) -> ();
        fn apply_profile_updated(Uuid, Option<&str>, i64) -> ();
        fn apply_member_added(TenantId, Uuid, &str, &[String], OffsetDateTime, i64) -> ();
        fn apply_member_updated(TenantId, Uuid, &str, i64) -> ();
        fn apply_member_roles_set(TenantId, Uuid, &[String], i64) -> ();
        fn apply_member_removed(TenantId, Uuid, i64) -> ();
        fn apply_tenant_deleted(TenantId, i64) -> ();
        fn rebuild_accounts(&[AccountIndexRow]) -> ();
        fn rebuild_members(&[AdminUserIndexRow]) -> ();
        fn get_account(Uuid) -> Option<AccountIndexRow>;
        fn get_member(TenantId, Uuid) -> Option<AdminUserIndexRow>;
        fn query(TenantId, &IndexQuery, IndexSort, SortOrder, &PageParams) -> IndexQueryResult;
        fn query_accounts(&IndexQuery, IndexSort, SortOrder, &PageParams) -> IndexQueryResult<AccountIndexRow>;
    }

    /// 到手几条就一次落库,不是一条一次(结果一样,只是慢几十倍);只有一条时不走整批,省一个事务。
    #[tokio::test]
    async fn messages_at_hand_are_written_at_once() {
        let context = offline_jet_stream::context().await;
        let repo = Arc::new(WriteLog::default());
        let projector = Projector {
            name: "test".to_owned(),
            consumer: offline_jet_stream::consumer(&context),
            repo: repo.clone(),
        };
        let messages: Vec<Message> = (1..=128)
            .map(|sequence| {
                let data = json!({ "user_id": Uuid::now_v7(), "display_name": "D" });
                let payload = envelope_bytes(sequence, "app", "profile.updated", data);
                offline_jet_stream::message(&context, payload)
            })
            .collect();
        let (_sender, mut shutdown) = watch::channel(false);
        for (count, writes) in [(128, Some(128)), (2, Some(2)), (1, None)] {
            projector.process(&messages[..count], &mut shutdown).await;
            assert_eq!(repo.writes.lock().unwrap().split_off(0), [writes]);
        }
    }

    fn envelope_bytes(
        sequence: i64,
        schema: &str,
        event_type: &str,
        data: serde_json::Value,
    ) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema": schema,
            "type": event_type,
            "aggregate_id": Uuid::now_v7(),
            "seq": sequence,
            "data": data,
        }))
        .unwrap()
    }

    /// 多租户:`tenant.member_*` 落成员索引(一个成员关系一行,账号列从账号目录抄),
    /// `profile.updated` 刷新该用户在所有租户里的行,`tenant.deleted` 让该租户的成员不再出现。
    #[tokio::test]
    async fn projector_handles_member_events() {
        let repo = InMemorySearchIndexRepo::new();
        let tenant_a = TenantId::try_new(Uuid::now_v7()).unwrap();
        let tenant_b = TenantId::try_new(Uuid::now_v7()).unwrap();
        let user_id = Uuid::now_v7();
        let apply = |bytes: Vec<u8>| {
            let repo = &repo;
            async move {
                Projector::apply_message(repo, &bytes, event_time_fixture())
                    .await
                    .unwrap()
            }
        };

        apply(envelope_bytes(
            1,
            "idm",
            "user.created",
            json!({
                "user_id": user_id, "username": "alice", "email": null, "email_verified": false,
                "roles": ["superadmin"], "created_at": created_at_fixture(),
            }),
        ))
        .await;
        // 成员事件的 aggregate_id 是租户 id;信封上也带 tenant_id(投影器用 data 里那份)。
        apply(envelope_bytes(
            2,
            "idm",
            "tenant.member_added",
            json!({
                "tenant_id": tenant_a, "user_id": user_id, "status": "active", "roles": ["admin"],
            }),
        ))
        .await;
        apply(envelope_bytes(
            3,
            "idm",
            "tenant.member_added",
            json!({
                "tenant_id": tenant_b, "user_id": user_id, "status": "active", "roles": ["user"],
            }),
        ))
        .await;
        let row = repo
            .get_member(tenant_a, user_id)
            .await
            .unwrap()
            .expect("a 的成员行");
        assert_eq!(row.username.as_deref(), Some("alice"), "账号列从账号目录抄");
        assert_eq!(
            row.roles,
            vec!["admin".to_owned()],
            "roles 是租户角色,不是平台角色"
        );
        assert_eq!(row.status.as_deref(), Some("active"));
        assert_eq!(row.member_sequence, Some(2));

        apply(envelope_bytes(
            4,
            "idm",
            "tenant.member_roles_set",
            json!({
                "tenant_id": tenant_a, "user_id": user_id, "roles": ["user"],
            }),
        ))
        .await;
        apply(envelope_bytes(
            5,
            "idm",
            "tenant.member_updated",
            json!({
                "tenant_id": tenant_a, "user_id": user_id, "status": "inactive",
            }),
        ))
        .await;
        let row = repo.get_member(tenant_a, user_id).await.unwrap().unwrap();
        assert_eq!(row.roles, vec!["user".to_owned()]);
        assert_eq!(row.status.as_deref(), Some("inactive"));

        // 资料全局:一个 profile.updated 刷新两个租户的行。
        apply(envelope_bytes(
            1,
            "app",
            "profile.updated",
            json!({ "user_id": user_id, "display_name": "Alice" }),
        ))
        .await;
        for tenant in [tenant_a, tenant_b] {
            let row = repo.get_member(tenant, user_id).await.unwrap().unwrap();
            assert_eq!(row.display_name.as_deref(), Some("Alice"));
        }

        apply(envelope_bytes(
            6,
            "idm",
            "tenant.member_removed",
            json!({ "tenant_id": tenant_b, "user_id": user_id }),
        ))
        .await;
        assert!(
            repo.get_member(tenant_b, user_id)
                .await
                .unwrap()
                .unwrap()
                .removed
        );
        apply(envelope_bytes(
            7,
            "idm",
            "tenant.deleted",
            json!({ "tenant_id": tenant_a, "slug": "a" }),
        ))
        .await;
        assert!(
            repo.get_member(tenant_a, user_id)
                .await
                .unwrap()
                .unwrap()
                .removed
        );

        // 租户建 / 改名:成员索引不存租户信息 → 无操作、不报错。
        apply(envelope_bytes(
            8,
            "idm",
            "tenant.created",
            json!({
                "tenant_id": Uuid::now_v7(), "slug": "c", "name": "C", "status": "active",
            }),
        ))
        .await;
    }

    /// 成员事件的 data 坏(nil 租户 / 缺必需字段)= 毒消息(ack 跳过),不是暂时故障。
    #[tokio::test]
    async fn bad_member_events_are_poison() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        for (event_type, data) in [
            (
                "tenant.member_added",
                json!({ "tenant_id": Uuid::nil(), "user_id": user_id }),
            ),
            (
                "tenant.member_updated",
                json!({ "tenant_id": Uuid::now_v7(), "user_id": user_id }),
            ),
            (
                "tenant.member_roles_set",
                json!({ "tenant_id": Uuid::now_v7(), "user_id": user_id }),
            ),
            ("tenant.member_removed", json!({ "user_id": user_id })),
        ] {
            let result = Projector::apply_message(
                &repo,
                &envelope_bytes(1, "idm", event_type, data),
                event_time_fixture(),
            )
            .await;
            assert!(
                matches!(result, Err(ApplyError::Poison(_))),
                "{event_type} 坏 data 应判毒消息"
            );
        }
    }

    /// 账号更新时间:`user.created` 用建号时刻,`user.updated` 用 payload 的 `updated_at`;
    /// 老事件(idm 0.11 之前,没有 `updated_at`)退回事件时间。
    #[tokio::test]
    async fn account_updated_at_follows_user_events() {
        let repo = InMemorySearchIndexRepo::new();
        let user_id = Uuid::now_v7();
        let account_updated_at = || {
            let repo = &repo;
            async move {
                repo.get_account(user_id)
                    .await
                    .unwrap()
                    .expect("行已写入")
                    .account_updated_at
            }
        };
        let apply = |bytes: Vec<u8>| {
            let repo = &repo;
            async move {
                Projector::apply_message(repo, &bytes, event_time_fixture())
                    .await
                    .unwrap()
            }
        };

        apply(envelope_bytes(
            1,
            "idm",
            "user.created",
            json!({
                "user_id": user_id, "username": "alice", "email": null, "email_verified": false,
                "roles": [], "created_at": created_at_fixture(),
            }),
        ))
        .await;
        assert_eq!(account_updated_at().await, Some(created_at_fixture()));

        let edited = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
        apply(envelope_bytes(
            2,
            "idm",
            "user.updated",
            json!({
                "user_id": user_id, "username": "alice2", "email": null, "email_verified": false,
                "updated_at": edited,
            }),
        ))
        .await;
        assert_eq!(account_updated_at().await, Some(edited));

        apply(envelope_bytes(
            3,
            "idm",
            "user.updated",
            json!({
                "user_id": user_id, "username": "alice3", "email": null, "email_verified": false,
            }),
        ))
        .await;
        assert_eq!(
            account_updated_at().await,
            Some(event_time_fixture()),
            "老事件没有 updated_at → 事件时间"
        );

        // 改平台角色不算账号更新。
        apply(envelope_bytes(
            4,
            "idm",
            "user.roles_set",
            json!({ "user_id": user_id, "roles": ["platform_admin"] }),
        ))
        .await;
        assert_eq!(account_updated_at().await, Some(event_time_fixture()));
    }

    /// 加入时间:`tenant.member_added` 用 payload 的 `added_at`,老事件退回事件时间;改角色 / 停用不动它。
    #[tokio::test]
    async fn member_added_writes_added_at_or_event_time() {
        let repo = InMemorySearchIndexRepo::new();
        let tenant = TenantId::try_new(Uuid::now_v7()).unwrap();
        let with_time = Uuid::now_v7();
        let legacy = Uuid::now_v7();
        let joined = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
        for (sequence, event_type, data) in [
            (
                1,
                "tenant.member_added",
                json!({
                    "tenant_id": tenant, "user_id": with_time, "status": "active", "roles": ["user"],
                    "added_at": joined,
                }),
            ),
            (
                2,
                "tenant.member_added",
                json!({
                    "tenant_id": tenant, "user_id": legacy, "status": "active", "roles": ["user"],
                }),
            ),
            (
                3,
                "tenant.member_roles_set",
                json!({ "tenant_id": tenant, "user_id": with_time, "roles": ["admin"] }),
            ),
            (
                4,
                "tenant.member_updated",
                json!({ "tenant_id": tenant, "user_id": with_time, "status": "inactive" }),
            ),
        ] {
            Projector::apply_message(
                &repo,
                &envelope_bytes(sequence, "idm", event_type, data),
                event_time_fixture(),
            )
            .await
            .unwrap();
        }
        let added_at = |user_id: Uuid| {
            let repo = &repo;
            async move {
                repo.get_member(tenant, user_id)
                    .await
                    .unwrap()
                    .expect("成员行")
                    .added_at
            }
        };
        assert_eq!(
            added_at(with_time).await,
            Some(joined),
            "改角色 / 停用不动加入时间"
        );
        assert_eq!(
            added_at(legacy).await,
            Some(event_time_fixture()),
            "老事件没有 added_at → 事件时间"
        );
    }
}
