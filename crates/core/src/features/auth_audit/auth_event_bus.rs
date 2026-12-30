//! auth_event 实时推送总线(SSE 端点用)。projector 落库成功后 publish,`stream_auth_events`
//! 订阅广播。进程内实现,纯 Rust(tokio broadcast),载荷是领域读模型。
//!
//! ponytail: 进程内 `tokio::broadcast`,只覆盖单 idm 实例 —— 多实例部署下每个实例各见各的
//! 投影结果,SSE 客户端连到哪个实例就只收哪个实例投的事件。要多实例扇出,SSE handler 应直接
//! 订阅 JetStream `events.idm.auth.>`(而非经本进程内总线),或换 widget 那套 NATS/PG 退路。

use tokio::sync::broadcast;

use super::model::AuthEventRow;

/// 最多攒多少条没来得及发给浏览器的。有积压时投影器一批接一批落库、一批接一批推,每秒几千条;攒得太少,跟得上的订阅者也会掉队。
/// 收过的不占着内存,只有真的落后了才攒得起来(每条几百字节)。
const CAPACITY: usize = 4096;

/// 认证事件的进程内广播总线(慢订阅者落后 [`CAPACITY`] 条以上就丢旧事件,SSE 场景可接受)。`Clone` 廉价(共享同一个发送端)。
#[derive(Clone)]
pub struct AuthEventBus {
    tx: broadcast::Sender<AuthEventRow>,
}

impl AuthEventBus {
    #[must_use]
    pub fn new() -> Self {
        let (sender, _receiver) = broadcast::channel(CAPACITY);
        Self { tx: sender }
    }

    /// fire-and-forget:无订阅者时 send 返 Err,忽略(与 widget MemoryEventBus 同契约)。
    pub fn publish(&self, row: AuthEventRow) {
        let _ = self.tx.send(row);
    }

    /// 新订阅:只收订阅之后发布的事件(无回放)。
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<AuthEventRow> {
        self.tx.subscribe()
    }
}

impl Default for AuthEventBus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use tokio::sync::broadcast::error::TryRecvError;
    use uuid::Uuid;

    use super::*;
    use crate::features::auth_audit::model::{AuthChannel, AuthEventType, AuthOutcome};

    fn event(number: u128) -> AuthEventRow {
        AuthEventRow {
            id: Uuid::from_u128(number),
            event_type: AuthEventType::Refreshed,
            occurred_at: OffsetDateTime::UNIX_EPOCH,
            channel: AuthChannel::Public,
            user_id: None,
            identifier_attempted: None,
            session_id: None,
            actor: None,
            outcome: AuthOutcome::Success,
            failure_reason: None,
            ip: None,
            user_agent: None,
            country: None,
            city: None,
            os: None,
            browser: None,
            tenant_id: None,
        }
    }

    /// 有积压时几十批一口气推过来,订阅者还没来得及收:一条都不丢,先后不变。
    #[test]
    fn a_backlog_waits_for_the_subscriber() {
        let bus = AuthEventBus::new();
        let mut receiver = bus.subscribe();
        for number in 0..4_000 {
            bus.publish(event(number));
        }
        for number in 0..4_000 {
            assert_eq!(receiver.try_recv().unwrap().id, Uuid::from_u128(number));
        }
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Empty));
    }
}
