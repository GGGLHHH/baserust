//! widget 事件总线端口的**内存实现**:每个租户一个 tokio broadcast(零依赖默认,单进程测试 / 开发用)。纯 Rust。
//!
//! 多实例的总线(主 crate 的 `adapters::bus`)也用它做**进程内的分发**:从外面收来的事件解析一次交给它,由它分给本进程的
//! 订阅者。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use crate::features::widget::ports::{EventBus, EventSubscription};
use crate::features::widget::widget_event::WidgetEvent;
use crate::kernel::app_error::AppError;
use crate::kernel::tenant_id::TenantId;

type Channels = HashMap<TenantId, broadcast::Sender<Arc<WidgetEvent>>>;

/// ponytail: 单实例 —— 多实例各见各的写;跨实例扇出设 NATS_URL(或 PG 退路),见 `adapters::bus` 模块头的选择链。
pub struct MemoryEventBus {
    /// 有人订阅的租户才有频道。按租户分开:别的租户再忙,也不会唤醒这里的订阅者、不会把 TA 还没读的事件挤掉。
    channels: Mutex<Channels>,
    /// 每个频道留最近多少条;订阅者落后超过它就掉队(跳过,不断流)。
    capacity: usize,
}

impl MemoryEventBus {
    /// 每个租户留最近 64 条。
    #[must_use]
    pub fn new() -> Self {
        // 突发缓冲。慢消费者超出即 Lagged(跳过),不是背压 —— SSE 场景丢旧事件可接受。
        Self::new_with_capacity(64)
    }

    /// 每个租户留最近 `capacity` 条。
    #[must_use]
    pub fn new_with_capacity(capacity: usize) -> Self {
        Self {
            channels: Mutex::default(),
            capacity,
        }
    }

    /// 结束现有的全部订阅(各自读完已经到手的就收到 `None`)。之后照常可以重新订阅。
    /// 给多实例的总线用:上游断了,漏了事件的订阅不能装作还活着。
    pub fn disconnect_all(&self) {
        self.channels().clear();
    }

    fn channels(&self) -> MutexGuard<'_, Channels> {
        self.channels.lock().expect("锁未中毒")
    }
}

impl Default for MemoryEventBus {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl EventBus for MemoryEventBus {
    async fn publish(&self, event: WidgetEvent) {
        if let Some(channel) = self.channels().get(&event.tenant_id()) {
            // 最后一个订阅者刚走时 send 返 Err —— 合法状态(没人在看),刻意忽略。
            let _ = channel.send(Arc::new(event));
        }
    }

    async fn subscribe(&self, tenant: TenantId) -> Result<Box<dyn EventSubscription>, AppError> {
        let mut channels = self.channels();
        // 频道只在这里增加,也就在这里清:没有订阅者的留着没用。
        channels.retain(|_, channel| channel.receiver_count() > 0);
        let channel = channels
            .entry(tenant)
            .or_insert_with(|| broadcast::channel(self.capacity).0);
        Ok(Box::new(MemorySubscription(channel.subscribe())))
    }
}

struct MemorySubscription(broadcast::Receiver<Arc<WidgetEvent>>);

#[async_trait]
impl EventSubscription for MemorySubscription {
    async fn recv(&mut self) -> Option<Arc<WidgetEvent>> {
        loop {
            match self.0.recv().await {
                Ok(event) => return Some(event),
                // 掉队:跳过丢失的继续收,不断流(契约)。
                Err(RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "事件订阅者掉队,跳过");
                }
                Err(RecvError::Closed) => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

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

    /// 一个租户再忙,也不会把别的租户还没读的事件挤掉(频道是分开的)。
    #[tokio::test]
    async fn a_busy_tenant_does_not_push_out_the_events_of_others() {
        let bus = MemoryEventBus::new_with_capacity(4);
        let (busy, quiet) = (fresh_tenant(), fresh_tenant());
        let mut subscription = bus.subscribe(quiet).await.unwrap();
        let event = deleted(quiet);
        bus.publish(event.clone()).await;
        let _busy_subscription = bus.subscribe(busy).await.unwrap();
        for _ in 0..100 {
            bus.publish(deleted(busy)).await;
        }
        assert_eq!(subscription.recv().await.as_deref(), Some(&event));
    }

    /// 订阅者走了,频道不会一直留着:下次有人订阅时清掉。
    #[tokio::test]
    async fn channels_without_subscribers_are_dropped() {
        let bus = MemoryEventBus::new();
        for _ in 0..10 {
            drop(bus.subscribe(fresh_tenant()).await.unwrap());
        }
        let tenant = fresh_tenant();
        let _first = bus.subscribe(tenant).await.unwrap();
        let _second = bus.subscribe(tenant).await.unwrap();
        assert_eq!(bus.channels().len(), 1);
        // 没人订阅的租户,发了也不留下东西。
        bus.publish(deleted(fresh_tenant())).await;
        assert_eq!(bus.channels().len(), 1);
    }

    /// 断开:已经到手的读完,然后结束;之后重新订阅照常。
    #[tokio::test]
    async fn disconnected_subscriptions_end_after_what_they_already_have() {
        let bus = MemoryEventBus::new();
        let tenant = fresh_tenant();
        let mut subscription = bus.subscribe(tenant).await.unwrap();
        let event = deleted(tenant);
        bus.publish(event.clone()).await;
        bus.disconnect_all();
        assert_eq!(subscription.recv().await.as_deref(), Some(&event));
        assert!(subscription.recv().await.is_none());

        let mut again = bus.subscribe(tenant).await.unwrap();
        bus.publish(event.clone()).await;
        assert_eq!(again.recv().await.as_deref(), Some(&event));
    }
}
