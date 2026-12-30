//! widget 事件总线端口的**内存实现**:每条订阅一个收件箱(零依赖默认,单进程测试 / 开发用)。纯 Rust。
//!
//! 多实例的总线(主 crate 的 `adapters::bus`)也用它做**进程内的分发**:从外面收来的事件解析一次交给它,由它分给本进程的
//! 订阅者。

use std::collections::{BTreeMap, VecDeque};
use std::mem;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::features::widget::ports::{EventBus, EventSubscription};
use crate::features::widget::widget_event::WidgetEvent;
use crate::kernel::app_error::AppError;
use crate::kernel::tenant_id::TenantId;

/// 现有的订阅,键是(租户,订阅号)。同一个租户的排在一起,发事件时只碰那一段 —— 别的租户再忙,也不会唤醒这里的订阅者。
type Inboxes = BTreeMap<(TenantId, Uuid), Arc<Inbox>>;

/// ponytail: 单实例 —— 多实例各见各的写;跨实例扇出设 NATS_URL(或 PG 退路),见 `adapters::bus` 模块头的选择链。
pub struct MemoryEventBus {
    inboxes: Arc<Mutex<Inboxes>>,
    /// 一条订阅最多攒多少条没读的。
    capacity: usize,
}

impl MemoryEventBus {
    /// 每条订阅最多攒 64 条没读的。
    #[must_use]
    pub fn new() -> Self {
        // 突发缓冲。慢消费者超出就掉队(跳过),不是背压 —— SSE 场景丢旧事件可接受。
        Self::new_with_capacity(64)
    }

    /// 每条订阅最多攒 `capacity` 条没读的,各攒各的:有人读得慢,不影响别人。
    #[must_use]
    pub fn new_with_capacity(capacity: usize) -> Self {
        Self {
            inboxes: Arc::default(),
            capacity,
        }
    }

    /// 结束现有的全部订阅(各自读完已经到手的就收到 `None`)。之后照常可以重新订阅。
    /// 给多实例的总线用:上游断了,漏了事件的订阅不能装作还活着。
    pub fn disconnect_all(&self) {
        let inboxes = mem::take(&mut *lock(&self.inboxes));
        for inbox in inboxes.into_values() {
            inbox.close();
        }
    }
}

impl Default for MemoryEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for MemoryEventBus {
    fn drop(&mut self) {
        self.disconnect_all();
    }
}

#[async_trait]
impl EventBus for MemoryEventBus {
    async fn publish(&self, event: WidgetEvent) {
        let tenant = event.tenant_id();
        let event = Arc::new(event);
        let inboxes = lock(&self.inboxes);
        for (_, inbox) in inboxes.range((tenant, Uuid::nil())..=(tenant, Uuid::max())) {
            inbox.put(Arc::clone(&event), self.capacity);
        }
    }

    async fn subscribe(&self, tenant: TenantId) -> Result<Box<dyn EventSubscription>, AppError> {
        let subscription = MemorySubscription {
            key: (tenant, Uuid::now_v7()),
            inbox: Arc::default(),
            inboxes: Arc::clone(&self.inboxes),
        };
        lock(&self.inboxes).insert(subscription.key, Arc::clone(&subscription.inbox));
        Ok(Box::new(subscription))
    }
}

struct MemorySubscription {
    key: (TenantId, Uuid),
    inbox: Arc<Inbox>,
    inboxes: Arc<Mutex<Inboxes>>,
}

impl Drop for MemorySubscription {
    fn drop(&mut self) {
        lock(&self.inboxes).remove(&self.key);
    }
}

#[async_trait]
impl EventSubscription for MemorySubscription {
    async fn recv(&mut self) -> Option<Arc<WidgetEvent>> {
        loop {
            {
                let mut unread = lock(&self.inbox.unread);
                if let Some(event) = unread.events.pop_front() {
                    return Some(event);
                }
                if unread.closed {
                    return None;
                }
                unread.caught_up();
            }
            // 看完收件箱到这里之间来的不会错过:没人在等的时候,Notify 会记着有人叫过。
            self.inbox.changed.notified().await;
        }
    }
}

/// 一条订阅的收件箱。空着几乎不占内存,读的人跟不上时才变长。
#[derive(Default)]
struct Inbox {
    unread: Mutex<Unread>,
    /// 来了新的,或者关了。
    changed: Notify,
}

#[derive(Default)]
struct Unread {
    events: VecDeque<Arc<WidgetEvent>>,
    /// 掉队以来跳过了多少条;追上就清零。
    skipped: u64,
    closed: bool,
}

impl Inbox {
    /// 放一条进去。满了就跳过最旧的:订阅者要的是「现在是什么样」,留新的比留旧的有用。
    fn put(&self, event: Arc<WidgetEvent>, capacity: usize) {
        let mut unread = lock(&self.unread);
        if unread.events.len() >= capacity {
            unread.events.pop_front();
            if unread.skipped == 0 {
                tracing::warn!(capacity, "事件订阅者掉队,开始跳过最旧的");
            }
            unread.skipped += 1;
        }
        unread.events.push_back(event);
        drop(unread);
        self.changed.notify_one();
    }

    fn close(&self) {
        lock(&self.unread).closed = true;
        self.changed.notify_one();
    }
}

impl Unread {
    /// 都读完了:攒过一大批的话把内存还回去,掉过队的话记下跳过了多少。
    fn caught_up(&mut self) {
        self.events.shrink_to(32);
        if self.skipped > 0 {
            tracing::info!(skipped = self.skipped, "事件订阅者追上了");
            self.skipped = 0;
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("锁未中毒")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time;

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

    /// 一个租户再忙,也不会把别的租户还没读的事件挤掉(各攒各的)。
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

    /// 同一个租户里有人一直不读:一直在读的人一条不少;不读的那个只留最新的几条,回过头来接着收,攒的内存也还了。
    #[tokio::test]
    async fn a_stalled_subscriber_only_costs_itself() {
        let bus = MemoryEventBus::new_with_capacity(100);
        let tenant = fresh_tenant();
        let mut stalled = bus.subscribe(tenant).await.unwrap();
        let mut reading = bus.subscribe(tenant).await.unwrap();
        let events: Vec<WidgetEvent> = (0..250).map(|_| deleted(tenant)).collect();
        for event in &events {
            bus.publish(event.clone()).await;
            assert_eq!(reading.recv().await.as_deref(), Some(event));
        }

        let backlog = Arc::clone(lock(&bus.inboxes).values().next().unwrap());
        assert_eq!(lock(&backlog.unread).skipped, 150);
        for event in &events[150..] {
            assert_eq!(stalled.recv().await.as_deref(), Some(event));
        }
        let nothing_more = time::timeout(Duration::from_millis(10), stalled.recv()).await;
        assert!(nothing_more.is_err(), "读完了接着等,不断流");
        let unread = lock(&backlog.unread);
        assert_eq!(unread.skipped, 0, "追上了,下次掉队另算一次");
        assert!(unread.events.capacity() < 100);
    }

    /// 订阅者走了什么都不留;没人订阅的租户,发了也不留下东西。
    #[tokio::test]
    async fn finished_subscriptions_leave_nothing_behind() {
        let bus = MemoryEventBus::new();
        let tenant = fresh_tenant();
        let first = bus.subscribe(tenant).await.unwrap();
        let second = bus.subscribe(tenant).await.unwrap();
        bus.publish(deleted(tenant)).await;
        bus.publish(deleted(fresh_tenant())).await;
        assert_eq!(lock(&bus.inboxes).len(), 2);
        drop(first);
        drop(second);
        assert!(lock(&bus.inboxes).is_empty());
    }

    /// 断开:已经到手的读完,然后结束;之后重新订阅照常。总线没了,订阅也跟着结束。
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
        drop(bus);
        assert!(again.recv().await.is_none());
    }
}
