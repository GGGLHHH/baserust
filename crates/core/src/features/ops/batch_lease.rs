use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

use super::{BatchPacer, Pause};

/// 心跳这么久没续上，执行方自己先停手。
///
/// 要比「别人认为它没人管了」的 60 秒短：先停手，别人才接手，两边不会同时改面板。
const LEASE: Duration = Duration::from_secs(45);

/// 一批任务现在还归不归执行它的这个进程。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchOwnership {
    Held,
    /// 已经被标成结束或中断了。
    Lost,
}

/// 执行权的本地凭据：最近一次续上心跳的时刻；失去之后是 `None`。
#[derive(Debug)]
pub(crate) struct BatchLease {
    renewed_at: Mutex<Option<Duration>>,
}

impl BatchLease {
    pub(crate) const fn new(now: Duration) -> Self {
        Self {
            renewed_at: Mutex::new(Some(now)),
        }
    }

    /// 失去之后再续也没用：别人可能已经接手了。
    pub(crate) fn renew(&self, now: Duration) {
        if let Ok(mut renewed_at) = self.renewed_at.lock()
            && renewed_at.is_some()
        {
            *renewed_at = Some(now);
        }
    }

    pub(crate) fn lose(&self) {
        if let Ok(mut renewed_at) = self.renewed_at.lock() {
            *renewed_at = None;
        }
    }

    /// 锁坏了也算失去：说不清的时候宁可停手。
    fn is_held(&self, now: Duration) -> bool {
        self.renewed_at.lock().is_ok_and(|renewed_at| {
            renewed_at.is_some_and(|renewed_at| now.saturating_sub(renewed_at) < LEASE)
        })
    }
}

/// 失去执行权等同于停机：让流程在下一个安全点停下。
pub(crate) struct LeasedPacer {
    pub inner: Arc<dyn BatchPacer>,
    pub lease: Arc<BatchLease>,
}

#[async_trait]
impl BatchPacer for LeasedPacer {
    fn now(&self) -> OffsetDateTime {
        self.inner.now()
    }

    fn elapsed(&self) -> Duration {
        self.inner.elapsed()
    }

    fn is_stopping(&self) -> bool {
        self.inner.is_stopping() || !self.lease.is_held(self.inner.elapsed())
    }

    async fn pause(&self, duration: Duration) -> Pause {
        let outcome = self.inner.pause(duration).await;
        if self.is_stopping() {
            Pause::Stopping
        } else {
            outcome
        }
    }

    async fn settle(&self, duration: Duration) {
        self.inner.settle(duration).await;
    }
}
