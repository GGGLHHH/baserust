use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::{self as tokio_time, Instant};

use crate::features::ops::{BatchPacer, Pause};

/// 真的会等的时钟;停止信号就是进程的停机信号(`Supervisor` 发给后台任务的那个)。
#[derive(Debug, Clone)]
pub struct TokioBatchPacer {
    started: Instant,
    shutdown: watch::Receiver<bool>,
}

impl TokioBatchPacer {
    #[must_use]
    pub fn new(shutdown: watch::Receiver<bool>) -> Self {
        Self {
            started: Instant::now(),
            shutdown,
        }
    }
}

#[async_trait]
impl BatchPacer for TokioBatchPacer {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    fn is_stopping(&self) -> bool {
        *self.shutdown.borrow()
    }

    async fn settle(&self, duration: Duration) {
        tokio_time::sleep(duration).await;
    }

    async fn pause(&self, duration: Duration) -> Pause {
        let mut shutdown = self.shutdown.clone();
        tokio::select! {
            // 发送端没了也当作要停机。
            _ = shutdown.wait_for(|stopping| *stopping) => Pause::Stopping,
            () = tokio_time::sleep(duration) => Pause::Elapsed,
        }
    }
}
