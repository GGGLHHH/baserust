use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

/// 等待为什么结束。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pause {
    Elapsed,
    /// 服务要停了，别再开始新的动作。
    Stopping,
}

/// 批量任务的时间与停止信号。核心不认识具体的异步运行时，等待由外层提供；
/// 测试里换成不真等的时钟。
#[async_trait]
pub trait BatchPacer: Send + Sync {
    fn now(&self) -> OffsetDateTime;

    /// 单调递增的已用时间，算超时用它，不受系统改时间影响。
    fn elapsed(&self) -> Duration;

    fn is_stopping(&self) -> bool;

    async fn pause(&self, duration: Duration) -> Pause;

    /// 等满这段时间，停机信号来了也等。只给「已经动了手、必须做完」的那一小段用。
    async fn settle(&self, duration: Duration);
}
