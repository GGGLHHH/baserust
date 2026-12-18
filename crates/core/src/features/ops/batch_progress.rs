use super::DomainOutcome;
use async_trait::async_trait;

/// 每个域名有新进展时通知一次。
///
/// 没有返回值：进度没记下来不该让正在切换的网站停在半路，实现方自己记日志。
#[async_trait]
pub trait BatchProgress: Send + Sync {
    async fn record(&self, outcome: &DomainOutcome);
}
