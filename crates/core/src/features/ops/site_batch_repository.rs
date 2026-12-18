use super::DomainOutcome;
use crate::kernel::pagination::{OffsetPosition, Page};
use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{BatchOwnership, BatchStatus, OpsError, SiteBatch, SiteBatchSummary};

/// 建站任务的存取。
#[async_trait]
pub trait SiteBatchRepository: Send + Sync {
    /// 同一时间只许有一批在跑：已经有了就返回 [`OpsError::BatchRunning`]，什么都不写。
    async fn create(&self, batch: &SiteBatch) -> Result<(), OpsError>;

    /// 更新一个域名的进展，顺带回答这批还归不归调用方。已经不在跑时什么都不写。
    async fn record_outcome(
        &self,
        batch_id: Uuid,
        outcome: &DomainOutcome,
    ) -> Result<BatchOwnership, OpsError>;

    /// 报告执行它的进程还活着。时间取存储那一侧的：几个进程的时钟可能不一致。
    async fn heartbeat(&self, batch_id: Uuid) -> Result<BatchOwnership, OpsError>;

    /// 结束一批，连同每个域名的最终结果。任务已经不在跑时什么都不做。
    async fn finish(
        &self,
        batch_id: Uuid,
        status: BatchStatus,
        at: OffsetDateTime,
        outcomes: &[DomainOutcome],
    ) -> Result<(), OpsError>;

    /// 新的在前。
    async fn list(&self, position: OffsetPosition) -> Result<Page<SiteBatchSummary>, OpsError>;

    async fn find(&self, batch_id: Uuid) -> Result<Option<SiteBatch>, OpsError>;

    /// 标着在跑、心跳却停了超过 `idle_for` 的任务。
    async fn find_stalled(&self, idle_for: Duration) -> Result<Vec<SiteBatch>, OpsError>;
}
