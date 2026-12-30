//! auth_audit 的**端口**:投影读模型的仓储(实现:`in_memory_auth_event_repo` / `adapters::pg_auth_event_repo`)。

use async_trait::async_trait;
use time::OffsetDateTime;

use super::model::{AuthEventExclusion, AuthEventQuery, AuthEventRow, AuthStats, NewAuthEvent};
use crate::kernel::app_error::AppError;
use crate::kernel::pagination::{Page, PageParams};
use crate::kernel::time_range::TimeRange;

/// 认证事件读模型的仓储端口(projector 写、admin 查询 / 统计读、保留期 job 删)。
#[async_trait]
pub trait AuthEventRepo: Send + Sync {
    /// 幂等落库:同 event_seq 重投不重复(ON CONFLICT DO NOTHING)。
    /// 返回是否**真插入**(false = 重投被幂等吞掉)—— projector 据此决定要不要 SSE 发布。
    async fn insert(&self, event: &NewAuthEvent) -> Result<bool, AppError>;
    /// 一批幂等落库,逐条对应地返回是否**真插入**(口径同 [`Self::insert`];批里编号重复的,先来的算插入、后来的算重投)。
    /// **要么整批落库、要么一行不落**:出错后 projector 退回逐条,已经落了一半的话,那一半会被当成重投、不再推送。
    async fn insert_batch(&self, events: &[NewAuthEvent]) -> Result<Vec<bool>, AppError>;
    /// keyset(id v7)+ 过滤列表。`query.exclude` 命中的行不出现(total 同口径)。
    async fn list(
        &self,
        query: &AuthEventQuery,
        page: PageParams,
    ) -> Result<Page<AuthEventRow>, AppError>;
    /// 保留:删 occurred_at < cutoff 的行,返回删除数。
    async fn delete_older_than(&self, cutoff: OffsetDateTime) -> Result<u64, AppError>;
    /// 仪表盘聚合:`[from, to)` 区间的时间序列 + group-by 计数(admin `/auth-events/stats` 用)。
    /// `exclude` 命中的行不计入任何一个数字(含环比的上个窗口)。
    async fn stats(
        &self,
        range: TimeRange,
        exclude: &AuthEventExclusion,
    ) -> Result<AuthStats, AppError>;
}
