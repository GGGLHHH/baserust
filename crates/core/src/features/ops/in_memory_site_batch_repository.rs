use std::cmp::Reverse;
use std::fmt;
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex, MutexGuard};

use super::{Clock, DomainOutcome, DomainStatus, ops_clock as core_time};
use crate::kernel::pagination::{OffsetPosition, Page};
use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{
    BatchOwnership, BatchStatus, OpsError, SiteBatch, SiteBatchRepository, SiteBatchSummary,
};

/// 建站任务的内存版。
pub struct InMemorySiteBatchRepository {
    batches: Mutex<Vec<StoredBatch>>,
    clock: Arc<dyn Clock>,
}

#[derive(Debug, Clone)]
struct StoredBatch {
    batch: SiteBatch,
    heartbeat_at: OffsetDateTime,
}

impl Debug for InMemorySiteBatchRepository {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySiteBatchRepository")
            .finish_non_exhaustive()
    }
}

impl InMemorySiteBatchRepository {
    /// `clock` 就是「存储那一侧的时间」。
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            batches: Mutex::default(),
            clock,
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Vec<StoredBatch>>, OpsError> {
        self.batches
            .lock()
            .map_err(|error| OpsError::Unavailable(error.to_string()))
    }

    fn update_running(
        &self,
        batch_id: Uuid,
        change: impl FnOnce(&mut StoredBatch),
    ) -> Result<BatchOwnership, OpsError> {
        Ok(self
            .lock()?
            .iter_mut()
            .find(|stored| {
                stored.batch.id == batch_id && stored.batch.status == BatchStatus::Running
            })
            .map_or(BatchOwnership::Lost, |stored| {
                change(stored);
                BatchOwnership::Held
            }))
    }
}

fn is_idle(heartbeat_at: OffsetDateTime, now: OffsetDateTime, idle_for: Duration) -> bool {
    now.checked_sub(idle_for)
        .is_some_and(|deadline| heartbeat_at < deadline)
}

fn count(batch: &SiteBatch, status: DomainStatus) -> i64 {
    let matching = batch
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == status)
        .count();
    i64::try_from(matching).unwrap_or(i64::MAX)
}

fn replace_outcome(batch: &mut SiteBatch, outcome: &DomainOutcome) {
    for stored in &mut batch.outcomes {
        if stored.domain == outcome.domain {
            stored.clone_from(outcome);
            // 和数据库一致：文本列存不了 NUL。
            stored.note = outcome.note.replace('\0', "");
        }
    }
}

#[async_trait]
impl SiteBatchRepository for InMemorySiteBatchRepository {
    async fn create(&self, batch: &SiteBatch) -> Result<(), OpsError> {
        let heartbeat_at = self.clock.now();
        let mut batches = self.lock()?;
        if batches
            .iter()
            .any(|stored| stored.batch.status == BatchStatus::Running)
        {
            return Err(OpsError::BatchRunning);
        }
        batches.push(StoredBatch {
            batch: SiteBatch {
                created_at: core_time::truncate_to_postgres_precision(batch.created_at),
                ..batch.clone()
            },
            heartbeat_at,
        });
        drop(batches);
        Ok(())
    }

    async fn record_outcome(
        &self,
        batch_id: Uuid,
        outcome: &DomainOutcome,
    ) -> Result<BatchOwnership, OpsError> {
        self.update_running(batch_id, |stored| {
            replace_outcome(&mut stored.batch, outcome);
        })
    }

    async fn heartbeat(&self, batch_id: Uuid) -> Result<BatchOwnership, OpsError> {
        let now = self.clock.now();
        self.update_running(batch_id, |stored| {
            stored.heartbeat_at = now;
        })
    }

    async fn finish(
        &self,
        batch_id: Uuid,
        status: BatchStatus,
        at: OffsetDateTime,
        outcomes: &[DomainOutcome],
    ) -> Result<(), OpsError> {
        self.update_running(batch_id, |stored| {
            for outcome in outcomes {
                replace_outcome(&mut stored.batch, outcome);
            }
            stored.batch.status = status;
            stored.batch.finished_at = Some(core_time::truncate_to_postgres_precision(at));
        })
        .map(drop)
    }

    async fn list(&self, position: OffsetPosition) -> Result<Page<SiteBatchSummary>, OpsError> {
        let mut batches: Vec<SiteBatch> = self
            .lock()?
            .iter()
            .map(|stored| stored.batch.clone())
            .collect();
        batches.sort_by_key(|batch| Reverse((batch.created_at, batch.id)));
        let total = u64::try_from(batches.len()).unwrap_or(u64::MAX);
        let offset = position
            .page
            .saturating_sub(1)
            .saturating_mul(position.size);
        let items = batches
            .iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .take(usize::try_from(position.size).unwrap_or(0))
            .map(|batch| SiteBatchSummary {
                id: batch.id,
                submitted_by_account: batch.submitted_by.account.clone(),
                proxy: batch.proxy.clone(),
                cdn: batch.cdn,
                status: batch.status,
                created_at: batch.created_at,
                finished_at: batch.finished_at,
                total: i64::try_from(batch.outcomes.len()).unwrap_or(i64::MAX),
                succeeded: count(batch, DomainStatus::Succeeded),
                failed: count(batch, DomainStatus::Failed),
            })
            .collect();
        Ok(Page::new_with_offset(items, position, Some(total)))
    }

    async fn find(&self, batch_id: Uuid) -> Result<Option<SiteBatch>, OpsError> {
        Ok(self
            .lock()?
            .iter()
            .find(|stored| stored.batch.id == batch_id)
            .map(|stored| stored.batch.clone()))
    }

    async fn find_stalled(&self, idle_for: Duration) -> Result<Vec<SiteBatch>, OpsError> {
        let now = self.clock.now();
        Ok(self
            .lock()?
            .iter()
            .filter(|stored| {
                stored.batch.status == BatchStatus::Running
                    && is_idle(stored.heartbeat_at, now, idle_for)
            })
            .map(|stored| stored.batch.clone())
            .collect())
    }
}
