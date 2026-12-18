use std::collections::HashMap;
use std::str::FromStr;

use crate::features::ops::{
    Actor, BatchOwnership, BatchStatus, BatchStep, CdnOutcome, CertificateOutcome, DomainOutcome,
    ExistingCertificate, HttpsOutcome, OpsError, SiteBatch, SiteBatchRepository, SiteBatchSummary,
    SiteOutcome, UnknownText,
};
use crate::kernel::pagination::{OffsetPosition, Page};
use async_trait::async_trait;
use sqlx::postgres::PgQueryResult;
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::repository_error;

/// 「同时只有一批在跑」的部分唯一索引。
const ONE_RUNNING_INDEX: &str = "site_batch_one_running";

#[derive(Debug, Clone)]
pub struct PgSiteBatchRepo {
    pool: PgPool,
}

impl PgSiteBatchRepo {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 补上每一批的域名明细，按提交时的顺序。
    async fn with_outcomes(&self, rows: Vec<BatchRow>) -> Result<Vec<SiteBatch>, sqlx::Error> {
        let ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
        let items: Vec<ItemRow> = sqlx::query_as(
            "
            SELECT batch_id, domain, status, step, certificate, site, https, cdn, note
            FROM site_batch_item
            WHERE batch_id = ANY($1)
            ORDER BY batch_id, position
            ",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        let mut outcomes: HashMap<Uuid, Vec<DomainOutcome>> = HashMap::new();
        for item in items {
            outcomes
                .entry(item.batch_id)
                .or_default()
                .push(DomainOutcome::try_from(item)?);
        }
        rows.into_iter()
            .map(|row| {
                let outcomes = outcomes.remove(&row.id).unwrap_or_default();
                row.into_batch(outcomes)
            })
            .collect()
    }
}

#[derive(FromRow)]
struct BatchRow {
    id: Uuid,
    submitted_by: Uuid,
    submitted_by_account: String,
    proxy: String,
    reuse_certificate: bool,
    cdn: String,
    status: String,
    created_at: OffsetDateTime,
    finished_at: Option<OffsetDateTime>,
}

impl BatchRow {
    fn into_batch(self, outcomes: Vec<DomainOutcome>) -> Result<SiteBatch, sqlx::Error> {
        Ok(SiteBatch {
            id: self.id,
            submitted_by: Actor {
                user_id: self.submitted_by,
                account: self.submitted_by_account,
            },
            proxy: self
                .proxy
                .parse()
                .map_err(|error| repository_error::decode("proxy", error))?,
            existing_certificate: if self.reuse_certificate {
                ExistingCertificate::Reuse
            } else {
                ExistingCertificate::Replace
            },
            cdn: known("cdn", &self.cdn)?,
            status: known("status", &self.status)?,
            created_at: self.created_at,
            finished_at: self.finished_at,
            outcomes,
        })
    }
}

#[derive(FromRow)]
struct ItemRow {
    batch_id: Uuid,
    domain: String,
    status: String,
    step: Option<String>,
    certificate: Option<String>,
    site: Option<String>,
    https: Option<String>,
    cdn: Option<String>,
    note: String,
}

impl TryFrom<ItemRow> for DomainOutcome {
    type Error = sqlx::Error;

    fn try_from(row: ItemRow) -> Result<Self, Self::Error> {
        Ok(Self {
            domain: row
                .domain
                .parse()
                .map_err(|error| repository_error::decode("domain", error))?,
            status: known("status", &row.status)?,
            step: optional("step", row.step.as_deref())?,
            certificate: optional("certificate", row.certificate.as_deref())?,
            site: optional("site", row.site.as_deref())?,
            https: optional("https", row.https.as_deref())?,
            cdn: optional("cdn", row.cdn.as_deref())?,
            note: row.note,
        })
    }
}

#[derive(FromRow)]
struct SummaryRow {
    id: Uuid,
    submitted_by_account: String,
    proxy: String,
    cdn: String,
    status: String,
    created_at: OffsetDateTime,
    finished_at: Option<OffsetDateTime>,
    total: i64,
    succeeded: i64,
    failed: i64,
}

impl TryFrom<SummaryRow> for SiteBatchSummary {
    type Error = sqlx::Error;

    fn try_from(row: SummaryRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            submitted_by_account: row.submitted_by_account,
            proxy: row
                .proxy
                .parse()
                .map_err(|error| repository_error::decode("proxy", error))?,
            cdn: known("cdn", &row.cdn)?,
            status: known("status", &row.status)?,
            created_at: row.created_at,
            finished_at: row.finished_at,
            total: row.total,
            succeeded: row.succeeded,
            failed: row.failed,
        })
    }
}

fn known<T: FromStr<Err = UnknownText>>(
    column: &'static str,
    text: &str,
) -> Result<T, sqlx::Error> {
    text.parse()
        .map_err(|error| repository_error::decode(column, error))
}

fn optional<T: FromStr<Err = UnknownText>>(
    column: &'static str,
    text: Option<&str>,
) -> Result<Option<T>, sqlx::Error> {
    text.map(|text| known(column, text)).transpose()
}

/// 只改还在跑的任务：被标成中断之后，原来那个进程迟到的写入不生效。
async fn update_item(
    connection: &mut PgConnection,
    batch_id: Uuid,
    outcome: &DomainOutcome,
) -> Result<BatchOwnership, sqlx::Error> {
    let updated = sqlx::query(
        "
        UPDATE site_batch_item AS item
        SET status = $3, step = $4, certificate = $5, site = $6, https = $7, note = $8, cdn = $9
        FROM site_batch AS batch
        WHERE batch.id = item.batch_id
          AND batch.status = 'running'
          AND item.batch_id = $1
          AND item.domain = $2
        ",
    )
    .bind(batch_id)
    .bind(outcome.domain.as_str())
    .bind(outcome.status.as_str())
    .bind(outcome.step.map(BatchStep::as_str))
    .bind(outcome.certificate.map(CertificateOutcome::as_str))
    .bind(outcome.site.map(SiteOutcome::as_str))
    .bind(outcome.https.map(HttpsOutcome::as_str))
    // 文本列存不了 NUL，而说明里有面板的原文。
    .bind(outcome.note.replace('\0', ""))
    .bind(outcome.cdn.map(CdnOutcome::as_str))
    .execute(connection)
    .await?;
    Ok(ownership(&updated))
}

/// 更新语句都带着「还在跑」的条件：一行都没改到，就是已经不归调用方了。
fn ownership(updated: &PgQueryResult) -> BatchOwnership {
    if updated.rows_affected() == 0 {
        BatchOwnership::Lost
    } else {
        BatchOwnership::Held
    }
}

fn create_error(error: &sqlx::Error) -> OpsError {
    let is_running_conflict = error
        .as_database_error()
        .is_some_and(|database| database.constraint() == Some(ONE_RUNNING_INDEX));
    if is_running_conflict {
        OpsError::BatchRunning
    } else {
        repository_error::from_sqlx(error)
    }
}

const BATCH_COLUMNS: &str = "
    id, submitted_by, submitted_by_account, proxy, reuse_certificate, cdn, status,
    created_at, finished_at
";

#[async_trait]
impl SiteBatchRepository for PgSiteBatchRepo {
    #[tracing::instrument(name = "pg.site_batches.create", skip_all)]
    async fn create(&self, batch: &SiteBatch) -> Result<(), OpsError> {
        let insert = async {
            let mut transaction = self.pool.begin().await?;
            sqlx::query(
                "
                INSERT INTO site_batch (
                    id, submitted_by, submitted_by_account, proxy, reuse_certificate, status,
                    created_at, heartbeat_at, finished_at, cdn
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8, $9)
                ",
            )
            .bind(batch.id)
            .bind(batch.submitted_by.user_id)
            .bind(&batch.submitted_by.account)
            .bind(batch.proxy.as_str())
            .bind(batch.existing_certificate == ExistingCertificate::Reuse)
            .bind(batch.status.as_str())
            .bind(batch.created_at)
            .bind(batch.finished_at)
            .bind(batch.cdn.as_str())
            .execute(&mut *transaction)
            .await?;
            let domains: Vec<&str> = batch
                .outcomes
                .iter()
                .map(|outcome| outcome.domain.as_str())
                .collect();
            let statuses: Vec<&str> = batch
                .outcomes
                .iter()
                .map(|outcome| outcome.status.as_str())
                .collect();
            sqlx::query(
                "
                INSERT INTO site_batch_item (batch_id, position, domain, status)
                SELECT $1, item.position, item.domain, item.status
                FROM unnest($2::text[], $3::text[])
                    WITH ORDINALITY AS item (domain, status, position)
                ",
            )
            .bind(batch.id)
            .bind(domains)
            .bind(statuses)
            .execute(&mut *transaction)
            .await?;
            transaction.commit().await
        };
        insert.await.map_err(|error| create_error(&error))
    }

    #[tracing::instrument(name = "pg.site_batches.record_outcome", skip_all)]
    async fn record_outcome(
        &self,
        batch_id: Uuid,
        outcome: &DomainOutcome,
    ) -> Result<BatchOwnership, OpsError> {
        let update = async {
            let mut connection = self.pool.acquire().await?;
            update_item(&mut connection, batch_id, outcome).await
        };
        update
            .await
            .map_err(|error| repository_error::from_sqlx(&error))
    }

    #[tracing::instrument(name = "pg.site_batches.heartbeat", skip_all)]
    async fn heartbeat(&self, batch_id: Uuid) -> Result<BatchOwnership, OpsError> {
        // 写和判断都用数据库的 now()：几个后端进程的时钟可能不一致。
        sqlx::query(
            "UPDATE site_batch SET heartbeat_at = now() WHERE id = $1 AND status = 'running'",
        )
        .bind(batch_id)
        .execute(&self.pool)
        .await
        .map(|updated| ownership(&updated))
        .map_err(|error| repository_error::from_sqlx(&error))
    }

    #[tracing::instrument(name = "pg.site_batches.finish", skip_all)]
    async fn finish(
        &self,
        batch_id: Uuid,
        status: BatchStatus,
        at: OffsetDateTime,
        outcomes: &[DomainOutcome],
    ) -> Result<(), OpsError> {
        let update = async {
            let mut transaction = self.pool.begin().await?;
            for outcome in outcomes {
                update_item(&mut transaction, batch_id, outcome).await?;
            }
            sqlx::query(
                "
                UPDATE site_batch
                SET status = $2, finished_at = $3
                WHERE id = $1 AND status = 'running'
                ",
            )
            .bind(batch_id)
            .bind(status.as_str())
            .bind(at)
            .execute(&mut *transaction)
            .await?;
            transaction.commit().await
        };
        update
            .await
            .map_err(|error| repository_error::from_sqlx(&error))
    }

    #[tracing::instrument(name = "pg.site_batches.list", skip_all)]
    async fn list(&self, position: OffsetPosition) -> Result<Page<SiteBatchSummary>, OpsError> {
        let limit = i64::try_from(position.size).unwrap_or(i64::MAX);
        let offset = i64::try_from(
            position
                .page
                .saturating_sub(1)
                .saturating_mul(position.size),
        )
        .unwrap_or(i64::MAX);
        let query = async {
            let rows: Vec<SummaryRow> = sqlx::query_as(
                "
                SELECT batch.id, batch.submitted_by_account, batch.proxy, batch.cdn, batch.status,
                       batch.created_at, batch.finished_at,
                       count(item.position) AS total,
                       count(*) FILTER (WHERE item.status = 'succeeded') AS succeeded,
                       count(*) FILTER (WHERE item.status = 'failed') AS failed
                FROM (
                    SELECT * FROM site_batch
                    ORDER BY created_at DESC, id DESC
                    LIMIT $1 OFFSET $2
                ) AS batch
                LEFT JOIN site_batch_item AS item ON item.batch_id = batch.id
                GROUP BY batch.id, batch.submitted_by_account, batch.proxy, batch.cdn, batch.status,
                         batch.created_at, batch.finished_at
                ORDER BY batch.created_at DESC, batch.id DESC
                ",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;
            let total: i64 = sqlx::query_scalar("SELECT count(*) FROM site_batch")
                .fetch_one(&self.pool)
                .await?;
            let items = rows
                .into_iter()
                .map(SiteBatchSummary::try_from)
                .collect::<Result<_, _>>()?;
            Ok::<_, sqlx::Error>(Page::new_with_offset(
                items,
                position,
                Some(u64::try_from(total).unwrap_or(0)),
            ))
        };
        query
            .await
            .map_err(|error| repository_error::from_sqlx(&error))
    }

    #[tracing::instrument(name = "pg.site_batches.find", skip_all)]
    async fn find(&self, batch_id: Uuid) -> Result<Option<SiteBatch>, OpsError> {
        let query = async {
            let rows = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT {BATCH_COLUMNS} FROM site_batch WHERE id = $1"
            )))
            .bind(batch_id)
            .fetch_all(&self.pool)
            .await?;
            Ok::<_, sqlx::Error>(self.with_outcomes(rows).await?.pop())
        };
        query
            .await
            .map_err(|error| repository_error::from_sqlx(&error))
    }

    #[tracing::instrument(name = "pg.site_batches.find_stalled", skip_all)]
    async fn find_stalled(&self, idle_for: Duration) -> Result<Vec<SiteBatch>, OpsError> {
        let query = async {
            let rows: Vec<BatchRow> = sqlx::query_as(AssertSqlSafe(format!(
                "
                SELECT {BATCH_COLUMNS} FROM site_batch
                WHERE status = 'running' AND heartbeat_at < now() - make_interval(secs => $1)
                "
            )))
            .bind(idle_for.as_seconds_f64())
            .fetch_all(&self.pool)
            .await?;
            // 绝大多数时候一条都没有，省掉第二次查询。
            if rows.is_empty() {
                return Ok(Vec::new());
            }
            self.with_outcomes(rows).await
        };
        query
            .await
            .map_err(|error: sqlx::Error| repository_error::from_sqlx(&error))
    }
}
