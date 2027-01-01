//! [`OpsStore`] 的 Postgres 实现(ops schema,role=ops;表见 `migrations/ops`)。
//! 落一分钟 = 一个事务:写分钟表 + 累加进小时表与小时明细(upsert 相加,直方图用 `add_buckets`)。

use async_trait::async_trait;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool, Postgres, QueryBuilder, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::active_users::{ActiveUser, Audience, OnlineUsers};
use super::gauge::{Gauge, GaugeReading, GaugeRow};
use super::histogram::{Histogram, SLOTS};
use super::marker::Marker;
use super::store::{
    DbOperationTotals, InstanceDbOperationTotals, InstanceRouteTotals, LogEntry, LogPage, LogQuery,
    MinuteRecord, OpsStore, PageActivity, PageRow, PeriodTotals, PurgeCounts, Retention,
    RouteTotals, SeriesRow, Service, Severity, StoredLog, Tier, hour_start, minute_start,
};
use crate::infra::offset_window::{OffsetWindow, ScanFrom, total_from_page};
use crate::infra::page_gathering::{
    BEGIN_GATHERING, FilteredList, Gathered, PageGathering, Sample, Wanted, contains_pattern,
    gather, sample_query,
};
use crate::infra::pg::{BEGIN_READ_SNAPSHOT, saturating_i64};
use crate::infra::rollup_range::{RollupRange, TimeBounds};
use crate::kernel::time_range::TimeRange;

/// ops schema 上的 [`OpsStore`]。
pub struct PgOpsStore {
    pool: PgPool,
}

impl PgOpsStore {
    /// `pool` 连的是 ops 账号(search_path 落在 ops schema)。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 删光 `table` 里 `time_column` 早于 `cutoff` 的行,返回删了多少。`table` / `time_column` 只会是常量。
    ///
    /// 分批,每批一个短事务:日志风暴 15 天后一起到期、或者停了很多天再启动时,一条 DELETE 会是删几百万行的大事务,
    /// 期间整个库的 vacuum 都清不掉新的死行,中途失败还得从头来。
    async fn delete_expired(
        &self,
        table: &str,
        time_column: &str,
        cutoff: OffsetDateTime,
    ) -> sqlx::Result<u64> {
        const BATCH: u64 = 5000;
        // 按时间从旧到新取,走时间列的索引;拿行的物理位置删,不用每张表各写各的主键。
        let sql = format!(
            "delete from {table} where ctid = any(array(\
             select ctid from {table} where {time_column} < $1 order by {time_column} limit $2))"
        );
        let mut total = 0;
        loop {
            let deleted = sqlx::query(AssertSqlSafe(sql.clone()))
                .bind(cutoff)
                .bind(saturating_i64(BATCH))
                .execute(&self.pool)
                .await?
                .rows_affected();
            total += deleted;
            if deleted < BATCH {
                return Ok(total);
            }
        }
    }
}

const TOTAL_COLUMNS: &str = "requests, errors_4xx, errors_5xx, latency_buckets, db_calls, db_latency_buckets, \
     outbox_published, outbox_failures, projector_processed, projector_failed, in_flight_max, \
     pool_in_use_max, pool_max, sse_max, projector_pending_max, rss_bytes_max, cpu_percent_max";

/// 取出每条日志的同一个字段,作为批量插入的一列。
fn column<'log, T>(logs: &'log [LogEntry], field: impl Fn(&'log LogEntry) -> T) -> Vec<T> {
    logs.iter().map(field).collect()
}

/// PG bigint → 计数(负数当 0)。
fn non_negative_u64(value: i64) -> u64 {
    value.max(0) as u64
}

/// 汇总行的 upsert:计数相加、读数取大。`table` 只会是常量表名。
fn upsert_totals_sql(table: &str) -> String {
    format!(
        "insert into {table} (instance, bucket, {TOTAL_COLUMNS}) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19) \
         on conflict (instance, bucket) do update set \
           requests = {table}.requests + excluded.requests, \
           errors_4xx = {table}.errors_4xx + excluded.errors_4xx, \
           errors_5xx = {table}.errors_5xx + excluded.errors_5xx, \
           latency_buckets = add_buckets({table}.latency_buckets, excluded.latency_buckets), \
           db_calls = {table}.db_calls + excluded.db_calls, \
           db_latency_buckets = add_buckets({table}.db_latency_buckets, excluded.db_latency_buckets), \
           outbox_published = {table}.outbox_published + excluded.outbox_published, \
           outbox_failures = {table}.outbox_failures + excluded.outbox_failures, \
           projector_processed = {table}.projector_processed + excluded.projector_processed, \
           projector_failed = {table}.projector_failed + excluded.projector_failed, \
           in_flight_max = greatest({table}.in_flight_max, excluded.in_flight_max), \
           pool_in_use_max = greatest({table}.pool_in_use_max, excluded.pool_in_use_max), \
           pool_max = greatest({table}.pool_max, excluded.pool_max), \
           sse_max = greatest({table}.sse_max, excluded.sse_max), \
           projector_pending_max = greatest({table}.projector_pending_max, excluded.projector_pending_max), \
           rss_bytes_max = greatest({table}.rss_bytes_max, excluded.rss_bytes_max), \
           cpu_percent_max = greatest({table}.cpu_percent_max, excluded.cpu_percent_max)"
    )
}

async fn upsert_totals(
    connection: &mut PgConnection,
    table: &str,
    instance: &str,
    bucket: OffsetDateTime,
    totals: &PeriodTotals,
) -> sqlx::Result<()> {
    // 表名只来自本文件的常量(metric_minute / metric_hour),其余全是绑定参数。
    sqlx::query(AssertSqlSafe(upsert_totals_sql(table)))
        .bind(instance)
        .bind(bucket)
        .bind(saturating_i64(totals.requests))
        .bind(saturating_i64(totals.errors_4xx))
        .bind(saturating_i64(totals.errors_5xx))
        .bind(totals.latency.counts())
        .bind(saturating_i64(totals.db_calls))
        .bind(totals.db_latency.counts())
        .bind(saturating_i64(totals.outbox_published))
        .bind(saturating_i64(totals.outbox_failures))
        .bind(saturating_i64(totals.projector_processed))
        .bind(saturating_i64(totals.projector_failed))
        .bind(saturating_i64(totals.in_flight_max))
        .bind(saturating_i64(totals.pool_in_use_max))
        .bind(saturating_i64(totals.pool_max))
        .bind(saturating_i64(totals.sse_max))
        .bind(saturating_i64(totals.projector_pending_max))
        .bind(totals.rss_bytes_max.map(saturating_i64))
        .bind(totals.cpu_percent_max)
        .execute(connection)
        .await
        .map(|_| ())
}

fn page_table(tier: Tier) -> &'static str {
    match tier {
        Tier::Minute => "page_minute",
        Tier::Hour => "page_hour",
    }
}

/// `sum(列)`,别名就是列名。
fn total(column: &str) -> String {
    format!("coalesce(sum({column}), 0)::bigint as {column}")
}

/// 直方图逐桶求和,别名就是列名。按下标逐个 `sum`:比拆成行再聚合快一个数量级;桶数取自 [`Histogram`],两边不会对不上。
fn bucket_totals(column: &str) -> String {
    let slots: Vec<String> = (1..=SLOTS)
        .map(|slot| format!("coalesce(sum({column}[{slot}]), 0)::bigint"))
        .collect();
    format!("array[{}] as {column}", slots.join(", "))
}

/// [`TOTAL_COLUMNS`] 各列的聚合,和 [`PeriodTotals::merge`] 同口径:计数相加、直方图逐桶相加、读数取大。
fn total_aggregates() -> String {
    TOTAL_COLUMNS
        .split(", ")
        .map(|column| {
            let column = column.trim();
            if column.ends_with("_buckets") {
                bucket_totals(column)
            } else if column.ends_with("_max") {
                format!("max({column}) as {column}")
            } else {
                total(column)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// 一种明细的两层表(列名相同,时间列分别是 `day` / `bucket`)。
struct DetailTables {
    columns: &'static str,
    daily: &'static str,
    hourly: &'static str,
}

/// 范围内的明细行:整天读按天的合计(迁移 0013),头尾不满一天的零头读小时行。
fn push_detail_slices(query: &mut QueryBuilder<Postgres>, range: TimeRange, tables: DetailTables) {
    let DetailTables {
        columns,
        daily,
        hourly,
    } = tables;
    let cells = RollupRange::new(range.into(), Duration::DAY);
    query.push(format!("select {columns} from {daily} where "));
    match cells.whole {
        Some(TimeBounds {
            from: Some(from),
            to: Some(to),
        }) => {
            query
                .push("day >= ")
                .push_bind(from.date())
                .push(" and day < ")
                .push_bind(to.date());
        }
        Some(_) | None => {
            query.push("false");
        }
    }
    for edge in cells.edges {
        query
            .push(format!(
                " union all select {columns} from {hourly} where bucket >= "
            ))
            .push_bind(edge.from)
            .push(" and bucket < ")
            .push_bind(edge.to);
    }
}

/// 没有关键词和请求 id 时,日志总数从 `log_record_hour` 算;那两个条件汇总表里没有这一维。
fn counted_by_rollup(query: &LogQuery) -> bool {
    query.query.is_none() && query.request_id.is_none()
}

/// 汇总表和原始表都有的几个条件(接在 `where true` 后面)。
fn push_log_kind(sql: &mut QueryBuilder<Postgres>, query: &LogQuery) {
    // WARN 以上 = 全部(只收 WARN 和 ERROR),不用写条件。
    match query.min_severity {
        Some(Severity::Error) => {
            sql.push(" and severity = 'ERROR'");
        }
        Some(Severity::Warn) => {
            sql.push(" and severity in ('WARN', 'ERROR')");
        }
        None => {}
    }
    if let Some(instance) = &query.instance {
        sql.push(" and instance = ").push_bind(instance.clone());
    }
    if let Some(service) = query.service {
        sql.push(" and service = ").push_bind(service.as_str());
    }
}

fn push_log_time(sql: &mut QueryBuilder<Postgres>, column: &str, bounds: TimeBounds) {
    if let Some(from) = bounds.from {
        sql.push(format!(" and {column} >= ")).push_bind(from);
    }
    if let Some(to) = bounds.to {
        sql.push(format!(" and {column} < ")).push_bind(to);
    }
}

/// 查询给的时间范围。
fn asked_time(query: &LogQuery) -> TimeBounds {
    TimeBounds {
        from: query.from,
        to: query.to,
    }
}

/// 日志查询的全部条件(接在 `where true` 后面)。列表和 count 共用。
fn push_log_filters(sql: &mut QueryBuilder<Postgres>, query: &LogQuery) {
    push_log_time(sql, "ts", asked_time(query));
    push_log_kind(sql, query);
    if let Some(request_id) = &query.request_id {
        sql.push(" and request_id = ").push_bind(request_id.clone());
    }
    if let Some(term) = &query.query {
        push_log_contains(sql, term);
    }
}

/// 正文 / 来源模块 / 接口里有一个包含这个词。
fn push_log_contains(sql: &mut QueryBuilder<Postgres>, term: &str) {
    let pattern = contains_pattern(term);
    sql.push(" and (body ilike ")
        .push_bind(pattern.clone())
        .push(" or target ilike ")
        .push_bind(pattern.clone())
        .push(" or route ilike ")
        .push_bind(pattern)
        .push(")");
}

fn stored_log(row: &PgRow) -> anyhow::Result<StoredLog> {
    let severity: String = row.try_get("severity")?;
    let attributes: String = row.try_get("attributes")?;
    let service: String = row.try_get("service")?;
    let status: Option<i32> = row.try_get("status")?;
    Ok(StoredLog {
        id: row.try_get("id")?,
        entry: LogEntry {
            timestamp: row.try_get("ts")?,
            instance: row.try_get("instance")?,
            service: service.parse().unwrap_or(Service::App),
            severity: severity.parse().unwrap_or(Severity::Warn),
            target: row.try_get("target")?,
            body: row.try_get("body")?,
            request_id: row.try_get("request_id")?,
            method: row.try_get("method")?,
            route: row.try_get("route")?,
            status: status.and_then(|status| u16::try_from(status).ok()),
            duration_ms: row.try_get("duration_ms")?,
            attributes: serde_json::from_str(&attributes).unwrap_or_default(),
        },
    })
}

impl PgOpsStore {
    /// 取一页日志(和顺手带回来的总数):里层只取主键,外层按主键取整行(深翻页时跳过的行不回表)。
    async fn fetch_logs(
        connection: &mut PgConnection,
        query: &LogQuery,
        window: OffsetWindow,
        gathering: PageGathering,
    ) -> anyhow::Result<Gathered<StoredLog>> {
        if window.take == 0 {
            return Ok(Gathered {
                rows: Vec::new(),
                total: None,
            });
        }
        let direction = match window.from {
            ScanFrom::Start => "desc",
            ScanFrom::End => "asc",
        };
        let order = format!(" order by ts {direction}, id {direction}");
        let mut sql: QueryBuilder<Postgres> = QueryBuilder::new(
            "select id, ts, instance, service, severity, target, body, request_id, method, route, status, \
             duration_ms, attributes::text as attributes",
        );
        match gathering {
            // 日志没有二字组索引,抽样也就从不选 `AllMatches`(空表除外)。
            PageGathering::InOrder | PageGathering::AllMatches | PageGathering::FullScan => {
                sql.push(if gathering.counts() {
                    ", matched from (select id, count(*) over () as matched from log_record where true"
                } else {
                    " from (select id from log_record where true"
                });
            }
            PageGathering::InOrderWithin(rows) => {
                sql.push(" from (select id from (select * from log_record where true");
                push_log_time(&mut sql, "ts", asked_time(query));
                sql.push(&order)
                    .push(" limit ")
                    .push_bind(saturating_i64(rows))
                    .push(") log_record where true");
            }
        }
        push_log_filters(&mut sql, query);
        if gathering == PageGathering::FullScan {
            // 让规划器认不出排序索引(见 `PageGathering::FullScan`)。
            sql.push(format!(
                " order by coalesce(ts, ts) {direction}, id {direction}"
            ));
        } else {
            sql.push(&order);
        }
        sql.push(" limit ")
            .push_bind(saturating_i64(window.take))
            .push(" offset ")
            .push_bind(saturating_i64(window.skip))
            .push(") page join log_record using (id)")
            .push(&order);
        let rows = sql.build().fetch_all(connection).await?;
        let total: Option<i64> = match rows.first() {
            Some(row) if gathering.counts() => Some(row.try_get("matched")?),
            Some(_) | None => None,
        };
        let logs: anyhow::Result<Vec<StoredLog>> = rows.iter().map(stored_log).collect();
        Ok(Gathered {
            rows: window.restore(logs?),
            total: total.map(non_negative_u64),
        })
    }

    /// 没有关键词的日志:按时间顺序取就行。
    async fn log_page_in_order(
        connection: &mut PgConnection,
        query: &LogQuery,
    ) -> anyhow::Result<LogPage> {
        const IN_ORDER: PageGathering = PageGathering::InOrder;
        let offset = query.offset();
        if counted_by_rollup(query) {
            let total = Self::rolled_up_log_total(connection, query).await?;
            let window = OffsetWindow::new_with_total(offset, query.size, total);
            let (page, total) = match window.from {
                ScanFrom::Start => {
                    let page = Self::fetch_logs(connection, query, window, IN_ORDER).await?;
                    (page, total)
                }
                // 从末尾数的位置取决于总数:两条语句之间有日志写入或清理就会错位,所以在同一份快照里重读总数再取。
                ScanFrom::End => {
                    let mut snapshot = connection.begin_with(BEGIN_READ_SNAPSHOT).await?;
                    let total = Self::rolled_up_log_total(&mut snapshot, query).await?;
                    let window = OffsetWindow::new_with_total(offset, query.size, total);
                    let page = Self::fetch_logs(&mut snapshot, query, window, IN_ORDER).await?;
                    (page, total)
                }
            };
            return Ok(LogPage {
                logs: page.rows,
                total,
            });
        }
        let window = OffsetWindow::new(offset, query.size);
        let logs = Self::fetch_logs(connection, query, window, IN_ORDER)
            .await?
            .rows;
        let total = match total_from_page(offset, query.size, logs.len()) {
            Some(total) => total,
            None => Self::counted_log_total(connection, query).await?,
        };
        Ok(LogPage { logs, total })
    }

    async fn rolled_up_log_total(
        connection: &mut PgConnection,
        query: &LogQuery,
    ) -> anyhow::Result<u64> {
        let range = RollupRange::new(
            TimeBounds {
                from: query.from,
                to: query.to,
            },
            Duration::HOUR,
        );
        let mut sql: QueryBuilder<Postgres> = QueryBuilder::new("select 0::bigint");
        if let Some(whole) = range.whole {
            sql.push(
                " + (select coalesce(sum(records), 0)::bigint from log_record_hour where true",
            );
            push_log_time(&mut sql, "hour", whole);
            push_log_kind(&mut sql, query);
            sql.push(")");
        }
        for edge in range.edges {
            sql.push(" + (select count(*) from log_record where true");
            push_log_time(&mut sql, "ts", edge.into());
            push_log_kind(&mut sql, query);
            sql.push(")");
        }
        let total: i64 = sql.build_query_scalar().fetch_one(connection).await?;
        Ok(non_negative_u64(total))
    }

    async fn counted_log_total(
        connection: &mut PgConnection,
        query: &LogQuery,
    ) -> anyhow::Result<u64> {
        let mut sql: QueryBuilder<Postgres> =
            QueryBuilder::new("select count(*) from log_record where true");
        push_log_filters(&mut sql, query);
        let total: i64 = sql.build_query_scalar().fetch_one(connection).await?;
        Ok(non_negative_u64(total))
    }
}

/// 带关键词的日志,取法由 [`gather`] 挑。
struct FilteredLogs<'a> {
    connection: &'a mut PgConnection,
    query: &'a LogQuery,
}

impl FilteredList for FilteredLogs<'_> {
    type Row = StoredLog;
    type Error = anyhow::Error;

    async fn sample(&mut self) -> anyhow::Result<Sample> {
        let query = self.query;
        let sample = sample_query(
            "log_record",
            "log_record",
            // 没有索引圈得出关键词。
            |_| {},
            |sql| push_log_filters(sql, query),
        )
        .build_query_as()
        .fetch_one(&mut *self.connection)
        .await?;
        Ok(sample)
    }

    async fn fetch(&mut self, gathering: PageGathering) -> anyhow::Result<Gathered<StoredLog>> {
        let window = OffsetWindow::new(self.query.offset(), self.query.size);
        PgOpsStore::fetch_logs(self.connection, self.query, window, gathering).await
    }

    async fn count(&mut self, _by_grams: bool) -> anyhow::Result<u64> {
        PgOpsStore::counted_log_total(self.connection, self.query).await
    }
}

fn totals_from_row(row: &PgRow) -> sqlx::Result<PeriodTotals> {
    let latency_buckets: Vec<i64> = row.try_get("latency_buckets")?;
    let db_latency_buckets: Vec<i64> = row.try_get("db_latency_buckets")?;
    let rss_bytes_max: Option<i64> = row.try_get("rss_bytes_max")?;
    Ok(PeriodTotals {
        requests: non_negative_u64(row.try_get("requests")?),
        errors_4xx: non_negative_u64(row.try_get("errors_4xx")?),
        errors_5xx: non_negative_u64(row.try_get("errors_5xx")?),
        latency: Histogram::from_counts(&latency_buckets),
        db_calls: non_negative_u64(row.try_get("db_calls")?),
        db_latency: Histogram::from_counts(&db_latency_buckets),
        outbox_published: non_negative_u64(row.try_get("outbox_published")?),
        outbox_failures: non_negative_u64(row.try_get("outbox_failures")?),
        projector_processed: non_negative_u64(row.try_get("projector_processed")?),
        projector_failed: non_negative_u64(row.try_get("projector_failed")?),
        in_flight_max: non_negative_u64(row.try_get("in_flight_max")?),
        pool_in_use_max: non_negative_u64(row.try_get("pool_in_use_max")?),
        pool_max: non_negative_u64(row.try_get("pool_max")?),
        sse_max: non_negative_u64(row.try_get("sse_max")?),
        projector_pending_max: non_negative_u64(row.try_get("projector_pending_max")?),
        rss_bytes_max: rss_bytes_max.map(non_negative_u64),
        cpu_percent_max: row.try_get("cpu_percent_max")?,
    })
}

#[async_trait]
impl OpsStore for PgOpsStore {
    async fn record_minute(&self, record: &MinuteRecord) -> anyhow::Result<()> {
        let hour = hour_start(record.bucket);
        let mut transaction = self.pool.begin().await?;
        upsert_totals(
            &mut transaction,
            "metric_minute",
            &record.instance,
            record.bucket,
            &record.totals,
        )
        .await?;
        upsert_totals(
            &mut transaction,
            "metric_hour",
            &record.instance,
            hour,
            &record.totals,
        )
        .await?;
        for route in &record.routes {
            sqlx::query(
                "insert into route_hour (instance, bucket, method, route, requests, errors_4xx, errors_5xx, latency_buckets) \
                 values ($1, $2, $3, $4, $5, $6, $7, $8) \
                 on conflict (instance, bucket, method, route) do update set \
                   requests = route_hour.requests + excluded.requests, \
                   errors_4xx = route_hour.errors_4xx + excluded.errors_4xx, \
                   errors_5xx = route_hour.errors_5xx + excluded.errors_5xx, \
                   latency_buckets = add_buckets(route_hour.latency_buckets, excluded.latency_buckets)",
            )
            .bind(&record.instance)
            .bind(hour)
            .bind(&route.method)
            .bind(&route.route)
            .bind(saturating_i64(route.requests))
            .bind(saturating_i64(route.errors_4xx))
            .bind(saturating_i64(route.errors_5xx))
            .bind(route.latency.counts())
            .execute(&mut *transaction)
            .await?;
        }
        for operation in &record.db_operations {
            sqlx::query(
                "insert into db_op_hour (instance, bucket, operation, calls, latency_buckets) \
                 values ($1, $2, $3, $4, $5) \
                 on conflict (instance, bucket, operation) do update set \
                   calls = db_op_hour.calls + excluded.calls, \
                   latency_buckets = add_buckets(db_op_hour.latency_buckets, excluded.latency_buckets)",
            )
            .bind(&record.instance)
            .bind(hour)
            .bind(&operation.operation)
            .bind(saturating_i64(operation.latency.total()))
            .bind(operation.latency.counts())
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    async fn insert_logs(&self, logs: &[LogEntry]) -> anyhow::Result<()> {
        if logs.is_empty() {
            return Ok(());
        }
        // 一条语句写完整批(一列一个数组);按 logs 里的先后取 id,同一时刻的日志倒序列出来时顺序才稳定。
        sqlx::query(
            "insert into log_record (ts, instance, service, severity, target, body, request_id, method, route, status, duration_ms, attributes) \
             select ts, instance, service, severity, target, body, request_id, method, route, status, duration_ms, attributes::jsonb \
             from unnest($1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], \
                         $9::text[], $10::integer[], $11::double precision[], $12::text[]) \
                  with ordinality as entry (ts, instance, service, severity, target, body, request_id, method, route, \
                                            status, duration_ms, attributes, position) \
             order by position",
        )
        .bind(column(logs, |entry| entry.timestamp))
        .bind(column(logs, |entry| entry.instance.as_str()))
        .bind(column(logs, |entry| entry.service.as_str()))
        .bind(column(logs, |entry| entry.severity.as_str()))
        .bind(column(logs, |entry| entry.target.as_str()))
        .bind(column(logs, |entry| entry.body.as_str()))
        .bind(column(logs, |entry| entry.request_id.as_deref()))
        .bind(column(logs, |entry| entry.method.as_deref()))
        .bind(column(logs, |entry| entry.route.as_deref()))
        .bind(column(logs, |entry| entry.status.map(i32::from)))
        .bind(column(logs, |entry| entry.duration_ms))
        .bind(column(logs, |entry| {
            Value::Object(entry.attributes.clone()).to_string()
        }))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn series(
        &self,
        tier: Tier,
        range: TimeRange,
        step: Duration,
    ) -> anyhow::Result<Vec<SeriesRow>> {
        let TimeRange { from, to } = range;
        let table = match tier {
            Tier::Minute => "metric_minute",
            Tier::Hour => "metric_hour",
        };
        // 分格和相加都在库里做:7 天的分钟行有上万条,搬进进程再加要几百毫秒。
        // 表名来自上面的 match(常量),时间是绑定参数。
        let rows = sqlx::query(AssertSqlSafe(format!(
            "select instance, date_bin(make_interval(secs => $3), bucket, $1) as bucket, {} from {table} \
             where bucket >= $1 and bucket < $2 group by 1, 2 order by 2, 1",
            total_aggregates()
        )))
        .bind(from)
        .bind(to)
        .bind(step.as_seconds_f64())
        .fetch_all(&self.pool)
        .await?;
        let series: sqlx::Result<Vec<SeriesRow>> = rows
            .iter()
            .map(|row| {
                Ok(SeriesRow {
                    instance: row.try_get("instance")?,
                    bucket: row.try_get("bucket")?,
                    totals: totals_from_row(row)?,
                })
            })
            .collect();
        Ok(series?)
    }

    async fn route_totals(&self, range: TimeRange) -> anyhow::Result<Vec<InstanceRouteTotals>> {
        let mut query: QueryBuilder<Postgres> = QueryBuilder::new(format!(
            "select instance, method, route, {}, {}, {}, {} from (",
            total("requests"),
            total("errors_4xx"),
            total("errors_5xx"),
            bucket_totals("latency_buckets"),
        ));
        push_detail_slices(
            &mut query,
            range,
            DetailTables {
                columns: "instance, method, route, requests, errors_4xx, errors_5xx, latency_buckets",
                daily: "route_day",
                hourly: "route_hour",
            },
        );
        query.push(
            r#") details group by instance, method, route
               order by instance collate "C", method collate "C", route collate "C""#,
        );
        let rows = query.build().fetch_all(&self.pool).await?;
        let totals: sqlx::Result<Vec<InstanceRouteTotals>> = rows
            .iter()
            .map(|row| {
                let latency_buckets: Vec<i64> = row.try_get("latency_buckets")?;
                Ok(InstanceRouteTotals {
                    instance: row.try_get("instance")?,
                    totals: RouteTotals {
                        method: row.try_get("method")?,
                        route: row.try_get("route")?,
                        requests: non_negative_u64(row.try_get("requests")?),
                        errors_4xx: non_negative_u64(row.try_get("errors_4xx")?),
                        errors_5xx: non_negative_u64(row.try_get("errors_5xx")?),
                        latency: Histogram::from_counts(&latency_buckets),
                    },
                })
            })
            .collect();
        Ok(totals?)
    }

    async fn db_operation_totals(
        &self,
        range: TimeRange,
    ) -> anyhow::Result<Vec<InstanceDbOperationTotals>> {
        let mut query: QueryBuilder<Postgres> = QueryBuilder::new(format!(
            "select instance, operation, {} from (",
            bucket_totals("latency_buckets")
        ));
        push_detail_slices(
            &mut query,
            range,
            DetailTables {
                columns: "instance, operation, latency_buckets",
                daily: "db_op_day",
                hourly: "db_op_hour",
            },
        );
        query.push(
            r#") details group by instance, operation
               order by instance collate "C", operation collate "C""#,
        );
        let rows = query.build().fetch_all(&self.pool).await?;
        let totals: sqlx::Result<Vec<InstanceDbOperationTotals>> = rows
            .iter()
            .map(|row| {
                let latency_buckets: Vec<i64> = row.try_get("latency_buckets")?;
                Ok(InstanceDbOperationTotals {
                    instance: row.try_get("instance")?,
                    totals: DbOperationTotals {
                        operation: row.try_get("operation")?,
                        latency: Histogram::from_counts(&latency_buckets),
                    },
                })
            })
            .collect();
        Ok(totals?)
    }

    async fn record_gauges(
        &self,
        at: OffsetDateTime,
        readings: &[GaugeReading],
    ) -> anyhow::Result<()> {
        if readings.is_empty() {
            return Ok(());
        }
        let names: Vec<&str> = readings
            .iter()
            .map(|reading| reading.gauge.as_str())
            .collect();
        let values: Vec<f64> = readings.iter().map(|reading| reading.value).collect();
        let mut transaction = self.pool.begin().await?;
        for (table, bucket) in [
            ("gauge_minute", minute_start(at)),
            ("gauge_hour", hour_start(at)),
        ] {
            // 表名只来自上面两个常量。
            sqlx::query(AssertSqlSafe(format!(
                "insert into {table} (gauge, bucket, value) \
                 select gauge, $1, value from unnest($2::text[], $3::double precision[]) as reading (gauge, value) \
                 order by gauge \
                 on conflict (gauge, bucket) do update set value = greatest({table}.value, excluded.value)"
            )))
            .bind(bucket)
            .bind(&names)
            .bind(&values)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    async fn gauge_series(
        &self,
        tier: Tier,
        range: TimeRange,
        step: Duration,
        gauges: &[Gauge],
    ) -> anyhow::Result<Vec<GaugeRow>> {
        let table = match tier {
            Tier::Minute => "gauge_minute",
            Tier::Hour => "gauge_hour",
        };
        let names: Vec<&str> = gauges.iter().map(|gauge| gauge.as_str()).collect();
        // 表名来自上面的 match(常量),其余是绑定参数。
        let rows = sqlx::query(AssertSqlSafe(format!(
            r#"select gauge, date_bin(make_interval(secs => $3), bucket, $1) as bucket, max(value) as value
               from {table} where gauge = any($4) and bucket >= $1 and bucket < $2
               group by 1, 2 order by gauge collate "C", 2"#
        )))
        .bind(range.from)
        .bind(range.to)
        .bind(step.as_seconds_f64())
        .bind(&names)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let name: String = row.try_get("gauge")?;
                Ok(GaugeRow {
                    gauge: name.parse()?,
                    bucket: row.try_get("bucket")?,
                    value: row.try_get("value")?,
                })
            })
            .collect()
    }

    async fn record_markers(&self, markers: &[Marker]) -> anyhow::Result<()> {
        if markers.is_empty() {
            return Ok(());
        }
        let times: Vec<OffsetDateTime> = markers.iter().map(|marker| marker.at).collect();
        let kinds: Vec<&str> = markers.iter().map(|marker| marker.kind.as_str()).collect();
        let labels: Vec<&str> = markers.iter().map(|marker| marker.label.as_str()).collect();
        sqlx::query(
            "insert into marker (at, kind, label) \
             select * from unnest($1::timestamptz[], $2::text[], $3::text[]) on conflict do nothing",
        )
        .bind(&times)
        .bind(&kinds)
        .bind(&labels)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn markers(&self, range: TimeRange) -> anyhow::Result<Vec<Marker>> {
        let rows = sqlx::query(
            r#"select at, kind, label from marker where at >= $1 and at < $2
               order by at, kind collate "C", label collate "C""#,
        )
        .bind(range.from)
        .bind(range.to)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let kind: String = row.try_get("kind")?;
                Ok(Marker {
                    at: row.try_get("at")?,
                    kind: kind.parse()?,
                    label: row.try_get("label")?,
                })
            })
            .collect()
    }

    async fn record_pages(&self, at: OffsetDateTime, pages: &[PageActivity]) -> anyhow::Result<()> {
        let mut transaction = self.pool.begin().await?;
        for (table, bucket) in [
            ("page_minute", minute_start(at)),
            ("page_hour", hour_start(at)),
        ] {
            // 表名只来自上面两个常量。
            let sql = format!(
                "insert into {table} (page, bucket, load_buckets, errors) values ($1, $2, $3, $4) \
                 on conflict (page, bucket) do update set \
                   load_buckets = add_buckets({table}.load_buckets, excluded.load_buckets), \
                   errors = {table}.errors + excluded.errors"
            );
            for visited in pages {
                sqlx::query(AssertSqlSafe(sql.clone()))
                    .bind(&visited.page)
                    .bind(bucket)
                    .bind(visited.load.counts())
                    .bind(saturating_i64(visited.errors))
                    .execute(&mut *transaction)
                    .await?;
            }
        }
        transaction.commit().await?;
        Ok(())
    }

    async fn page_series(
        &self,
        tier: Tier,
        range: TimeRange,
        step: Duration,
    ) -> anyhow::Result<Vec<PageRow>> {
        // 表名来自 `page_table`(常量),其余是绑定参数。哪一边的规则同 `Audience::of_page`。
        let rows = sqlx::query(AssertSqlSafe(format!(
            "select date_bin(make_interval(secs => $3), bucket, $1) as bucket, \
                    case when page = '/admin' or page like '/admin/%' then 'admin' \
                         when page like '/%' then 'frontend' end as audience, {}, {} from {} \
             where bucket >= $1 and bucket < $2 group by 1, 2 order by 1, 2 desc nulls first",
            bucket_totals("load_buckets"),
            total("errors"),
            page_table(tier),
        )))
        .bind(range.from)
        .bind(range.to)
        .bind(step.as_seconds_f64())
        .fetch_all(&self.pool)
        .await?;
        let series: sqlx::Result<Vec<PageRow>> = rows
            .iter()
            .map(|row| {
                let load_buckets: Vec<i64> = row.try_get("load_buckets")?;
                let audience: Option<String> = row.try_get("audience")?;
                Ok(PageRow {
                    bucket: row.try_get("bucket")?,
                    audience: audience.and_then(|name| name.parse().ok()),
                    load: Histogram::from_counts(&load_buckets),
                    errors: non_negative_u64(row.try_get("errors")?),
                })
            })
            .collect();
        Ok(series?)
    }

    async fn page_totals(&self, tier: Tier, range: TimeRange) -> anyhow::Result<Vec<PageActivity>> {
        let rows = sqlx::query(AssertSqlSafe(format!(
            r#"select page, {}, {} from {} where bucket >= $1 and bucket < $2
               group by page order by page collate "C""#,
            bucket_totals("load_buckets"),
            total("errors"),
            page_table(tier),
        )))
        .bind(range.from)
        .bind(range.to)
        .fetch_all(&self.pool)
        .await?;
        let totals: sqlx::Result<Vec<PageActivity>> = rows
            .iter()
            .map(|row| {
                let load_buckets: Vec<i64> = row.try_get("load_buckets")?;
                Ok(PageActivity {
                    page: row.try_get("page")?,
                    load: Histogram::from_counts(&load_buckets),
                    errors: non_negative_u64(row.try_get("errors")?),
                })
            })
            .collect();
        Ok(totals?)
    }

    async fn logs(&self, query: &LogQuery) -> anyhow::Result<LogPage> {
        let mut connection = self.pool.acquire().await?;
        if query.query.is_none() {
            return Self::log_page_in_order(&mut connection, query).await;
        }
        let mut transaction = connection.begin_with(BEGIN_GATHERING).await?;
        let mut logs = FilteredLogs {
            connection: &mut transaction,
            query,
        };
        let wanted = Wanted {
            skip: query.offset(),
            take: query.size,
            with_total: true,
        };
        let Gathered { rows, total } = gather(&mut logs, wanted).await?;
        Ok(LogPage {
            logs: rows,
            total: total.unwrap_or_default(),
        })
    }

    async fn record_active_users(&self, users: &[ActiveUser]) -> anyhow::Result<()> {
        if users.is_empty() {
            return Ok(());
        }
        let audiences: Vec<&str> = users.iter().map(|user| user.audience.as_str()).collect();
        let ids: Vec<Uuid> = users.iter().map(|user| user.user_id).collect();
        let times: Vec<OffsetDateTime> = users.iter().map(|user| user.last_seen_at).collect();
        // 按主键排好再写:几个进程同时写同一批人,加锁的先后一致,不会互相等。
        sqlx::query(
            "insert into active_user (audience, user_id, last_seen_at) \
             select * from unnest($1::text[], $2::uuid[], $3::timestamptz[]) as seen (audience, user_id, last_seen_at) \
             order by audience, user_id \
             on conflict (audience, user_id) do update \
             set last_seen_at = greatest(active_user.last_seen_at, excluded.last_seen_at)",
        )
        .bind(&audiences)
        .bind(&ids)
        .bind(&times)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn online_users(
        &self,
        since: OffsetDateTime,
        excluded: &[Uuid],
    ) -> anyhow::Result<OnlineUsers> {
        let rows = sqlx::query(
            "select audience, count(*) as users from active_user \
             where last_seen_at >= $1 and user_id <> all($2) group by audience",
        )
        .bind(since)
        .bind(excluded)
        .fetch_all(&self.pool)
        .await?;
        let mut online = OnlineUsers::default();
        for row in &rows {
            let audience: String = row.try_get("audience")?;
            let users = non_negative_u64(row.try_get("users")?);
            match audience.parse()? {
                Audience::Frontend => online.frontend = users,
                Audience::Admin => online.admin = users,
            }
        }
        Ok(online)
    }

    async fn purge(&self, now: OffsetDateTime) -> anyhow::Result<PurgeCounts> {
        let minutes = self
            .delete_expired("metric_minute", "bucket", now - Retention::MINUTE)
            .await?;
        let hours = self
            .delete_expired("metric_hour", "bucket", now - Retention::HOUR)
            .await?;
        let routes = self
            .delete_expired("route_hour", "bucket", now - Retention::DETAIL)
            .await?;
        let db_operations = self
            .delete_expired("db_op_hour", "bucket", now - Retention::DETAIL)
            .await?;
        let logs = self
            .delete_expired("log_record", "ts", now - Retention::LOGS)
            .await?;
        let gauge_minutes = self
            .delete_expired("gauge_minute", "bucket", now - Retention::MINUTE)
            .await?;
        let gauge_hours = self
            .delete_expired("gauge_hour", "bucket", now - Retention::HOUR)
            .await?;
        let markers = self
            .delete_expired("marker", "at", now - Retention::HOUR)
            .await?;
        let page_minutes = self
            .delete_expired("page_minute", "bucket", now - Retention::MINUTE)
            .await?;
        let page_hours = self
            .delete_expired("page_hour", "bucket", now - Retention::HOUR)
            .await?;
        let active_users = self
            .delete_expired("active_user", "last_seen_at", now - Retention::ACTIVE_USERS)
            .await?;
        Ok(PurgeCounts {
            active_users,
            pages: page_minutes + page_hours,
            gauges: gauge_minutes + gauge_hours,
            markers,
            minutes,
            hours,
            details: routes + db_operations,
            logs,
        })
    }

    fn persistent(&self) -> bool {
        true
    }
}
