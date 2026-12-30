//! auth_audit 仓储端口的 **Postgres 适配器**。数据库形状(列、`AuthEventRecord` 行、闭集文本列的解码)
//! 只活在这个文件;出门一律是领域读模型 `AuthEventRow`。
//!
//! `auth_event` 是**平台级**表(多租户 spec §6.1:认证审计只给平台管理员看,能看到无租户的行),不开 RLS。组合根装配两份:
//! 投影器写、保留期删用 search 的 **system 池**;后台查询用运行时账号的请求池(只读)。行上记 `tenant_id` 备以后的
//! 租户级登录日志用。
//!
//! 列表总数和统计不扫 `auth_event`,从触发器维护的汇总表算(迁移 0010):`auth_event_hour`(小时 × 类型 × 结果 × 原因)、
//! `auth_event_ip_day`(天 × ip)。范围两头不满一格的零头读原始行,结果和直接数原始行逐个相等。

use std::collections::BTreeMap;

use std::slice;

use async_trait::async_trait;
use sqlx::{Connection, FromRow, PgConnection, PgPool, Postgres, QueryBuilder, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::pg_auth_event_batch;
use crate::features::auth_audit::auth_event_repo::AuthEventRepo;
use crate::features::auth_audit::model::{
    AuthEventExclusion, AuthEventQuery, AuthEventRow, AuthEventType, AuthKpi, AuthOutcome,
    AuthStats, FailureReason, IpStat, NewAuthEvent, ReasonCount, StatBucket, TypeCount,
};
use crate::infra::offset_window::{OffsetWindow, ScanFrom, total_from_page};
use crate::infra::page_gathering::{
    BEGIN_GATHERING, FilteredList, Gathered, PageGathering, Sample, Wanted, contains_pattern,
    gather, has_grams, look_first, sample_query,
};
use crate::infra::pg::{BEGIN_READ_SNAPSHOT, saturating_i64};
use crate::infra::rollup_range::{RollupRange, TimeBounds, cell_start};
use crate::kernel::app_error::AppError;
use crate::kernel::pagination::{CursorAnchor, OffsetPosition, Page, PageParams};
use crate::kernel::time_range::TimeRange;

/// `auth_event` 读列的一行。闭集列是 text,在 [`TryFrom`] 里解析成领域枚举 —— 存了闭集外的值
/// 是数据完整性故障(唯一写者是本仓 emit/投影),解码失败 → `Internal`(500,原始值只进日志)。
#[derive(FromRow)]
struct AuthEventRecord {
    id: Uuid,
    event_type: String,
    occurred_at: OffsetDateTime,
    channel: String,
    user_id: Option<Uuid>,
    identifier_attempted: Option<String>,
    session_id: Option<Uuid>,
    actor: Option<String>,
    outcome: String,
    failure_reason: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    country: Option<String>,
    city: Option<String>,
    os: Option<String>,
    browser: Option<String>,
    tenant_id: Option<Uuid>,
}

/// 闭集文本列解码失败 → Internal(数据完整性故障)。
fn bad_closed_value(error: String) -> AppError {
    AppError::Internal(anyhow::anyhow!("auth_event 闭集列解码失败: {error}"))
}

impl TryFrom<AuthEventRecord> for AuthEventRow {
    type Error = AppError;
    fn try_from(record: AuthEventRecord) -> Result<Self, AppError> {
        Ok(Self {
            id: record.id,
            event_type: record.event_type.parse().map_err(bad_closed_value)?,
            occurred_at: record.occurred_at,
            channel: record.channel.parse().map_err(bad_closed_value)?,
            user_id: record.user_id,
            identifier_attempted: record.identifier_attempted,
            session_id: record.session_id,
            actor: record.actor,
            outcome: record.outcome.parse().map_err(bad_closed_value)?,
            failure_reason: record
                .failure_reason
                .as_deref()
                .map(str::parse)
                .transpose()
                .map_err(bad_closed_value)?,
            ip: record.ip,
            user_agent: record.user_agent,
            country: record.country,
            city: record.city,
            os: record.os,
            browser: record.browser,
            tenant_id: record.tenant_id,
        })
    }
}

fn decode_rows(rows: Vec<AuthEventRecord>) -> Result<Vec<AuthEventRow>, AppError> {
    rows.into_iter().map(AuthEventRow::try_from).collect()
}

/// [`AuthEventRepo`] 的 Postgres 实现。写要用 search 的 **system 池**(运行时账号对这几张表只读),读两种池都行。
pub struct PgAuthEventRepo {
    pool: PgPool,
}

impl PgAuthEventRepo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// 列表取的列(含 Phase 1 恒 null 的 country / city / os / browser),与 [`AuthEventRecord`] 一致。
const COLUMNS: &str = "event.id, event.event_type, event.occurred_at, event.channel, event.user_id, \
     event.identifier_attempted, event.session_id, event.actor, event.outcome, event.failure_reason, \
     host(event.ip) as ip, event.user_agent, event.country, event.city, event.os, event.browser, \
     event.tenant_id";

/// 隐藏账号的事件:按 user_id,或登录时填的账号名(`identifiers` 已小写)。两边都有索引,只有几个账号,很快。
fn push_hidden(query: &mut QueryBuilder<Postgres>, exclude: &AuthEventExclusion) {
    query
        .push("(event.user_id = any(")
        .push_bind(exclude.user_ids.clone())
        .push(") or lower(event.identifier_attempted) = any(")
        .push_bind(exclude.identifiers.clone())
        .push("))");
}

/// 隐藏账号怎么剔除。两种写法选出的行相同(内存实现 `AuthEventExclusion::hides` 镜像它们),只是省力的场合不同。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exclusion {
    /// 逐行判。要回表看 user_id / identifier_attempted,只适合扫过的行不多时。
    /// 不能写 `not (user_id = any(..))`:user_id 为空时那是 null,把没有 user_id 的行(登录失败)也滤掉。
    ByColumns,
    /// 先查出隐藏账号的事件 id(只有几个账号),再按 id 剔除:跳过再多行也只在索引里走。
    ByEventIds,
}

/// 剔除隐藏账号的事件([`push_hidden`] 的反面)。
fn push_visible(
    query: &mut QueryBuilder<Postgres>,
    exclude: &AuthEventExclusion,
    exclusion: Exclusion,
) {
    if exclude.is_empty() {
        return;
    }
    match exclusion {
        Exclusion::ByColumns => {
            query
                .push(" and (event.user_id is null or event.user_id <> all(")
                .push_bind(exclude.user_ids.clone())
                .push(")) and (event.identifier_attempted is null or lower(event.identifier_attempted) <> all(")
                .push_bind(exclude.identifiers.clone())
                .push("))");
        }
        Exclusion::ByEventIds => {
            query.push(" and event.id not in (select event.id from auth_event event where ");
            push_hidden(query, exclude);
            query.push(")");
        }
    }
}

/// 接在 `where true` 后面的过滤条件(表别名 `event`)。列表和 count 共用,保证同口径。`by_grams` = 搜索词先用二字组索引
/// (迁移 0006)圈出候选行,结果仍由 ILIKE 决定。
fn push_filters(
    query: &mut QueryBuilder<Postgres>,
    filter: &AuthEventQuery,
    exclusion: Exclusion,
    by_grams: bool,
) {
    push_visible(query, &filter.exclude, exclusion);
    if let Some(user_id) = filter.user_id {
        query.push(" and event.user_id = ").push_bind(user_id);
    }
    push_kind(query, filter);
    // 联合模糊搜:actor + identifier_attempted + ip(文本),大小写不敏感子串。ip 是 inet,cast 成 text 再 ILIKE。
    if let Some(term) = search_term(filter) {
        if by_grams && has_grams(term) {
            query
                .push(" and search_grams(event.actor, event.identifier_attempted, event.ip::text) @> search_grams(")
                .push_bind(term.to_owned())
                .push(")");
        }
        push_contains(query, term);
    }
    if let Some(ip) = &filter.ip {
        // 已在提取器校验为合法 IpAddr;绑其规范文本,`::inet` cast 恒合法(不会 500)。
        query
            .push(" and event.ip = ")
            .push_bind(ip.to_string())
            .push("::inet");
    }
    push_occurred_within(
        query,
        TimeBounds {
            from: filter.from,
            to: filter.to,
        },
    );
}

/// 联合模糊搜的判定:actor / identifier_attempted / ip 文本里有一个包含这个词。
fn push_contains(query: &mut QueryBuilder<Postgres>, term: &str) {
    let pattern = contains_pattern(term);
    query
        .push(" and (event.actor ilike ")
        .push_bind(pattern.clone())
        .push(" or event.identifier_attempted ilike ")
        .push_bind(pattern.clone())
        .push(" or event.ip::text ilike ")
        .push_bind(pattern)
        .push(")");
}

/// 类型 / 结果。结果写成字面量(闭集枚举的固定文本,不是用户输入),和部分索引 `auth_event_failure_id_idx` 的谓词对得上。
fn push_kind(query: &mut QueryBuilder<Postgres>, filter: &AuthEventQuery) {
    if let Some(event_type) = filter.event_type {
        query
            .push(" and event.event_type = ")
            .push_bind(event_type.as_str());
    }
    if let Some(outcome) = &filter.outcome {
        query
            .push(" and event.outcome = '")
            .push(outcome.as_str())
            .push("'");
    }
}

fn push_occurred_within(query: &mut QueryBuilder<Postgres>, bounds: TimeBounds) {
    if let Some(from) = bounds.from {
        query.push(" and event.occurred_at >= ").push_bind(from);
    }
    if let Some(to) = bounds.to {
        query.push(" and event.occurred_at < ").push_bind(to);
    }
}

/// 给 id 加上由时间范围推出的上下界(汇总表记着每小时的 id 范围)。只框扫描范围,不决定结果 ——
/// 真正的时间条件仍然是 `occurred_at`。范围里一条事件都没有时子查询为 null,自然一行不取。
fn push_id_bounds(query: &mut QueryBuilder<Postgres>, filter: &AuthEventQuery) {
    let first_hour = filter.from.map(|from| cell_start(from, Duration::HOUR));
    let push_hours = |query: &mut QueryBuilder<Postgres>| {
        if let Some(first_hour) = first_hour {
            query.push(" and hour >= ").push_bind(first_hour);
        }
        if let Some(to) = filter.to {
            query.push(" and hour < ").push_bind(to);
        }
    };
    if first_hour.is_some() {
        query.push(" and event.id >= (select first_id from auth_event_hour where true");
        push_hours(query);
        query.push(" order by first_id limit 1)");
    }
    if filter.to.is_some() {
        query.push(" and event.id <= (select last_id from auth_event_hour where true");
        push_hours(query);
        query.push(" order by last_id desc limit 1)");
    }
}

/// 去掉首尾空白后还有内容的搜索词。
fn search_term(filter: &AuthEventQuery) -> Option<&str> {
    filter
        .query
        .as_deref()
        .map(str::trim)
        .filter(|term| !term.is_empty())
}

/// `with slices as (..)`:一段时间内看得见的事件,按 小时 × 类型 × 结果 × 失败原因 的切片(`events` 可正可负,合计才是数量)。
/// 整小时读汇总表,再减掉隐藏账号的;两头的零头直接数原始行。
fn push_slices(
    query: &mut QueryBuilder<Postgres>,
    bounds: TimeBounds,
    exclude: &AuthEventExclusion,
) {
    const RAW: &str = "select date_trunc('hour', event.occurred_at, 'UTC'), event.event_type, event.outcome, \
         coalesce(event.failure_reason, ''), ";
    let range = RollupRange::new(bounds, Duration::HOUR);
    query.push("with slices (hour, event_type, outcome, failure_reason, events) as (");
    let mut separator = "";
    if let Some(whole) = range.whole {
        query.push(
            "select hour, event_type, outcome, failure_reason, events from auth_event_hour where true",
        );
        if let Some(from) = whole.from {
            query.push(" and hour >= ").push_bind(from);
        }
        if let Some(to) = whole.to {
            query.push(" and hour < ").push_bind(to);
        }
        if !exclude.is_empty() {
            query
                .push(" union all ")
                .push(RAW)
                .push("-count(*) from auth_event event where ");
            push_hidden(query, exclude);
            push_occurred_within(query, whole);
            query.push(" group by 1, 2, 3, 4");
        }
        separator = " union all ";
    }
    for edge in range.edges {
        query
            .push(separator)
            .push(RAW)
            .push("count(*) from auth_event event where true");
        push_visible(query, exclude, Exclusion::ByColumns);
        push_occurred_within(query, edge.into());
        query.push(" group by 1, 2, 3, 4");
        separator = " union all ";
    }
    if separator.is_empty() {
        // 空范围:一行都没有。
        query.push("select null::timestamptz, '', '', '', 0::bigint where false");
    }
    query.push(") ");
}

fn internal(error: sqlx::Error) -> AppError {
    AppError::Internal(error.into())
}

/// 统计用的一行:哪个分组集由哪一列非空看出来(见 [`PgAuthEventRepo::event_groups`])。
#[derive(FromRow)]
struct EventGroup {
    hour: Option<OffsetDateTime>,
    event_type: Option<String>,
    outcome: Option<String>,
    failure_reason: Option<String>,
    events: i64,
}

/// 来源 ip 统计的一行;`unique_ips` 每行都一样。
#[derive(FromRow)]
struct IpTotal {
    ip: String,
    total: i64,
    failures: i64,
    unique_ips: i64,
}

/// 一段时间的事件数和其中失败的。
#[derive(FromRow)]
struct WindowTotals {
    total: i64,
    failed: i64,
}

/// 相对上个窗口的变化比例;上个窗口是 0 → 0。
fn delta(current: i64, previous: i64) -> f64 {
    if previous > 0 {
        (current - previous) as f64 / previous as f64
    } else {
        0.0
    }
}

/// 列表要的那一段:cursor 翻页从锚点之后起(多取一行,用来判断后面还有没有),offset 翻页跳过前面的。
#[derive(Clone, Copy)]
struct EventRange {
    after: Option<Uuid>,
    window: OffsetWindow,
}

impl EventRange {
    fn new(page: &PageParams) -> Self {
        match page {
            PageParams::Offset { page, size, .. } => Self {
                after: None,
                window: OffsetWindow::new(page.saturating_sub(1).saturating_mul(*size), *size),
            },
            PageParams::Cursor { after, limit } => Self {
                after: after.as_ref().map(|anchor| anchor.id),
                window: OffsetWindow::new(0, limit + 1),
            },
        }
    }
}

/// 取回来的行组成一页。cursor 翻页多取的那一行去掉,它只说明后面还有。
fn into_page(page: &PageParams, gathered: Gathered<AuthEventRow>) -> Page<AuthEventRow> {
    let Gathered { mut rows, total } = gathered;
    match *page {
        PageParams::Offset { page, size, .. } => {
            Page::new_with_offset(rows, OffsetPosition { page, size }, total)
        }
        PageParams::Cursor { limit, .. } => {
            let has_more = rows.len() as u64 > limit;
            let next = if has_more {
                rows.truncate(limit as usize);
                rows.last().map(|row| CursorAnchor::new(row.id))
            } else {
                None
            };
            Page::new_with_cursor(rows, limit, next)
        }
    }
}

/// 带搜索词的列表,取法由 [`gather`] 挑。
struct FilteredEvents<'a> {
    connection: &'a mut PgConnection,
    filter: &'a AuthEventQuery,
    range: EventRange,
}

impl FilteredList for FilteredEvents<'_> {
    type Row = AuthEventRow;
    type Error = AppError;

    async fn sample(&mut self) -> Result<Sample, AppError> {
        let filter = self.filter;
        sample_query(
            "auth_event",
            "event",
            |query| {
                if let Some(term) = search_term(filter).filter(|term| has_grams(term)) {
                    push_contains(query, term);
                }
            },
            |query| push_filters(query, filter, Exclusion::ByColumns, false),
        )
        .build_query_as()
        .fetch_one(&mut *self.connection)
        .await
        .map_err(internal)
    }

    async fn fetch(
        &mut self,
        gathering: PageGathering,
    ) -> Result<Gathered<AuthEventRow>, AppError> {
        PgAuthEventRepo::fetch_window(self.connection, self.filter, self.range, gathering).await
    }

    async fn count(&mut self, by_grams: bool) -> Result<u64, AppError> {
        PgAuthEventRepo::counted_total(self.connection, self.filter, by_grams).await
    }
}

impl PgAuthEventRepo {
    /// 跳过这么多行以上算深翻页:换成 [`Exclusion::ByEventIds`]。浅的时候逐行判更省(不用先查隐藏账号的全部事件)。
    const DEEP_SKIP: u64 = 1_000;

    /// 取一页:里层只取 id,外层按主键取整行(深翻页时跳过的行不回表)。
    async fn fetch_window(
        connection: &mut PgConnection,
        filter: &AuthEventQuery,
        range: EventRange,
        gathering: PageGathering,
    ) -> Result<Gathered<AuthEventRow>, AppError> {
        let EventRange { after, window } = range;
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
        let exclusion = if window.skip > Self::DEEP_SKIP {
            Exclusion::ByEventIds
        } else {
            Exclusion::ByColumns
        };
        // 主键索引能直接定位的:时间范围推出的 id 范围、翻页的锚点。
        let push_id_range = |query: &mut QueryBuilder<Postgres>| {
            push_id_bounds(query, filter);
            if let Some(anchor) = after {
                query.push(" and event.id < ").push_bind(anchor); // id v7 DESC keyset
            }
        };
        let order = match gathering {
            // 让规划器认不出主键索引(见 `PageGathering::FullScan`)。
            PageGathering::FullScan => " order by coalesce(event.id, event.id) ",
            _ => " order by event.id ",
        };
        let mut query: QueryBuilder<Postgres> = QueryBuilder::new("select ");
        query.push(COLUMNS);
        match gathering {
            PageGathering::InOrder | PageGathering::AllMatches | PageGathering::FullScan => {
                query.push(if gathering.counts() {
                    ", page.matched from (select event.id, count(*) over () as matched from auth_event event where true"
                } else {
                    " from (select event.id from auth_event event where true"
                });
                let by_grams = gathering == PageGathering::AllMatches;
                push_filters(&mut query, filter, exclusion, by_grams);
                push_id_range(&mut query);
            }
            PageGathering::InOrderWithin(rows) => {
                query
                    .push(" from (select event.id from (select * from auth_event event where true");
                push_id_range(&mut query);
                query
                    .push(" order by event.id ")
                    .push(direction)
                    .push(" limit ")
                    .push_bind(saturating_i64(rows))
                    .push(") event where true");
                push_filters(&mut query, filter, exclusion, false);
            }
        }
        query
            .push(order)
            .push(direction)
            .push(" limit ")
            .push_bind(saturating_i64(window.take))
            .push(" offset ")
            .push_bind(saturating_i64(window.skip))
            .push(") page join auth_event event on event.id = page.id order by event.id ")
            .push(direction);
        let rows = query
            .build()
            .fetch_all(connection)
            .await
            .map_err(internal)?;
        let total: Option<i64> = match rows.first() {
            Some(row) if gathering.counts() => Some(row.try_get("matched").map_err(internal)?),
            Some(_) | None => None,
        };
        let records: sqlx::Result<Vec<AuthEventRecord>> =
            rows.iter().map(AuthEventRecord::from_row).collect();
        Ok(Gathered {
            rows: window.restore(decode_rows(records.map_err(internal)?)?),
            total: total.map(i64::unsigned_abs),
        })
    }

    /// 只有类型 / 结果 / 时间范围这几个条件时,总数从汇总表算;别的条件汇总表里没有这一维。
    fn counted_by_rollup(filter: &AuthEventQuery) -> bool {
        filter.user_id.is_none() && filter.ip.is_none() && search_term(filter).is_none()
    }

    async fn rolled_up_total(
        connection: &mut PgConnection,
        filter: &AuthEventQuery,
    ) -> Result<u64, AppError> {
        let mut query: QueryBuilder<Postgres> = QueryBuilder::new("");
        push_slices(
            &mut query,
            TimeBounds {
                from: filter.from,
                to: filter.to,
            },
            &filter.exclude,
        );
        query.push("select coalesce(sum(events), 0)::bigint from slices event where true");
        push_kind(&mut query, filter);
        let total: i64 = query
            .build_query_scalar()
            .fetch_one(connection)
            .await
            .map_err(internal)?;
        Ok(u64::try_from(total).unwrap_or_default())
    }

    async fn counted_total(
        connection: &mut PgConnection,
        filter: &AuthEventQuery,
        by_grams: bool,
    ) -> Result<u64, AppError> {
        let mut query: QueryBuilder<Postgres> =
            QueryBuilder::new("select count(*) from auth_event event where true");
        push_filters(&mut query, filter, Exclusion::ByColumns, by_grams);
        let total: i64 = query
            .build_query_scalar()
            .fetch_one(connection)
            .await
            .map_err(internal)?;
        Ok(total.unsigned_abs())
    }

    /// 没有搜索词的列表:按 id 顺序取就行(别的条件各有索引,或者由汇总表框住了 id 范围)。
    async fn list_in_order(
        connection: &mut PgConnection,
        filter: &AuthEventQuery,
        page: &PageParams,
    ) -> Result<Gathered<AuthEventRow>, AppError> {
        const IN_ORDER: PageGathering = PageGathering::InOrder;
        let range = EventRange::new(page);
        let OffsetWindow { skip, take, .. } = range.window;
        let with_total = matches!(
            page,
            PageParams::Offset {
                with_total: true,
                ..
            }
        );
        if with_total && Self::counted_by_rollup(filter) {
            let total = Self::rolled_up_total(connection, filter).await?;
            let window = OffsetWindow::new_with_total(skip, take, total);
            let (rows, total) = match window.from {
                ScanFrom::Start => {
                    let range = EventRange { window, ..range };
                    let page = Self::fetch_window(connection, filter, range, IN_ORDER).await?;
                    (page.rows, total)
                }
                // 从末尾数的位置取决于总数:两条语句之间有新事件落库或清理就会错位,所以在同一份快照里
                // 重读总数再取。第一页走上面那支,不多花往返。
                ScanFrom::End => {
                    let mut snapshot = connection
                        .begin_with(BEGIN_READ_SNAPSHOT)
                        .await
                        .map_err(internal)?;
                    let total = Self::rolled_up_total(&mut snapshot, filter).await?;
                    let range = EventRange {
                        window: OffsetWindow::new_with_total(skip, take, total),
                        ..range
                    };
                    let page = Self::fetch_window(&mut snapshot, filter, range, IN_ORDER).await?;
                    (page.rows, total)
                }
            };
            return Ok(Gathered {
                rows,
                total: Some(total),
            });
        }
        let mut gathered = Self::fetch_window(connection, filter, range, IN_ORDER).await?;
        if with_total {
            gathered.total = Some(match total_from_page(skip, take, gathered.rows.len()) {
                Some(total) => total,
                None => Self::counted_total(connection, filter, false).await?,
            });
        }
        Ok(gathered)
    }

    /// 一次取回三种分组:按 (小时, 结果)、按类型、按 (结果, 失败原因)。
    async fn event_groups(
        &self,
        range: TimeRange,
        exclude: &AuthEventExclusion,
    ) -> Result<Vec<EventGroup>, AppError> {
        let mut query: QueryBuilder<Postgres> = QueryBuilder::new("");
        push_slices(&mut query, range.into(), exclude);
        query.push(
            "select hour, event_type, outcome, failure_reason, sum(events)::bigint as events from slices \
             group by grouping sets ((hour, outcome), (event_type), (outcome, failure_reason)) \
             having sum(events) <> 0",
        );
        query
            .build_query_as()
            .fetch_all(&self.pool)
            .await
            .map_err(internal)
    }

    async fn window_totals(
        &self,
        range: TimeRange,
        exclude: &AuthEventExclusion,
    ) -> Result<WindowTotals, AppError> {
        let mut query: QueryBuilder<Postgres> = QueryBuilder::new("");
        push_slices(&mut query, range.into(), exclude);
        query.push(
            "select coalesce(sum(events), 0)::bigint as total, \
             coalesce(sum(events) filter (where outcome = 'failure'), 0)::bigint as failed from slices",
        );
        query
            .build_query_as()
            .fetch_one(&self.pool)
            .await
            .map_err(internal)
    }

    /// 失败最多的前 6 个来源 ip,连同去重 ip 数。整天读 `auth_event_ip_day`,零头读原始行,再减掉隐藏账号的。
    async fn ip_totals(
        &self,
        range: TimeRange,
        exclude: &AuthEventExclusion,
    ) -> Result<Vec<IpTotal>, AppError> {
        const RAW: &str = "select event.ip, count(*), count(*) filter (where event.outcome = 'failure') \
             from auth_event event where event.ip is not null";
        let cells = RollupRange::new(range.into(), Duration::DAY);
        let mut query: QueryBuilder<Postgres> =
            QueryBuilder::new("with slices (ip, events, failures) as (");
        let mut separator = "";
        if let Some(whole) = cells.whole {
            query.push("select ip, events, failures from auth_event_ip_day where true");
            if let Some(from) = whole.from {
                query.push(" and day >= ").push_bind(from.date());
            }
            if let Some(to) = whole.to {
                query.push(" and day < ").push_bind(to.date());
            }
            if !exclude.is_empty() {
                query.push(
                    " union all select event.ip, -count(*), -count(*) filter (where event.outcome = 'failure') \
                     from auth_event event where event.ip is not null and ",
                );
                push_hidden(&mut query, exclude);
                push_occurred_within(&mut query, whole);
                query.push(" group by 1");
            }
            separator = " union all ";
        }
        for edge in cells.edges {
            query.push(separator).push(RAW);
            push_visible(&mut query, exclude, Exclusion::ByColumns);
            push_occurred_within(&mut query, edge.into());
            query.push(" group by 1");
            separator = " union all ";
        }
        if separator.is_empty() {
            query.push("select null::inet, 0::bigint, 0::bigint where false");
        }
        query.push(
            "), totals as (select ip, sum(events)::bigint as total, sum(failures)::bigint as failures \
             from slices group by ip having sum(events) > 0) \
             select host(ip) as ip, total, failures, count(*) over () as unique_ips from totals \
             order by failures desc, total desc, host(ip) collate \"C\" limit 6",
        );
        // 去重要把范围里的 ip 全放进哈希表,几万个 ip 就超过缺省的 4 MB、落到磁盘上分批算(慢几倍)。只给这一条语句放宽;
        // 只读,用完直接丢弃事务。
        let mut transaction = self
            .pool
            .begin_with("begin; set local work_mem = '32MB'")
            .await
            .map_err(internal)?;
        query
            .build_query_as()
            .fetch_all(&mut *transaction)
            .await
            .map_err(internal)
    }
}

#[async_trait]
impl AuthEventRepo for PgAuthEventRepo {
    #[tracing::instrument(name = "pg.auth_events.insert", skip_all)]
    async fn insert(&self, event: &NewAuthEvent) -> Result<bool, AppError> {
        let inserted =
            pg_auth_event_batch::insert_batch(&self.pool, slice::from_ref(event)).await?;
        Ok(inserted == [true])
    }

    #[tracing::instrument(name = "pg.auth_events.insert_batch", skip_all)]
    async fn insert_batch(&self, events: &[NewAuthEvent]) -> Result<Vec<bool>, AppError> {
        pg_auth_event_batch::insert_batch(&self.pool, events).await
    }

    #[tracing::instrument(name = "pg.auth_events.list", skip_all)]
    async fn list(
        &self,
        filter: &AuthEventQuery,
        page: PageParams,
    ) -> Result<Page<AuthEventRow>, AppError> {
        let mut connection = self.pool.acquire().await.map_err(internal)?;
        let gathered = if search_term(filter).is_none() {
            Self::list_in_order(&mut connection, filter, &page).await?
        } else {
            let range = EventRange::new(&page);
            let wanted = Wanted {
                skip: range.window.skip,
                take: range.window.take,
                with_total: matches!(
                    page,
                    PageParams::Offset {
                        with_total: true,
                        ..
                    }
                ),
            };
            let mut events = FilteredEvents {
                connection: &mut connection,
                filter,
                range,
            };
            if let Some(first_page) = look_first(&mut events, wanted).await? {
                first_page
            } else {
                let mut transaction = connection
                    .begin_with(BEGIN_GATHERING)
                    .await
                    .map_err(internal)?;
                let mut events = FilteredEvents {
                    connection: &mut transaction,
                    filter,
                    range,
                };
                gather(&mut events, wanted).await?
            }
        };
        Ok(into_page(&page, gathered))
    }

    #[tracing::instrument(name = "pg.auth_events.delete_older_than", skip_all)]
    async fn delete_older_than(&self, cutoff: OffsetDateTime) -> Result<u64, AppError> {
        // 分批:每批一个短事务。积压很多时一条大 DELETE 会长时间占锁,还会撞上语句时限、一行都删不掉。
        const BATCH: i64 = 5000;
        let mut total = 0;
        loop {
            let deleted = sqlx::query(
                "delete from auth_event where id in (\
                 select id from auth_event where occurred_at < $1 order by occurred_at limit $2)",
            )
            .bind(cutoff)
            .bind(BATCH)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(e.into()))?
            .rows_affected();
            total += deleted;
            if deleted < BATCH.unsigned_abs() {
                return Ok(total);
            }
        }
    }

    #[tracing::instrument(name = "pg.auth_events.stats", skip_all)]
    async fn stats(
        &self,
        range: TimeRange,
        exclude: &AuthEventExclusion,
    ) -> Result<AuthStats, AppError> {
        let TimeRange { from, to } = range;
        let groups = self.event_groups(range, exclude).await?;
        let mut by_hour: BTreeMap<OffsetDateTime, (i64, i64)> = BTreeMap::new();
        let mut types: Vec<TypeCount> = Vec::new();
        let mut reasons: Vec<ReasonCount> = Vec::new();
        for group in groups {
            let failed = group.outcome.as_deref() == Some(AuthOutcome::Failure.as_str());
            if let Some(hour) = group.hour {
                let (success, failure) = by_hour.entry(hour).or_default();
                if failed {
                    *failure += group.events;
                } else {
                    *success += group.events;
                }
            } else if let Some(event_type) = group.event_type {
                let key: AuthEventType = event_type.parse().map_err(bad_closed_value)?;
                types.push(TypeCount {
                    key,
                    count: group.events,
                });
            } else if let Some(reason) = group.failure_reason
                && failed
                && !reason.is_empty()
            {
                let key: FailureReason = reason.parse().map_err(bad_closed_value)?;
                reasons.push(ReasonCount {
                    key,
                    count: group.events,
                });
            }
        }
        types.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.key.as_str().cmp(b.key.as_str()))
        });
        reasons.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.key.as_str().cmp(b.key.as_str()))
        });

        // 每小时一格,没有事件的小时也要有(值为 0);首尾两格是 from / to 所在的小时。
        let mut activity: Vec<StatBucket> = Vec::new();
        let mut hour = cell_start(from, Duration::HOUR);
        while hour <= to {
            let (success, failure) = by_hour.get(&hour).copied().unwrap_or_default();
            activity.push(StatBucket {
                bucket_start: hour,
                success,
                failure,
            });
            hour += Duration::HOUR;
        }

        let ips = self.ip_totals(range, exclude).await?;
        let unique_ips = ips.first().map_or(0, |ip| ip.unique_ips);
        let top_ips: Vec<IpStat> = ips
            .into_iter()
            .map(|ip| IpStat {
                ip: ip.ip,
                failures: ip.failures,
                total: ip.total,
            })
            .collect();

        let total: i64 = types.iter().map(|entry| entry.count).sum();
        let failed: i64 = activity.iter().map(|bucket| bucket.failure).sum();
        // 环比:与 [from,to) 等长的前一个窗口。
        let previous = self
            .window_totals(
                TimeRange {
                    from: from - (to - from),
                    to: from,
                },
                exclude,
            )
            .await?;
        let kpi = AuthKpi {
            total_events: total,
            failed_count: failed,
            unique_ips,
            success_rate: if total > 0 {
                (total - failed) as f64 / total as f64
            } else {
                1.0
            },
            total_delta: delta(total, previous.total),
            failed_delta: delta(failed, previous.failed),
        };

        Ok(AuthStats {
            activity,
            reasons,
            types,
            top_ips,
            kpi,
        })
    }
}
