//! 数据库自己的状况([`DatabaseInspector`]):连接数、谁在等锁、最花时间的语句、最大的表。用 ops 账号查系统视图。
//!
//! 看得见别的账号的会话,要有 `pg_read_all_stats`(建库脚本 `scripts/initdb/00-roles-schemas.sh` 授予);没有时照常返回,
//! 只是语句和等锁的详情是空的([`DatabaseReport::sees_all_sessions`])。最花时间的语句要数据库开了 `pg_stat_statements`。

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, PgPool, Row};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;

use super::gauge::{Gauge, GaugeReading};
use super::lock_or_reset;

/// 语句统计、表大小多久查一次:要把几千条语句、所有表都过一遍,没必要跟着连接数一起 15 秒一次。
const DETAILS_EVERY: Duration = Duration::minutes(1);
/// 「最花时间的语句」统计最近多久。
const STATEMENTS_WINDOW: Duration = Duration::hours(1);
/// 语句正文最多留多少个字符。
const STATEMENT_LENGTH: i32 = 10_000;
/// 监控自己的语句:ops 账号发的,而且碰的是这些表或系统视图。只看账号不够,派生项目会用 ops 账号干别的。
/// 漏了新表不要紧,那条语句会单独列出来。
const MONITORING_RELATIONS: &str = r"\m(metric_(minute|hour)|route_(hour|day)|db_op_(hour|day)|log_record(_hour)?|gauge_(minute|hour)|marker|page_(minute|hour)|active_user|pg_stat_\w+|pg_class|pg_locks|pg_extension)\M";
/// 列几条语句 / 几张表 / 几个等锁的。
const STATEMENTS_SHOWN: usize = 10;
const TABLES_SHOWN: i64 = 10;
const WAITING_SHOWN: i64 = 20;

/// 数据库的状况。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DatabaseReport {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// 看不看得见别的账号的会话。`false` = 数据库账号还没拿到权限(重新部署一次就有),等锁和长事务看不全。
    pub sees_all_sessions: bool,
    pub connections: u32,
    pub max_connections: u32,
    /// 在等锁的请求数。
    pub lock_waiters: u32,
    /// 最久没结束的事务开了多久(不算备份)。
    #[serde(rename = "longest_transaction_secs")]
    pub longest_transaction_seconds: Option<f64>,
    /// 读数据时不用碰磁盘的比例(0~1),从数据库启动累计。
    pub cache_hit_ratio: Option<f64>,
    pub size_bytes: u64,
    /// 在等锁的,等得久的在前。
    pub waiting: Vec<LockWait>,
    /// 大的在前。
    pub largest_tables: Vec<TableSize>,
    /// 空 = 数据库没开语句统计。
    pub statements: Option<StatementReport>,
}

/// 一个在等锁的请求。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LockWait {
    pub query: String,
    #[serde(rename = "waited_secs")]
    pub waited_seconds: f64,
    /// 挡住它的那个事务最近执行的语句。
    pub blocked_by: Option<String>,
    /// 挡住它的事务开了多久。
    #[serde(rename = "blocker_transaction_secs")]
    pub blocker_transaction_seconds: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TableSize {
    /// 带 schema,如 `idm.sessions`。
    pub name: String,
    /// 估计的行数(数据库统计信息里的)。还没统计过时为空。
    pub rows: Option<u64>,
    /// 连索引一起。
    pub bytes: u64,
}

/// 最近一段时间最花时间的语句。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct StatementReport {
    /// 统计了多长时间(秒),最多一小时;进程刚启动时比较短。
    #[serde(rename = "window_secs")]
    pub window_seconds: u64,
    /// 耗时多的在前,不含监控自己的。
    pub statements: Vec<StatementStats>,
    /// 监控自己的语句合在一起。
    pub monitoring: MonitoringCost,
}

/// 监控自己花了数据库多少时间。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MonitoringCost {
    pub calls: u64,
    pub mean_ms: f64,
    /// 占全部语句总耗时的比例(0~1)。
    pub share: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct StatementStats {
    /// 语句的样子,参数是 `$1`、`$2`。
    pub query: String,
    pub calls: u64,
    pub mean_ms: f64,
    /// 占全部语句总耗时的比例(0~1)。
    pub share: f64,
}

impl DatabaseReport {
    /// 要存成曲线的读数。
    #[must_use]
    pub fn gauges(&self) -> Vec<GaugeReading> {
        vec![
            GaugeReading {
                gauge: Gauge::DatabaseConnections,
                value: f64::from(self.connections),
            },
            GaugeReading {
                gauge: Gauge::DatabaseLockWaiters,
                value: f64::from(self.lock_waiters),
            },
            GaugeReading {
                gauge: Gauge::DatabaseBytes,
                value: self.size_bytes as f64,
            },
        ]
    }
}

/// 一条语句从统计开始的累计。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Usage {
    calls: i64,
    total_ms: f64,
}

/// 某一时刻全部语句的累计,键 = 语句的编号。
#[derive(Clone, Debug)]
struct StatementSample {
    at: OffsetDateTime,
    usage: HashMap<i64, Usage>,
}

/// 隔一段时间取一次累计,减出最近一小时的。
#[derive(Default)]
struct StatementHistory {
    samples: VecDeque<StatementSample>,
    /// ops 账号的各条语句是不是监控自己的。正文要从文件里读,认过一次就记着。
    monitoring: HashMap<i64, bool>,
}

impl StatementHistory {
    /// 收下新的一份,返回这段时间里各语句的增量和时长。
    fn advance(&mut self, sample: StatementSample) -> (HashMap<i64, Usage>, Duration) {
        while self
            .samples
            .get(1)
            .is_some_and(|next| next.at <= sample.at - STATEMENTS_WINDOW)
        {
            self.samples.pop_front();
        }
        let Some(baseline) = self.samples.front() else {
            self.samples.push_back(sample);
            return (HashMap::new(), Duration::ZERO);
        };
        let window = sample.at - baseline.at;
        let used = sample
            .usage
            .iter()
            .map(|(id, now)| {
                let before = baseline.usage.get(id).copied().unwrap_or_default();
                // 变小了 = 统计被清过(或者这条被挤出去又回来),从头算。
                let used = if now.calls < before.calls {
                    *now
                } else {
                    Usage {
                        calls: now.calls - before.calls,
                        total_ms: (now.total_ms - before.total_ms).max(0.0),
                    }
                };
                (*id, used)
            })
            .filter(|(_, used)| used.calls > 0)
            .collect();
        self.samples.push_back(sample);
        (used, window)
    }
}

/// 查数据库状况的。
pub struct DatabaseInspector {
    pool: PgPool,
    statements: Mutex<StatementHistory>,
    details: Mutex<Option<Details>>,
    details_every: Duration,
}

/// 查起来重的那几样,和查它的时刻。
#[derive(Clone)]
struct Details {
    at: OffsetDateTime,
    largest_tables: Vec<TableSize>,
    statements: Option<StatementReport>,
}

impl DatabaseInspector {
    /// `pool` 用 ops 账号。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self::new_with_details_every(pool, DETAILS_EVERY)
    }

    /// 语句统计和表大小隔 `details_every` 才重新查一次。
    #[must_use]
    pub fn new_with_details_every(pool: PgPool, details_every: Duration) -> Self {
        Self {
            pool,
            statements: Mutex::new(StatementHistory::default()),
            details: Mutex::new(None),
            details_every,
        }
    }

    /// 刚查过就用那次的。
    async fn details(&self) -> anyhow::Result<Details> {
        let now = OffsetDateTime::now_utc();
        let known = lock_or_reset(&self.details, || None).clone();
        if let Some(known) = known.filter(|known| now - known.at < self.details_every) {
            return Ok(known);
        }
        let largest_tables = match self.largest_tables().await {
            Ok(tables) => tables,
            // 有人锁着表的时候量不了它:沿用上次的,别因此看不到「谁在等锁」。
            Err(error) => {
                tracing::debug!(%error, "监控:量表的大小失败,沿用上次的");
                lock_or_reset(&self.details, || None)
                    .as_ref()
                    .map(|known| known.largest_tables.clone())
                    .unwrap_or_default()
            }
        };
        let details = Details {
            at: now,
            largest_tables,
            statements: self.statements().await?,
        };
        *lock_or_reset(&self.details, || None) = Some(details.clone());
        Ok(details)
    }

    /// 查一遍。
    #[tracing::instrument(name = "pg.system.inspect", skip_all)]
    pub async fn inspect(&self) -> anyhow::Result<DatabaseReport> {
        let row = sqlx::query(
            "select pg_has_role(current_user, 'pg_read_all_stats', 'usage') as sees_all_sessions, \
                    (select count(*) from pg_stat_activity where backend_type = 'client backend') as connections, \
                    current_setting('max_connections')::bigint as max_connections, \
                    (select count(*) from pg_stat_activity \
                      where datname = current_database() and wait_event_type = 'Lock') as lock_waiters, \
                    (select extract(epoch from max(now() - xact_start))::double precision from pg_stat_activity \
                      where datname = current_database() and backend_type = 'client backend' and pid <> pg_backend_pid() \
                        and application_name not in ('pg_dump', 'psql')) as longest_transaction, \
                    (select blks_hit::double precision / nullif(blks_hit + blks_read, 0) from pg_stat_database \
                      where datname = current_database()) as cache_hit_ratio, \
                    pg_database_size(current_database()) as size_bytes",
        )
        .fetch_one(&self.pool)
        .await?;
        let lock_waiters = count(row.try_get("lock_waiters")?);
        let Details {
            largest_tables,
            statements,
            ..
        } = self.details().await?;
        Ok(DatabaseReport {
            at: OffsetDateTime::now_utc(),
            sees_all_sessions: row.try_get("sees_all_sessions")?,
            connections: count(row.try_get("connections")?),
            max_connections: count(row.try_get("max_connections")?),
            lock_waiters,
            longest_transaction_seconds: row.try_get("longest_transaction")?,
            cache_hit_ratio: row.try_get("cache_hit_ratio")?,
            size_bytes: size(row.try_get("size_bytes")?),
            waiting: if lock_waiters == 0 {
                Vec::new()
            } else {
                self.waiting().await?
            },
            largest_tables,
            statements,
        })
    }

    async fn waiting(&self) -> anyhow::Result<Vec<LockWait>> {
        let rows = sqlx::query(
            r"select regexp_replace(waiting.query, '\s+', ' ', 'g') as query,
                     extract(epoch from now() - coalesce(wanted.since, waiting.query_start))::double precision as waited,
                     regexp_replace(holder.query, '\s+', ' ', 'g') as blocked_by,
                     extract(epoch from now() - holder.xact_start)::double precision as blocker_transaction
              from pg_stat_activity waiting
              left join lateral (select min(waitstart) as since from pg_locks where pid = waiting.pid and not granted) wanted on true
              left join lateral (select pid from unnest(pg_blocking_pids(waiting.pid)) as blocker (pid) limit 1) blocker on true
              left join pg_stat_activity holder on holder.pid = blocker.pid
              where waiting.datname = current_database() and waiting.wait_event_type = 'Lock'
              order by waited desc nulls last limit $1",
        )
        .bind(WAITING_SHOWN)
        .fetch_all(&self.pool)
        .await?;
        let waiting: sqlx::Result<Vec<LockWait>> = rows
            .iter()
            .map(|row| {
                let query: Option<String> = row.try_get("query")?;
                let waited: Option<f64> = row.try_get("waited")?;
                Ok(LockWait {
                    query: query.unwrap_or_default(),
                    waited_seconds: waited.unwrap_or_default().max(0.0),
                    blocked_by: row.try_get("blocked_by")?,
                    blocker_transaction_seconds: row.try_get("blocker_transaction")?,
                })
            })
            .collect();
        Ok(waiting?)
    }

    async fn largest_tables(&self) -> anyhow::Result<Vec<TableSize>> {
        // 量一张表要拿它的锁。有人正锁着(改表结构、卡住的事务)就别等:等的话,出故障时整个监控跟着停住。
        let mut transaction = self.pool.begin().await?;
        sqlx::query("set local lock_timeout = '200ms'")
            .execute(&mut *transaction)
            .await?;
        let rows = sqlx::query(
            "select schema.nspname || '.' || relation.relname as name, relation.reltuples::bigint as rows, \
                    pg_total_relation_size(relation.oid) as bytes \
             from pg_class relation join pg_namespace schema on schema.oid = relation.relnamespace \
             where relation.relkind in ('r', 'm') and schema.nspname not in ('pg_catalog', 'information_schema') \
               and schema.nspname !~ '^pg_toast' \
             order by bytes desc, name limit $1",
        )
        .bind(TABLES_SHOWN)
        .fetch_all(&mut *transaction)
        .await?;
        let tables: sqlx::Result<Vec<TableSize>> = rows
            .iter()
            .map(|row| {
                let rows: i64 = row.try_get("rows")?;
                Ok(TableSize {
                    name: row.try_get("name")?,
                    // -1 = 从没统计过
                    rows: u64::try_from(rows).ok(),
                    bytes: size(row.try_get("bytes")?),
                })
            })
            .collect();
        Ok(tables?)
    }

    async fn statements(&self) -> anyhow::Result<Option<StatementReport>> {
        // 扩展装在哪个 schema 不一定。装了但数据库启动时没加载它,查视图会报错,所以两样都看。
        let extension: Option<String> = sqlx::query_scalar(
            "select quote_ident(schema.nspname) from pg_extension extension \
             join pg_namespace schema on schema.oid = extension.extnamespace \
             where extension.extname = 'pg_stat_statements' \
               and current_setting('pg_stat_statements.max', true) is not null",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(schema) = extension else {
            return Ok(None);
        };
        // schema 名来自系统表并经过 quote_ident。`false` = 不要语句正文:几千条正文很大,只给要显示的几条取。
        let rows = sqlx::query(AssertSqlSafe(format!(
            "select queryid, sum(calls)::bigint as calls, sum(total_exec_time)::double precision as total_ms, \
                    bool_and(userid = (select oid from pg_roles where rolname = current_user)) as is_own \
             from {schema}.pg_stat_statements(false) \
             where dbid = (select oid from pg_database where datname = current_database()) and queryid is not null \
             group by queryid"
        )))
        .fetch_all(&self.pool)
        .await?;
        let mut usage: HashMap<i64, Usage> = HashMap::new();
        let mut own: Vec<i64> = Vec::new();
        for row in &rows {
            let id: i64 = row.try_get("queryid")?;
            if row.try_get("is_own")? {
                own.push(id);
            }
            usage.insert(
                id,
                Usage {
                    calls: row.try_get("calls")?,
                    total_ms: row.try_get("total_ms")?,
                },
            );
        }
        let monitoring = self.monitoring_statements(&schema, &own).await?;
        let sample = StatementSample {
            at: OffsetDateTime::now_utc(),
            usage,
        };
        let (used, window) =
            lock_or_reset(&self.statements, StatementHistory::default).advance(sample);
        let all_ms: f64 = used.values().map(|usage| usage.total_ms).sum();
        let share = |usage: Usage| {
            if all_ms > 0.0 {
                usage.total_ms / all_ms
            } else {
                0.0
            }
        };
        let (own, mut costly): (Vec<_>, Vec<_>) = used
            .into_iter()
            .partition(|(id, _)| monitoring.contains(id));
        let own = own.iter().fold(Usage::default(), |sum, (_, usage)| Usage {
            calls: sum.calls + usage.calls,
            total_ms: sum.total_ms + usage.total_ms,
        });
        costly.sort_by(|a, b| b.1.total_ms.total_cmp(&a.1.total_ms).then(a.0.cmp(&b.0)));
        costly.truncate(STATEMENTS_SHOWN);
        let ids: Vec<i64> = costly.iter().map(|(id, _)| *id).collect();
        let rows = sqlx::query(AssertSqlSafe(format!(
            r"select queryid, min(left(regexp_replace(query, '\s+', ' ', 'g'), $2)) as query
              from {schema}.pg_stat_statements(true) where queryid = any($1) group by queryid"
        )))
        .bind(&ids)
        .bind(STATEMENT_LENGTH)
        .fetch_all(&self.pool)
        .await?;
        let mut queries: HashMap<i64, String> = HashMap::new();
        for row in &rows {
            let query: Option<String> = row.try_get("query")?;
            queries.insert(row.try_get("queryid")?, query.unwrap_or_default());
        }
        Ok(Some(StatementReport {
            window_seconds: window.whole_seconds().max(0) as u64,
            statements: costly
                .into_iter()
                .map(|(id, usage)| StatementStats {
                    query: queries.remove(&id).unwrap_or_default(),
                    calls: usage.calls.max(0) as u64,
                    mean_ms: usage.total_ms / usage.calls.max(1) as f64,
                    share: share(usage),
                })
                .collect(),
            monitoring: MonitoringCost {
                calls: own.calls.max(0) as u64,
                mean_ms: own.total_ms / own.calls.max(1) as f64,
                share: share(own),
            },
        }))
    }

    /// `own`(ops 账号的语句)里哪些是监控自己的。
    async fn monitoring_statements(
        &self,
        schema: &str,
        own: &[i64],
    ) -> anyhow::Result<HashSet<i64>> {
        let unknown: Vec<i64> = {
            let history = lock_or_reset(&self.statements, StatementHistory::default);
            own.iter()
                .filter(|id| !history.monitoring.contains_key(id))
                .copied()
                .collect()
        };
        if !unknown.is_empty() {
            // schema 名的来历见 `statements`。
            let rows = sqlx::query(AssertSqlSafe(format!(
                "select queryid, coalesce(bool_or(query ~* $2), false) as is_monitoring \
                 from {schema}.pg_stat_statements(true) where queryid = any($1) group by queryid"
            )))
            .bind(&unknown)
            .bind(MONITORING_RELATIONS)
            .fetch_all(&self.pool)
            .await?;
            let mut history = lock_or_reset(&self.statements, StatementHistory::default);
            for row in &rows {
                history
                    .monitoring
                    .insert(row.try_get("queryid")?, row.try_get("is_monitoring")?);
            }
        }
        let mut history = lock_or_reset(&self.statements, StatementHistory::default);
        // 被数据库挤出统计的不再记着。
        history.monitoring.retain(|id, _| own.contains(id));
        Ok(history
            .monitoring
            .iter()
            .filter(|(_, is_monitoring)| **is_monitoring)
            .map(|(id, _)| *id)
            .collect())
    }
}

fn count(value: i64) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(u32::MAX)
}

fn size(value: i64) -> u64 {
    value.max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(minute: i64, usage: &[(i64, i64, f64)]) -> StatementSample {
        StatementSample {
            at: OffsetDateTime::UNIX_EPOCH + Duration::minutes(minute),
            usage: usage
                .iter()
                .map(|(id, calls, total_ms)| {
                    (
                        *id,
                        Usage {
                            calls: *calls,
                            total_ms: *total_ms,
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn counts_only_what_happened_in_the_window() {
        let mut history = StatementHistory::default();
        assert_eq!(
            history.advance(sample(0, &[(1, 1000, 5000.0)])),
            (HashMap::new(), Duration::ZERO),
            "第一份只当起点:之前的累计不知道是什么时候的"
        );
        let (used, window) = history.advance(sample(1, &[(1, 1010, 5020.0), (2, 3, 9.0)]));
        assert_eq!(window, Duration::minutes(1));
        assert_eq!(used[&1].calls, 10);
        assert_eq!(used[&1].total_ms, 20.0);
        assert_eq!(used[&2].calls, 3, "新出现的语句");
        let (used, _) = history.advance(sample(2, &[(1, 1010, 5020.0), (2, 3, 9.0)]));
        assert_eq!(used.len(), 2, "起点还是第 0 分钟");
        let (used, _) = history.advance(sample(3, &[(1, 4, 8.0)]));
        assert_eq!(used[&1].calls, 4, "统计被清过,从头算");
    }

    #[test]
    fn the_window_slides() {
        let mut history = StatementHistory::default();
        for minute in 0..=70 {
            history.advance(sample(minute, &[(1, minute, minute as f64)]));
        }
        let (used, window) = history.advance(sample(71, &[(1, 71, 71.0)]));
        assert_eq!(window, Duration::hours(1));
        assert_eq!(used[&1].calls, 60);
        assert!(history.samples.len() <= 62);
    }
}
