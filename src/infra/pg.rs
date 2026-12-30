//! Postgres 适配器共用的小件:连接池的建法([`connect_pool`])、核心类型 → sea-query 的映射、租户事务、看得见的行数。只给组合根
//! 和各模块 `adapters/pg_<m>_repo.rs` 这类适配器用,核心(`kernel` / 各模块的 model/service/端口)不碰 sea-query / sqlx。

use std::ops::{Deref, DerefMut};
use std::str::FromStr;
use std::time::Duration;

use sea_query::Order;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool, Postgres, Transaction};

use crate::kernel::sort_order::SortOrder;
use crate::kernel::tenant_id::TenantId;

/// 连接池给谁用,决定等连接和跑语句各肯等多久(见 [`PoolTuning::for_usage`])。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolUsage {
    /// 请求路径(各 schema 的运行时账号):池满了等几秒就放弃,语句有时限。
    Request,
    /// 后台任务与运维工具(投影器、保留期清理、监控落盘、rebuild_search、seed):不设语句时限 —— 它们的批量
    /// 语句本来就可能跑得久,只限等锁的时间;取连接沿用 sqlx 默认的 30 秒(拿不到就下一轮再来,不急着报错)。
    Background,
}

/// 一个连接池的超时与保活参数。生产取值见 [`PoolTuning::for_usage`];字段公开是为了测试能把时限调短。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolTuning {
    /// 池里没有空闲连接时最多等多久,超过 → `sqlx::Error::PoolTimedOut`(HTTP 侧映射成 503,见
    /// `infra::http::error`)。
    pub acquire_timeout: Duration,
    /// 单条语句的时限(连接级 `statement_timeout`);`None` = 不限。
    pub statement_timeout: Option<Duration>,
    /// 等别人的锁最多等多久(连接级 `lock_timeout`,行锁、表锁、advisory lock 都算);`None` = 不单独限。
    pub lock_timeout: Option<Duration>,
    /// 空闲超过这么久的连接,取出来用之前先 ping 一下(见 [`connect_pool`])。
    pub ping_idle_after: Duration,
    /// 池里常驻的最少连接数。
    pub min_connections: u32,
    /// 预编译语句的执行计划怎么定。
    pub plan_cache: PlanCache,
}

/// 预编译语句的执行计划怎么定(连接级 `plan_cache_mode`)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanCache {
    /// Postgres 自己决定:同一条语句跑过 5 次之后,可能换成不看参数值的通用计划,省下每次规划的零点几毫秒。
    /// 按主键、按索引等值查的语句(多数接口)用它。
    Auto,
    /// 每次都按参数值规划。条件里有数组重叠、子串、时间范围的列表和统计用它:一个角色是三个人有还是人人都有、一段时间是一天还是
    /// 九十天,该走的索引完全不同,通用计划只能瞎猜 —— 实测同一条语句头几次 0.2 ms,换成通用计划之后 67 ms。
    ByValue,
}

impl PoolTuning {
    /// 请求路径取连接最多等多久。池满通常是数据库慢了或者并发超过了 `DB_POOL_MAX`:再排下去只会把所有请求一起拖到
    /// 30 秒超时,不如几秒后回 503 让调用方重试。
    pub const REQUEST_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

    /// 请求路径单条语句的时限。请求在 30 秒(`app::router` 的 `REQUEST_TIMEOUT`)时就已经回了 408,但那只是不再等
    /// 结果,语句还在数据库里跑;这个时限保证它最多再跑几秒就被取消,慢查询不会在库里越积越多。**要比请求超时略长**:
    /// 让 408 总是先到,语句被取消的错误不会抢在前面变成 500。
    pub const REQUEST_STATEMENT_TIMEOUT: Duration = Duration::from_secs(35);

    /// 后台任务等锁最多等多久。正常的锁几十毫秒就放;等这么久,是拿着锁的那个挂住了(进程被挂起、连接半断)。不设的话后台任务会
    /// 一直停在那条语句上,日志里一行都没有;报了错,任务自己记 WARN、过一会儿重试。
    pub const BACKGROUND_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

    /// 连接空闲多久之后再用要先 ping。取 1 秒:忙的时候每条连接几十毫秒就被复用一次,全都免检;而数据库重启、
    /// 网络把空闲连接掐掉这些事不可能在 1 秒内发生完,所以重启后池里的死连接都会被检出来换掉,不会把错误抛给请求。
    pub const PING_IDLE_AFTER: Duration = Duration::from_secs(1);

    /// 生产取值。
    #[must_use]
    pub fn for_usage(usage: PoolUsage) -> Self {
        match usage {
            PoolUsage::Request => Self {
                acquire_timeout: Self::REQUEST_ACQUIRE_TIMEOUT,
                statement_timeout: Some(Self::REQUEST_STATEMENT_TIMEOUT),
                lock_timeout: None, // 语句时限已经包住
                ping_idle_after: Self::PING_IDLE_AFTER,
                // 留一条不回收:sqlx 默认空闲 10 分钟就关连接,之后的第一个请求要现建连接(握手 + 认证)。
                min_connections: 1,
                plan_cache: PlanCache::Auto,
            },
            PoolUsage::Background => Self {
                acquire_timeout: Duration::from_secs(30),
                statement_timeout: None,
                lock_timeout: Some(Self::BACKGROUND_LOCK_TIMEOUT),
                ping_idle_after: Self::PING_IDLE_AFTER,
                min_connections: 0,
                plan_cache: PlanCache::Auto,
            },
        }
    }
}

/// 连接 Postgres 并建连接池(`PgPool` 自带连接池,无需 deadpool)。`max_connections` 配成 0 的池永远拿不到连接,
/// 所以按 1 处理。
///
/// **不用 sqlx 默认的「每次取连接都 ping」**(`test_before_acquire`):那是每个仓储方法多一次网络往返。改成只对空闲超过
/// [`PoolTuning::ping_idle_after`] 的连接 ping —— 实测(`examples/loadgen.rs`,PG 模式,并发 32)列表读的吞吐在小表上高约 20%、几万行的表上高约 7%,
/// 死连接照样在交给调用方之前被换掉。
///
/// 语句时限、等锁时限经连接的启动参数 `options=-c statement_timeout=…` 设在会话上:只管语句执行,`LISTEN` 之后等通知的连接
/// (widget 事件总线的后台任务)不算在跑语句,不受影响。
pub async fn connect_pool(
    url: &str,
    max_connections: u32,
    tuning: PoolTuning,
) -> Result<PgPool, sqlx::Error> {
    connect_pool_with(PgConnectOptions::from_str(url)?, max_connections, tuning).await
}

/// 同 [`connect_pool`],连接参数已经是解析好的(测试要另设 search_path 时用)。
pub async fn connect_pool_with(
    options: PgConnectOptions,
    max_connections: u32,
    tuning: PoolTuning,
) -> Result<PgPool, sqlx::Error> {
    // 关掉 JIT:它要先编译再执行,只有跑几秒以上的分析查询才划算。这里最重的是后台统计,几万行的聚合编译要花几百毫秒、
    // 执行只要几毫秒(监控历史 7 天:384 ms → 8 ms)。
    let mut options = options.options([("jit", "off")]);
    if tuning.plan_cache == PlanCache::ByValue {
        options = options.options([("plan_cache_mode", "force_custom_plan")]);
    }
    if let Some(limit) = tuning.statement_timeout {
        options = options.options([("statement_timeout", format!("{}ms", limit.as_millis()))]);
    }
    if let Some(limit) = tuning.lock_timeout {
        options = options.options([("lock_timeout", format!("{}ms", limit.as_millis()))]);
    }
    let ping_idle_after = tuning.ping_idle_after;
    PgPoolOptions::new()
        .max_connections(max_connections.max(1))
        .min_connections(tuning.min_connections)
        .acquire_timeout(tuning.acquire_timeout)
        .test_before_acquire(false)
        .before_acquire(move |connection, metadata| {
            Box::pin(async move {
                if metadata.idle_for < ping_idle_after {
                    return Ok(true);
                }
                // ping 不通 = 对端已经断了(数据库重启、空闲连接被网络设备掐掉):`Ok(false)` 让池丢掉这条、换下一条
                // 或新建。这是预期内的事,不按错误上报。
                match connection.ping().await {
                    Ok(()) => Ok(true),
                    Err(error) => {
                        tracing::info!(%error, "空闲连接已失效,换一条");
                        Ok(false)
                    }
                }
            })
        })
        .connect_with(options)
        .await
}

/// 这个错误是不是「等连接池超时」(池里的连接都被占着)。HTTP 侧据此回 503 而不是 500。
///
/// 仓储各自把 `sqlx::Error` 包进 `anyhow`(idm / content 库也一样),所以顺着 source 链找,不要求它在最外层。
#[must_use]
pub fn is_pool_timeout(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<sqlx::Error>(),
            Some(sqlx::Error::PoolTimedOut)
        )
    })
}

/// 取出每一行的同一个字段,作为批量写入的一列(参数是「一列一个数组」,SQL 里用 `unnest` 拼回行)。
pub fn column<'rows, R, T>(rows: &'rows [R], field: impl FnMut(&'rows R) -> T) -> Vec<T> {
    rows.iter().map(field).collect()
}

/// 开一个**带租户上下文**的事务:`begin` 和 `set_config('app.tenant_id', <tenant>, true)` 作为同一条语句发出。
///
/// 写租户数据的 PG 仓储方法一律经它开事务(只读的方法用 [`tenant_read_transaction`]),再在业务 SQL 里**同时**写
/// `where tenant_id = $1`(走索引;RLS 是第二道防线)。第三个参数 `true` = 事务级:
/// commit / rollback 后连接上不留租户,连接还回池里不会串到下一个请求(以后加 PgBouncer 也安全)。
/// **禁止**会话级 `SET app.tenant_id`。
///
/// 没走它(没设 `app.tenant_id`)的查询在开了 RLS 的表上查不到、也写不进任何行。
/// 跨租户的后台任务 / 平台级读不走它,用 `AppState` 的 `*_system_pool`(BYPASSRLS 账号)。
///
/// **一次往返**:`begin` 和 `set_config` 拼成一条 simple query 发出去(`begin_with`)。分成两条发是两次网络往返,
/// 而每个仓储方法都要付一次 —— 实测合并后列表读的吞吐高约 15%、创建写高约 5%(`examples/loadgen.rs`,PG 模式)。
/// 租户 id 是 `Uuid`,格式化出来只有十六进制数字和连字符,直接内联进 SQL 是安全的(simple query 不能带绑定参数)。
pub async fn tenant_transaction(
    pool: &PgPool,
    tenant: TenantId,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let begin = format!(
        "begin; select set_config('app.tenant_id', '{}', true)",
        tenant.as_uuid()
    );
    pool.begin_with(AssertSqlSafe(begin)).await
}

/// 计数 / LIMIT / OFFSET → PG bigint(超出范围饱和到 `i64::MAX`)。
#[must_use]
pub fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// 核心排序方向 → sea-query 排序方向。
#[must_use]
pub fn order(sort_order: SortOrder) -> Order {
    match sort_order {
        SortOrder::Asc => Order::Asc,
        SortOrder::Desc => Order::Desc,
    }
}

/// [`tenant_read_transaction`] 开的只读事务。`&mut *transaction` 就是连接;没有 commit,用完丢掉。
#[derive(Debug)]
pub struct ReadTransaction(Transaction<'static, Postgres>);

impl Deref for ReadTransaction {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        &self.0
    }
}

impl DerefMut for ReadTransaction {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.0
    }
}

/// 开一个**只读**的租户事务。租户上下文同 [`tenant_transaction`];查完让它离开作用域就行,不 commit(类型上就没有):
///
/// ```text
/// let mut transaction = pg::tenant_read_transaction(&self.pool, tenant).await?;
/// let row = query.fetch_optional(&mut *transaction).await?;
/// // 到这里就完了
/// ```
///
/// - **少等一次往返**。COMMIT 要等数据库回话,而只读事务没有东西要提交。丢掉时 sqlx 只把 `ROLLBACK` 放进发送缓冲;连接
///   归还连接池时本来就要 ping 一次、等到应答才放回去,`ROLLBACK` 搭这一趟车。请求不等它,而连接被下一个人借走时,
///   事务一定已经结束、`app.tenant_id` 已经清掉 —— 查到一半被取消的也一样(`tests/rls_audit.rs` 有测试)。
/// - **同一份快照**(repeatable read)。事务里的几条语句看到的是同一时刻的数据:先读总数、再按总数从末尾倒着翻,中间别人
///   写入也不会错位。只读的事务不会因为并发写而失败,序列化冲突只发生在写的时候。
/// - **写不进去**(read only)。误写当场报错,而不是悄悄跟着回滚掉。
///
/// 看监控的人要知道:`pg_stat_database.xact_rollback` 会跟着读请求涨,它不再是出错的信号。
pub async fn tenant_read_transaction(
    pool: &PgPool,
    tenant: TenantId,
) -> Result<ReadTransaction, sqlx::Error> {
    let begin = format!(
        "begin isolation level repeatable read read only; \
         select set_config('app.tenant_id', '{}', true)",
        tenant.as_uuid()
    );
    let transaction = pool.begin_with(AssertSqlSafe(begin)).await?;
    Ok(ReadTransaction(transaction))
}

/// 只读、同一份快照([`tenant_read_transaction`] 的后两条),给不分租户的全局表用。
pub const BEGIN_READ_SNAPSHOT: &str = "begin isolation level repeatable read read only";

/// 本租户在 `table` 里看得见(没软删)的行数。读触发器维护的计数表(`migrations/app/0011`),和现数一遍的 `count(*)`
/// 一样准,代价和行数无关。跑在调用方的租户事务上,`connection` 的 search_path 要是那张表所在的 schema。
///
/// 表要先在迁移里 `select track_visible_rows('<table>')`;没接入的表这里恒为 0。计数被人手工改坏、加起来成了负的,也当 0:
/// 直接转成无符号数会变成一个天文数字,页数跟着错得离谱(修的办法是重新接入一次,见那个迁移)。
pub async fn visible_row_count(
    connection: &mut PgConnection,
    tenant: TenantId,
    table: &str,
) -> Result<u64, sqlx::Error> {
    let count: i64 = sqlx::query_scalar(
        "select coalesce(sum(row_count), 0)::bigint from visible_row_counts \
          where tenant_id = $1 and table_name = $2",
    )
    .bind(tenant.as_uuid())
    .bind(table)
    .fetch_one(connection)
    .await?;
    Ok(u64::try_from(count).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 请求路径:等连接几秒就放弃、语句有时限、留一条常驻连接;后台任务:不设语句时限。
    #[test]
    fn request_pools_are_bounded_and_background_pools_are_not() {
        let request = PoolTuning::for_usage(PoolUsage::Request);
        assert_eq!(request.acquire_timeout, Duration::from_secs(5));
        assert_eq!(request.statement_timeout, Some(Duration::from_secs(35)));
        assert_eq!(request.min_connections, 1);

        let background = PoolTuning::for_usage(PoolUsage::Background);
        assert_eq!(
            background.statement_timeout, None,
            "后台的批量语句不能被时限误杀"
        );
        assert_eq!(background.lock_timeout, Some(Duration::from_secs(30)));
        assert_eq!(background.acquire_timeout, Duration::from_secs(30));
    }

    /// 「等连接池超时」要认得出来,不管它被包了几层(仓储、idm / content 库都是包进 anyhow 再往上抛)。
    #[test]
    fn pool_timeout_is_recognised_through_context_layers() {
        use anyhow::Context;

        let direct = anyhow::Error::from(sqlx::Error::PoolTimedOut);
        assert!(is_pool_timeout(&direct));
        let wrapped: anyhow::Error = Err::<(), _>(sqlx::Error::PoolTimedOut)
            .context("读 widgets 失败")
            .expect_err("必然是 Err");
        assert!(is_pool_timeout(&wrapped));

        assert!(!is_pool_timeout(&anyhow::Error::from(
            sqlx::Error::RowNotFound
        )));
        assert!(!is_pool_timeout(&anyhow::anyhow!("别的错")));
    }

    #[test]
    fn maps_both_directions() {
        assert!(matches!(order(SortOrder::Asc), Order::Asc));
        assert!(matches!(order(SortOrder::Desc), Order::Desc));
        assert!(matches!(order(SortOrder::default()), Order::Desc));
    }
}
