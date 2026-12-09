//! Postgres 适配器共用的小件:连接池的建法([`connect_pool`])、核心类型 → sea-query 的映射、租户事务。只给组合根
//! 和各模块 `adapters/pg_<m>_repo.rs` 这类适配器用,核心(`kernel` / 各模块的 model/service/端口)不碰 sea-query / sqlx。

use std::str::FromStr;
use std::time::Duration;

use sea_query::Order;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection, PgPool, Postgres, Transaction};

use crate::kernel::sort_order::SortOrder;
use crate::kernel::tenant_id::TenantId;

/// 连接池给谁用,决定等连接和跑语句各肯等多久(见 [`PoolTuning::for_usage`])。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolUsage {
    /// 请求路径(各 schema 的运行时账号):池满了等几秒就放弃,语句有时限。
    Request,
    /// 后台任务与运维工具(投影器、保留期清理、监控落盘、rebuild_search、seed):不设语句时限 —— 它们的批量
    /// 语句本来就可能跑得久;取连接沿用 sqlx 默认的 30 秒(拿不到就下一轮再来,不急着报错)。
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
    /// 空闲超过这么久的连接,取出来用之前先 ping 一下(见 [`connect_pool`])。
    pub ping_idle_after: Duration,
    /// 池里常驻的最少连接数。
    pub min_connections: u32,
}

impl PoolTuning {
    /// 请求路径取连接最多等多久。池满通常是数据库慢了或者并发超过了 `DB_POOL_MAX`:再排下去只会把所有请求一起拖到
    /// 30 秒超时,不如几秒后回 503 让调用方重试。
    pub const REQUEST_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

    /// 请求路径单条语句的时限。请求在 30 秒(`app::router` 的 `REQUEST_TIMEOUT`)时就已经回了 408,但那只是不再等
    /// 结果,语句还在数据库里跑;这个时限保证它最多再跑几秒就被取消,慢查询不会在库里越积越多。**要比请求超时略长**:
    /// 让 408 总是先到,语句被取消的错误不会抢在前面变成 500。
    pub const REQUEST_STATEMENT_TIMEOUT: Duration = Duration::from_secs(35);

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
                ping_idle_after: Self::PING_IDLE_AFTER,
                // 留一条不回收:sqlx 默认空闲 10 分钟就关连接,之后的第一个请求要现建连接(握手 + 认证)。
                min_connections: 1,
            },
            PoolUsage::Background => Self {
                acquire_timeout: Duration::from_secs(30),
                statement_timeout: None,
                ping_idle_after: Self::PING_IDLE_AFTER,
                min_connections: 0,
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
/// 语句时限经连接的启动参数 `options=-c statement_timeout=…` 设在会话上:只管语句执行,`LISTEN` 之后等通知的连接
/// (`PgEventBus` 的订阅)不算在跑语句,不受影响。
pub async fn connect_pool(
    url: &str,
    max_connections: u32,
    tuning: PoolTuning,
) -> Result<PgPool, sqlx::Error> {
    let mut options = PgConnectOptions::from_str(url)?;
    if let Some(limit) = tuning.statement_timeout {
        options = options.options([("statement_timeout", format!("{}ms", limit.as_millis()))]);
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

/// 开一个**带租户上下文**的事务:`begin` 和 `set_config('app.tenant_id', <tenant>, true)` 作为同一条语句发出。
///
/// 读写租户数据的 PG 仓储方法一律经它开事务(读方法也一样),再在业务 SQL 里**同时**写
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

/// 核心排序方向 → sea-query 排序方向。
#[must_use]
pub fn order(sort_order: SortOrder) -> Order {
    match sort_order {
        SortOrder::Asc => Order::Asc,
        SortOrder::Desc => Order::Desc,
    }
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
