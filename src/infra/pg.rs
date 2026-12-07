//! Postgres 适配器共用的小件:核心类型 → sea-query 的映射、租户事务。只给各模块 `adapters/pg_<m>_repo.rs`
//! 这类适配器用,核心(`kernel` / 各模块的 model/service/端口)不碰 sea-query / sqlx。

use sea_query::Order;
use sqlx::{AssertSqlSafe, PgPool, Postgres, Transaction};

use crate::kernel::sort_order::SortOrder;
use crate::kernel::tenant_id::TenantId;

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

    #[test]
    fn maps_both_directions() {
        assert!(matches!(order(SortOrder::Asc), Order::Asc));
        assert!(matches!(order(SortOrder::Desc), Order::Desc));
        assert!(matches!(order(SortOrder::default()), Order::Desc));
    }
}
