//! 隐藏账号的**通用读端口** [`HiddenAccounts`]:给任何要列账号 / 按账号出数据的模块(含派生项目在 app 进程里的模块)
//! 排除隐藏账号用。隐藏账号 = 持有 [`HIDDEN_PLATFORM_ROLES`](crate::kernel::authorization::HIDDEN_PLATFORM_ROLES)
//! 的存活账号(目前就是系统所有者,最多一个)。
//!
//! 放共享内核:它是跨模块的通用能力(谁都可能要),不属于某个业务模块;实现按进程拓扑在组合根选
//! (`AppState.hidden_accounts`):挂了 idm 的进程直接读 idm,分进程的 app 进程经 `IDM_INTERNAL_URL` 问 idm 的
//! `/internal/hidden-accounts`(失败即关:报 [`AppError::Unavailable`],绝不当成「没有隐藏账号」)。
//! 测试替身 / 「没有任何来源」时的空实现见 [`StaticHiddenAccounts`](crate::kernel::static_hidden_accounts::StaticHiddenAccounts)。

use async_trait::async_trait;
use uuid::Uuid;

use crate::kernel::app_error::AppError;

/// 隐藏账号的 id 列表(全部存活的隐藏账号,不分页 —— 最多寥寥几个)。
///
/// 用法:列表 / 搜索 / 选择器 / 统计按 `user_id` 排除这些 id;按账号 id 的接口目标在其中 → 404。
/// 实现可以带短缓存(所有者极少变化),调用方不必自己缓存。
#[async_trait]
pub trait HiddenAccounts: Send + Sync {
    /// # Errors
    ///
    /// 来源不可用(idm 库故障 → `Internal`;远端 idm 连不上 / 超时 / 回错误 → `Unavailable`)。调用方原样上抛,
    /// **不要**吞掉错误当成空列表(那等于把隐藏账号放出来)。
    async fn hidden_account_ids(&self) -> Result<Vec<Uuid>, AppError>;
}
