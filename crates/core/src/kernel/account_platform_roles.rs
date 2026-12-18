//! 「这个账号现在有哪些平台角色」的**通用读端口** [`AccountPlatformRoles`]:给后台按账号 id 动手的接口判「隐藏账号 404」和
//! 防接管闸用。账号目录在 idm,分进程的 app 进程自己查不到,所以单独成端口。
//!
//! 实现按进程拓扑在组合根选(`AppState.account_platform_roles`):挂了 idm 的进程直接读 idm;分进程的 app 进程经
//! `IDM_INTERNAL_URL` 问 idm 的内部端点,问不到就报 [`AppError::Unavailable`]。

use async_trait::async_trait;
use uuid::Uuid;

use crate::kernel::app_error::AppError;

/// 账号现有的平台角色。
#[async_trait]
pub trait AccountPlatformRoles: Send + Sync {
    /// `account_id` 现有的平台角色名,**未过滤的原始名**(闭集外的脏数据也在,不能让闸失明);账号不存在 / 已删 → `None`。
    ///
    /// # Errors
    ///
    /// 来源不可用(idm 库故障 → `Internal`;远端 idm 问不到 → `Unavailable`)。调用方原样上抛,**不要**当成「没有平台角色」:
    /// 那等于对超管和系统所有者放行。
    async fn platform_role_names(&self, account_id: Uuid) -> Result<Option<Vec<String>>, AppError>;
}
