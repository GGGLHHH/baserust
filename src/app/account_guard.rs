//! **防接管闸**的组合根胶水(2026-11-26 角色补充):对一个账号动手前,看它**现有**的平台角色。
//!
//! 判定本身在 `Policy::require_platform_role_authority`(目标持平台角色 → 操作者按分级要 `platform:roles` / `platform:superadmins`);这里只负责
//! 取目标的**未过滤原始**平台角色名(`user_roles` 原样,不经 `RoleName` 闭集过滤 —— 闭集外脏数据不能让闸失明,
//! 经 `AppState.account_platform_roles`)。放组合根:资料(profile)、租户成员(tenants)的 handler 都要用,
//! 而它们与账号模块(users)彼此零 import —— 跨模块只经 `AppState`。
//!
//! 账号目录在 idm。调用它的端点有的归 idm 进程(`/admin/auth/*`、`/admin/platform/*`),有的归 app 进程
//! (`/admin/users/{id}/profile`、`/avatar`,资料在 app 库):app 进程经内部接口问 idm,问不到 → 503,绝不放行
//! (来源见 [`crate::app::account_platform_roles`])。
//!
//! **隐藏账号**(持 `HIDDEN_PLATFORM_ROLES` 的,即系统所有者)对后台不存在:[`AppState::reject_hidden_account`] 给按 id 的
//! 后台接口在任何写之前判 404;防接管闸也先判它(隐藏账号 → 404,而不是按它的角色判 403)。

use idm::AuthUser;
use uuid::Uuid;

use crate::app::app_state::AppState;
use crate::kernel::app_error::AppError;
use crate::kernel::authorization::{Permission, is_hidden_account};

impl AppState {
    /// 目标账号持有平台角色 → 操作者须持分级的权限(owner / superadmin → `platform:superadmins`;platform_admin / 闭集外的平台角色名 → `platform:roles`),否则 403。
    /// 账号不存在 / 已删 → 没有平台角色,放行(端点自己的 404 / 业务逻辑照旧)。
    pub async fn guard_platform_account(
        &self,
        actor: &AuthUser,
        scope: &[Permission],
        target: Uuid,
    ) -> Result<(), AppError> {
        let Some(roles) = self
            .account_platform_roles
            .platform_role_names(target)
            .await?
        else {
            return Ok(());
        };
        // 隐藏账号 → 404,先于按角色判 403。
        if is_hidden_account(&roles) {
            return Err(AppError::NotFound);
        }
        self.policy
            .require_platform_role_authority(actor, scope, &roles)
    }

    /// 目标是隐藏账号(系统所有者)→ 404(`NotFound`);其余(含不存在的 id)放行。后台按账号 id 的接口(资料 / 头像 /
    /// 成员 …)在任何写之前调,对任何调用者(包括隐藏账号自己)都一样。
    pub async fn reject_hidden_account(&self, target: Uuid) -> Result<(), AppError> {
        match self
            .account_platform_roles
            .platform_role_names(target)
            .await?
        {
            Some(roles) if is_hidden_account(&roles) => Err(AppError::NotFound),
            Some(_) | None => Ok(()),
        }
    }
}
