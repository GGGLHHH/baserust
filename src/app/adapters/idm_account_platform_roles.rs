//! 账号平台角色的 **idm 实现**:转调账号管理用例(`UserAdminService::raw_role_names`)。只在挂了 idm 的进程上用 ——
//! 纯 app 进程里的 idm 仓储是空的内存占位,查谁都是「不存在」。

use async_trait::async_trait;
use uuid::Uuid;

use crate::features::users::UserAdminService;
use crate::kernel::account_platform_roles::AccountPlatformRoles;
use crate::kernel::app_error::AppError;

/// 读本进程 idm 的账号角色。
pub struct IdmAccountPlatformRoles {
    users: UserAdminService,
}

impl IdmAccountPlatformRoles {
    #[must_use]
    pub fn new(users: UserAdminService) -> Self {
        Self { users }
    }
}

#[async_trait]
impl AccountPlatformRoles for IdmAccountPlatformRoles {
    async fn platform_role_names(&self, account_id: Uuid) -> Result<Option<Vec<String>>, AppError> {
        match self.users.raw_role_names(account_id).await {
            Ok(role_names) => Ok(Some(role_names)),
            Err(AppError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }
}
