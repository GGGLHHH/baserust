//! 隐藏账号的 **idm 实现**:把账号管理用例(`UserAdminService::hidden_accounts`,按隐藏角色名列 idm 账号)适配成
//! 两个消费方端口 —— 通用的 `kernel::hidden_accounts::HiddenAccounts`(只要 id)与 auth_audit 的
//! `HiddenAccountDirectory`(还要用户名 / 邮箱,排除「尝试的账号名」)。薄翻译(map + 转调,无业务判断)。
//!
//! 只在挂了 idm 的进程(`Mount::Idm` / `Both`)上用:纯 app 进程里的 idm 仓储是空的内存占位,查出来恒空 ——
//! 那里用 `RemoteHiddenAccounts`(经 `IDM_INTERNAL_URL` 问 idm),见 `app::hidden_accounts`。

use async_trait::async_trait;
use uuid::Uuid;

use crate::features::auth_audit::{HiddenAccount, HiddenAccountDirectory};
use crate::features::users::UserAdminService;
use crate::kernel::app_error::AppError;
use crate::kernel::hidden_accounts::HiddenAccounts;

/// 读 idm 的隐藏账号(每次现查,不缓存:idm 进程本地查库很便宜,所有者改名 / 改邮箱立刻生效)。
#[derive(Clone)]
pub struct IdmHiddenAccounts {
    users: UserAdminService,
}

impl IdmHiddenAccounts {
    #[must_use]
    pub fn new(users: UserAdminService) -> Self {
        Self { users }
    }
}

#[async_trait]
impl HiddenAccounts for IdmHiddenAccounts {
    async fn hidden_account_ids(&self) -> Result<Vec<Uuid>, AppError> {
        Ok(self
            .users
            .hidden_accounts()
            .await?
            .into_iter()
            .map(|user| user.id)
            .collect())
    }
}

#[async_trait]
impl HiddenAccountDirectory for IdmHiddenAccounts {
    async fn hidden_accounts(&self) -> Result<Vec<HiddenAccount>, AppError> {
        Ok(self
            .users
            .hidden_accounts()
            .await?
            .into_iter()
            .map(|user| HiddenAccount {
                user_id: user.id,
                username: user.username,
                email: user.email,
            })
            .collect())
    }
}
