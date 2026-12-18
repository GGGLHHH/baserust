//! auth_audit 的**端口**:隐藏账号(系统所有者,`HIDDEN_PLATFORM_ROLES`)的 id 与登录名 —— 登录日志的列表 / 统计 /
//! 实时流据此排除它们的事件。端口归消费方(本模块只声明要什么),实现在组合根 `app/adapters/`(读 idm 账号),
//! 本模块不 import users / idm 的账号仓储。测试替身 `StaticHiddenAccountDirectory`。

use async_trait::async_trait;
use uuid::Uuid;

use crate::kernel::app_error::AppError;

/// 一个隐藏账号:id + 能拿来登录的名字(用户名、邮箱)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenAccount {
    pub user_id: Uuid,
    pub username: String,
    pub email: Option<String>,
}

/// 隐藏账号目录(全部存活的隐藏账号,不分页 —— 最多寥寥几个)。
#[async_trait]
pub trait HiddenAccountDirectory: Send + Sync {
    /// # Errors
    ///
    /// 账号来源故障。调用方原样上抛(不能当成「没有隐藏账号」把它们的事件放出来)。
    async fn hidden_accounts(&self) -> Result<Vec<HiddenAccount>, AppError>;
}
