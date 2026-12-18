//! 「账号现有的平台角色」按拓扑选来源(核心端口 `kernel::account_platform_roles::AccountPlatformRoles`,经
//! `AppState.account_platform_roles` 给 [`super::account_guard`] 用),以及 idm 进程给 app 进程问的内部端点。
//!
//! - 挂了 idm 的进程(`Mount::Idm` / `Both`)→ `IdmAccountPlatformRoles`:直接读 idm。
//! - 分进程的 app 进程(`Mount::App`)→ `RemoteAccountPlatformRoles`:经 `IDM_INTERNAL_URL` 问 idm,**每次现问、不缓存**
//!   (刚任命的超管要立刻受保护),问不到或没配地址 → 503。和隐藏账号名单不同,没配也不降级放行:它是写操作的闸。

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::Mount;
use crate::app::adapters::{IdmAccountPlatformRoles, RemoteAccountPlatformRoles};
use crate::app::app_state::AppState;
use crate::features::users::UserAdminService;
use crate::infra::config::Config;
use crate::infra::http::error::ApiError;
use crate::kernel::account_platform_roles::AccountPlatformRoles;

/// idm 进程的内部端点:`{前缀}/{account_id}`。
pub const ACCOUNT_PLATFORM_ROLES_PATH: &str = "/internal/account-platform-roles";

/// 内部端点的响应体(两个进程同一份代码,不进 OpenAPI)。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPlatformRolesResponse {
    pub account: Option<AccountRoles>,
}

/// 存在的账号的平台角色。单独一层,响应里缺 `role_names` 会解析失败,不会被当成「没有角色」。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRoles {
    /// 未过滤的原始角色名。
    pub role_names: Vec<String>,
}

/// 按挂载范围选来源(启动时调一次)。
#[must_use]
pub fn account_platform_roles_for(
    config: &Config,
    mount: Mount,
    user_admin: &UserAdminService,
) -> Arc<dyn AccountPlatformRoles> {
    match mount {
        Mount::Idm | Mount::Both => Arc::new(IdmAccountPlatformRoles::new(user_admin.clone())),
        Mount::App => Arc::new(RemoteAccountPlatformRoles::new(
            config.idm_internal_url.as_deref(),
        )),
    }
}

/// idm 进程的内部端点(不鉴权:只在容器网络里可达)。
pub fn internal_router() -> Router<AppState> {
    Router::new().route(
        &format!("{ACCOUNT_PLATFORM_ROLES_PATH}/{{account_id}}"),
        get(internal_account_platform_roles),
    )
}

// `axum::Json` 带路径写:内部端点不走 OpenAPI 的 DTO 层。
async fn internal_account_platform_roles(
    State(state): State<AppState>,
    Path(account_id): Path<Uuid>,
) -> Result<axum::Json<AccountPlatformRolesResponse>, ApiError> {
    let role_names = state
        .account_platform_roles
        .platform_role_names(account_id)
        .await?;
    Ok(axum::Json(AccountPlatformRolesResponse {
        account: role_names.map(|role_names| AccountRoles { role_names }),
    }))
}
