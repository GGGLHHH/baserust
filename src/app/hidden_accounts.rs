//! **隐藏账号**(持 `HIDDEN_PLATFORM_ROLES` 的存活账号,目前就是系统所有者)的通用读能力,按进程拓扑装配:
//! 核心端口 `kernel::hidden_accounts::HiddenAccounts`(只要 id)经 `AppState.hidden_accounts` 暴露给任何模块(含派生项目
//! 在 app 进程里的模块)。
//!
//! 实现怎么选([`hidden_accounts_for`],启动时定一次):
//! - 挂了 idm 的进程(`Mount::Idm` / `Both`)→ `IdmHiddenAccounts`:直接读 idm(按隐藏角色名列账号)。
//! - 分进程的 app 进程(`Mount::App`)配了 `IDM_INTERNAL_URL` → `RemoteHiddenAccounts`:经 HTTP 问 idm 的
//!   [`HIDDEN_ACCOUNTS_PATH`](带 60 秒缓存;**失败即关**:报 503 `unavailable`,绝不当成「没有」)。
//! - 纯 app 进程**又没配** `IDM_INTERNAL_URL` → 空列表,启动时 WARN 一次。理由:这是已知的降级配置(监控页在同样情况下
//!   也只看本进程),生产 compose 恒配了它;要是这里失败即关,所有用到隐藏账号的列表都会恒 503 —— 配置漏项应该在
//!   启动日志里被看见,而不是让整站不可用。代价:这种配置下派生模块的列表里会露出系统所有者,所以 WARN 写清楚了。
//!
//! 内部端点 [`internal_router`] 只挂在纯 idm 进程(`Mount::Idm`,同 `/internal/monitoring`):不进 OpenAPI、不鉴权;
//! `/internal/*` 不在 nginx 的转发范围(只转 `/api/`、`/health`),外部到不了。
//!
//! **派生项目怎么用**:模块的用例(核心)持 `Arc<dyn HiddenAccounts>`,在组合根注入 `state.hidden_accounts.clone()`;
//! 列表 / 搜索 / 选择器 / 统计按返回的 id 排除(查询里 `user_id <> ALL(..)` 或取回后过滤,total 跟着修正),按账号 id 的
//! 接口目标在其中 → 404。错误原样上抛(503 / 500),不要吞成空列表。

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::routing::get;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::Mount;
use crate::app::adapters::{IdmHiddenAccounts, RemoteHiddenAccounts};
use crate::app::app_state::AppState;
use crate::features::users::UserAdminService;
use crate::infra::config::Config;
use crate::infra::http::error::ApiError;
use crate::kernel::hidden_accounts::HiddenAccounts;
use crate::kernel::static_hidden_accounts::StaticHiddenAccounts;

/// idm 进程的内部端点路径(app 进程的 `RemoteHiddenAccounts` 问它)。
pub const HIDDEN_ACCOUNTS_PATH: &str = "/internal/hidden-accounts";

/// [`HIDDEN_ACCOUNTS_PATH`] 的响应体(内部线格式,两个进程同一份代码,不进 OpenAPI)。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenAccountsResponse {
    /// 全部存活隐藏账号的 id。
    pub user_ids: Vec<Uuid>,
}

/// 按挂载范围与 `IDM_INTERNAL_URL` 选隐藏账号的来源(见模块头注;启动时调一次)。
#[must_use]
pub fn hidden_accounts_for(
    config: &Config,
    mount: Mount,
    user_admin: &UserAdminService,
) -> Arc<dyn HiddenAccounts> {
    match (mount, config.idm_internal_url.as_deref()) {
        (Mount::Idm | Mount::Both, _) => Arc::new(IdmHiddenAccounts::new(user_admin.clone())),
        (Mount::App, Some(url)) => Arc::new(RemoteHiddenAccounts::new(url)),
        (Mount::App, None) => {
            tracing::warn!(
                "未设 IDM_INTERNAL_URL:app 进程拿不到隐藏账号(系统所有者)名单,state.hidden_accounts 恒为空 ——                  用到它的列表会露出系统所有者。分进程部署请给 app 配 IDM_INTERNAL_URL(如 http://idm:8080)"
            );
            Arc::new(StaticHiddenAccounts::new_empty())
        }
    }
}

/// idm 进程的内部端点(不进 OpenAPI、不鉴权:只在容器网络里可达)。
pub fn internal_router() -> Router<AppState> {
    Router::new().route(HIDDEN_ACCOUNTS_PATH, get(internal_hidden_accounts))
}

// `axum::Json` 带路径写:内部端点不走 OpenAPI 的 DTO 层。出错照统一错误契约(500 / 503 + ErrorBody)。
async fn internal_hidden_accounts(
    State(state): State<AppState>,
) -> Result<axum::Json<HiddenAccountsResponse>, ApiError> {
    let user_ids = state.hidden_accounts.hidden_account_ids().await?;
    Ok(axum::Json(HiddenAccountsResponse { user_ids }))
}
