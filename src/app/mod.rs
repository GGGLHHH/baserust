//! 装配层(composition root):AppState 注入 + 路由组装。
//! 依赖方向与 infra 相反 —— 它 import 各业务模块的 repo/router,是唯一耦合所有模块之处。

pub mod account_guard;
pub mod account_platform_roles;
pub mod adapters;
pub mod app_state;
pub mod avatar_repair;
pub mod client_errors;
pub mod hidden_accounts;
pub mod mock_data;
pub mod monitoring;
pub mod monitoring_watch;
pub mod page_timings;
pub mod policy_repo;
pub mod probes;
pub mod report_limiter;
pub mod router;
pub mod runtime;
pub mod seed;
pub mod supervisor;

pub use app_state::{AppAuthService, AppComponents, AppContentService, AppState, AssembledApp};
pub use router::{Mount, build_router};
pub use runtime::run;
