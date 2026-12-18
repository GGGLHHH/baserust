//! ops 的 **HTTP 适配器**(admin 组,只挂 app 进程,全部要 `ops:manage`,系统所有者独占)。
//! 线格式 ↔ 领域互转见 `dto`;handler 见 `routes`。

pub mod dto;
pub mod routes;

use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::app::app_state::AppState;

/// 挂在 `/api/v1/admin` 下:`/ops/panel-settings*`、`/ops/site-batches*`。
pub fn admin_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(
            routes::get_panel_settings,
            routes::update_panel_settings
        ))
        .routes(routes!(routes::test_panel_connection))
        .routes(routes!(routes::read_panel_certificate))
        .routes(routes!(routes::preview_site_batch))
        .routes(routes!(
            routes::list_site_batches,
            routes::create_site_batch
        ))
        .routes(routes!(routes::get_site_batch))
}
