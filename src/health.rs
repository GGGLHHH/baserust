//! 健康检查:**liveness**(进程活着)与 **readiness**(依赖就绪)分离 —— 编排靠 readyz 判断何时放流量。

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::app::app_state::AppState;
use crate::app::probes::Necessity;

/// 探针路由:`/livez`、`/readyz`、`/health`,挂在根路径(不带 `/api/v1` 前缀)。
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(livez))
        .routes(routes!(readyz))
        .routes(routes!(health))
}

/// 存活探针:进程活着即 ok,**不查依赖**(给 livenessProbe;失败会被重启)。
#[utoipa::path(get, path = "/livez", tag = "health", responses((status = 200, description = "进程存活,固定返回 ok", body = str)))]
async fn livez() -> &'static str {
    "ok"
}

/// 与 livez 相同(进程活着即 ok,不查依赖)。生产 nginx 对外只暴露这个探活入口
/// (`location = /health`),外层负载均衡和部署脚本都探它。
#[utoipa::path(get, path = "/health", tag = "health", responses((status = 200, description = "进程存活,固定返回 ok", body = str)))]
async fn health() -> &'static str {
    "ok"
}

/// 就绪报告:整体状态 + 每项依赖的检查结果。
#[derive(Serialize, ToSchema)]
pub struct ReadinessReport {
    /// `ok`:必需的依赖都可用;`unavailable`:至少一项必需的不可用(此时 HTTP 503)。`redis` 不是必需的(挂了各处有降级),
    /// 它不可用只体现在 `checks` 里。
    pub status: String,
    /// 每项依赖(`db_app` / `db_idm` / `db_content` / `db_search` / `nats` / `redis`;内存模式为空)。
    pub checks: BTreeMap<String, ReadinessCheck>,
}

/// 单项依赖检查结果。
#[derive(Serialize, ToSchema)]
pub struct ReadinessCheck {
    pub ok: bool,
    /// 检查耗时(毫秒)。
    pub latency_ms: u64,
    /// 失败原因(成功时省略)。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 就绪探针:检查本进程的全部依赖(各 schema 连接池 `select 1`、NATS 连接状态、Redis `PING`,每项最多 2s),
/// 任一项必需的不可用 → 503(Redis 不是必需的:它挂了就让全部实例下线,等于把降级变成整站不可用)。失败只让流量绕开本实例(不重启),与 livez 分工不同。
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "health",
    responses(
        (status = 200, description = "必需的依赖都可用", body = ReadinessReport),
        (status = 503, description = "至少一项必需的依赖不可用", body = ReadinessReport)
    )
)]
async fn readyz(State(state): State<AppState>) -> (StatusCode, Json<ReadinessReport>) {
    let results = state.probes.check().await;
    let ready = results
        .iter()
        .all(|r| r.ok || r.necessity == Necessity::Optional);
    let failed = results.iter().filter(|r| !r.ok);
    for check in failed {
        tracing::warn!(check = %check.name, error = ?check.error, "readyz: 依赖不可用");
    }
    let checks: BTreeMap<String, ReadinessCheck> = results
        .into_iter()
        .map(|result| {
            (
                result.name,
                ReadinessCheck {
                    ok: result.ok,
                    latency_ms: result.latency_ms,
                    error: result.error,
                },
            )
        })
        .collect();
    let (code, status) = if ready {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    };
    (
        code,
        Json(ReadinessReport {
            status: status.to_owned(),
            checks,
        }),
    )
}
