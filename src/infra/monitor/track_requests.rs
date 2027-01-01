//! 请求统计中间件 [`track_requests`]:每个请求按路由模板记进进程全局的 [`Monitor`](super::Monitor),并交给日志采集层。
//! 模块总览见上一级 [`crate::infra::monitor`]。

use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;

use super::active_users::Audience;
use super::logs;
use super::monitor::{self, RequestOutcome, UNMATCHED_ROUTE};

/// 不计入请求统计的路径:探针 / 指标抓取 / 监控页自己的轮询(否则监控页开着就成了流量主力)/
/// app 进程问 idm 的内部端点(隐藏账号名单,app 侧带缓存,同属进程间的内部调用)。
const UNTRACKED_PATHS: [&str; 6] = [
    "/health",
    "/livez",
    "/readyz",
    "/metrics",
    "/internal/monitoring",
    "/internal/hidden-accounts",
];
/// 监控接口自己(实时 / 历史 / 日志)也不计入。
const UNTRACKED_PREFIX: &str = "/api/v1/admin/monitoring";

fn is_untracked(path: &str) -> bool {
    UNTRACKED_PATHS.contains(&path) || path.starts_with(UNTRACKED_PREFIX)
}

/// 请求统计中间件(挂在 `build_router` 的中间件栈里,panic 兜底之外,保证 500 也被记到)。
pub async fn track_requests(request: Request, next: Next) -> Response {
    if is_untracked(request.uri().path()) {
        return next.run(request).await;
    }
    let route = request.extensions().get::<MatchedPath>().map_or_else(
        || UNMATCHED_ROUTE.to_owned(),
        |matched| matched.as_str().to_owned(),
    );
    let method = request.method().as_str().to_owned();
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    // 鉴权中间件认过了;没经过它的(单独测这一层)算前台。
    let audience = request
        .extensions()
        .get::<Audience>()
        .copied()
        .unwrap_or(Audience::Frontend);
    let monitor = monitor::global();
    let _in_flight = monitor.request_started();
    let started = Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16();
    let elapsed = started.elapsed();
    let outcome = RequestOutcome {
        method: &method,
        route: &route,
        audience,
        status,
        elapsed,
    };
    monitor.record_request(outcome);
    logs::record_access(request_id, outcome);
    response
}
