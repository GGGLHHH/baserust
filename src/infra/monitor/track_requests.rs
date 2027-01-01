//! 请求统计中间件 [`track_requests`]:每个请求按路由模板记进进程全局的 [`Monitor`](super::Monitor),并交给日志采集层。
//! 模块总览见上一级 [`crate::infra::monitor`]。

use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;

use super::active_users::Audience;
use super::logs;
use super::monitor::{self, CLIENT_CLOSED_REQUEST, RequestOutcome, UNMATCHED_ROUTE};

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

/// 正在处理的一个请求。处理完记一次结果;没处理完就被丢掉 = 客户端断开了(刷新、关页面),那时也要记:
/// 页面卡住时人人都在刷新,只记处理完的,监控上什么都看不出来。
struct PendingRequest {
    method: String,
    route: String,
    request_id: Option<String>,
    audience: Audience,
    started: Instant,
    is_answered: bool,
}

impl PendingRequest {
    fn answered(mut self, status: u16) {
        self.is_answered = true;
        self.record(status);
    }

    fn record(&mut self, status: u16) {
        let outcome = RequestOutcome {
            method: &self.method,
            route: &self.route,
            audience: self.audience,
            status,
            elapsed: self.started.elapsed(),
        };
        monitor::global().record_request(outcome);
        logs::record_access(self.request_id.take(), outcome);
    }
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        if !self.is_answered {
            self.record(CLIENT_CLOSED_REQUEST);
        }
    }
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
    let _in_flight = monitor::global().request_started();
    let pending = PendingRequest {
        method,
        route,
        request_id,
        audience,
        started: Instant::now(),
        is_answered: false,
    };
    let response = next.run(request).await;
    pending.answered(response.status().as_u16());
    response
}

#[cfg(test)]
mod tests {
    use std::future;
    use std::time::Duration;

    use axum::body::Body;
    use axum::routing::get;
    use axum::{Router, middleware};
    use tokio::time;
    use tower::ServiceExt;

    use super::super::report::{InstanceRole, SideTraffic};
    use super::*;

    /// 等不及就走的请求也要记:等久了的算没等到结果,一闪而过的(正常换页)只计数。
    #[tokio::test]
    async fn requests_the_client_gave_up_on_are_recorded() {
        let app = Router::new()
            .route("/stuck-for-a-test", get(future::pending::<()>))
            .route("/skipped-for-a-test", get(future::pending::<()>))
            .layer(middleware::from_fn(track_requests));
        let leave_after = async |path: &str, patience| {
            let request = Request::get(path).body(Body::empty()).unwrap();
            time::timeout(patience, app.clone().oneshot(request))
                .await
                .expect_err("不会有结果");
        };
        leave_after("/stuck-for-a-test", Duration::from_millis(1100)).await;
        leave_after("/skipped-for-a-test", Duration::from_millis(5)).await;

        let report = monitor::global().report(InstanceRole::App, vec![], vec![]);
        let of = |route: &str| {
            let found = report.routes.iter().find(|stats| stats.route == route);
            let stats = found.expect("断开的也要有");
            (stats.requests, stats.errors_4xx, stats.p95_ms.is_some())
        };
        assert_eq!(of("/stuck-for-a-test"), (1, 1, true));
        assert_eq!(of("/skipped-for-a-test"), (1, 0, false));
        let SideTraffic { recent, .. } = &report.sides[0];
        assert!(recent.unanswered >= 1);
    }
}
