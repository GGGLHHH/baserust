//! 路由装配:各业务模块贡献一个 OpenApiRouter,按 `public` / `frontend` / `admin` 三组
//! 合并后统一 nest 到 `/api/v1` 下(auth 也按此三组分别 merge);OpenAPI 规范自动汇总。
//! 加业务模块:在 build_router 对应组里 `.merge(xxx::router())` 一行。
//!
//! 中间件栈:统一错误契约(panic/timeout 也走 `ErrorBody` JSON)+ 安全头 + CORS(按 profile)。
//! 组闸:`frontend` 组统一挂 `require_login`,`admin` 组统一挂 `require_admin_login`
//! (粗过滤、防御纵深第一层;端点内 role/scope/字段级三轴照旧)。
//! 文档端点仅非 prod 暴露。

use std::any::Any;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, MatchedPath, Request};
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json, Router};
use idm::AuthUser;
use tokio::time;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{self, CorsLayer};
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;
use tracing::{Span, field};
use utoipa::OpenApi;
use utoipa::openapi::OpenApi as OpenApiSpec;
use utoipa_axum::router::OpenApiRouter;

use crate::app::{
    AppState, account_platform_roles, client_errors, hidden_accounts, monitoring, page_timings,
};
use crate::features::{auth, auth_audit, content, profile, tenants, users, widget};
use crate::health;
use crate::infra::client_context::{self, TrustedHops};
use crate::infra::config::Config;
use crate::infra::http::error::{ErrorBody, ErrorCode};
use crate::infra::openapi::{self, ApiDoc};
use crate::infra::request_limiter::{RequestDecision, RequestLimiter, RequestQuota, SharedQuota};
use crate::infra::{authorization, monitor};

/// 请求处理超时上限,超过返回 408 + 统一错误契约。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// 路由挂载范围。本地开发单进程挂 `Both`;生产分进程各挂 `App` / `Idm`,
/// 由 nginx 按 `/api/v1/{public,frontend,admin}/auth` 与 `/api/v1/admin/platform` 前缀分流(→ idm 容器,其余 → app 容器)。
#[derive(Clone, Copy, Debug)]
pub enum Mount {
    /// 只 app 业务(widget) —— 生产 app 进程。
    App,
    /// 只 idm(auth,端点分 public/frontend/admin 三组挂) —— 生产 idm 进程。
    Idm,
    /// app + idm —— 本地开发单进程。
    Both,
}

impl Mount {
    /// 进程角色名(限流计数按它分开:各角色各有各的额度)。
    fn role_name(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Idm => "idm",
            Self::Both => "both",
        }
    }
}

/// 组装路由。按 `mount` 决定挂哪些模块;业务模块(含 auth)按 public(无闸)/ frontend(需登录)/
/// admin(admin:login 准入)三组分别 merge,各组统一 nest 到 /api/v1 下再上组闸。
/// 两次 nest 同前缀会 panic,故**先 merge 再 nest 一次**。
///
/// # Panics
///
/// 路由冲突时 `nest` / `merge` 也会 panic(同一路径 + 方法注册两次、同一前缀 nest 两次等)。
/// 路由表是写死的,冲突属于编程错误,任何一次启动或路由测试都会立刻暴露。
pub fn build_router(state: AppState, config: &Config, mount: Mount) -> Router {
    let needs_app = matches!(mount, Mount::App | Mount::Both);
    let needs_idm = matches!(mount, Mount::Idm | Mount::Both);
    let redis = state.redis.clone();

    // health 在根(/livez 等不带 /api/v1);业务模块按 mount 装配进三组,统一 nest /api/v1。
    let mut api_router = OpenApiRouter::with_openapi(ApiDoc::openapi()).merge(health::router());
    let mut public = OpenApiRouter::new();
    let mut frontend = OpenApiRouter::new();
    let mut admin = OpenApiRouter::new();
    let mut admin_open = OpenApiRouter::new(); // admin 组闸外(admin_login)
    if needs_app {
        public = public
            .merge(client_errors::public_router())
            .merge(page_timings::public_router());
        frontend = frontend
            .merge(widget::router())
            .merge(content::router())
            .merge(profile::router())
            // permissions/me:app 侧回答"能干什么"(policy 权威;idm 的 /auth/me 只给身份事实)
            .merge(authorization::router());
        admin = admin
            .merge(widget::admin_router())
            // 后台改别人的资料 / 头像:写 app schema(profiles / contents),所以归 app 进程、不在 /admin/auth 下
            // (nginx 把 /admin/auth 整段转给 idm)。账号的平台角色经 AppState::account_platform_roles 问 idm。
            .merge(profile::admin_router())
            .merge(monitoring::admin_router());
    }
    if needs_idm {
        public = public.merge(auth::public_router());
        frontend = frontend.merge(auth::me_router());
        // 租户成员管理(租户级)和账号管理同挂 /admin/auth;平台租户管理挂 /admin/platform —— 两者都是 idm 的
        // 租户 / 成员 / 会话原语,归 idm 进程(nginx 把 /api/v1/admin/platform/ 也转给 idm)。
        let auth_admin = OpenApiRouter::new()
            .merge(users::admin_router())
            .merge(tenants::members_router())
            .merge(auth_audit::admin_router());
        admin = admin
            .merge(auth::admin_router())
            .nest("/auth", auth_admin)
            .nest("/platform", tenants::platform_router());
        admin_open = admin_open.merge(auth::admin_login_router());
    }
    // 组闸(粗过滤,防御纵深第一层;端点内三轴照旧)。layer 只包**调用时已有**的路由。
    let frontend = frontend.layer(middleware::from_fn(authorization::require_login));
    let admin = admin
        .layer(middleware::from_fn_with_state(
            state.policy.clone(),
            authorization::require_admin_login,
        ))
        .merge(admin_open); // 闸后 merge:layer 只包已有路由,login 免闸
    let features = OpenApiRouter::new()
        .nest("/public", public)
        .nest("/frontend", frontend)
        .nest("/admin", admin);
    api_router = api_router.nest("/api/v1", features);
    let (router, mut api) = api_router.split_for_parts();
    // per-operation security 由单一来源表注入(必须 split 后做,modifier 跑时 paths 还空)。
    openapi::inject_operation_security(&mut api);
    // 纯 idm 进程:给 app 用的内部端点 —— 汇总监控、隐藏账号名单、账号的平台角色(不进 OpenAPI、不鉴权;nginx 不转发 /internal,外部到不了)。
    let router = if matches!(mount, Mount::Idm) {
        router
            .merge(monitoring::internal_router())
            .merge(hidden_accounts::internal_router())
            .merge(account_platform_roles::internal_router())
    } else {
        router
    };

    let router = router
        // 兜底:未知路径 / 方法不对也要出统一 `ErrorBody`。axum 默认给的是**裸状态码 + 空 body** ——
        // 客户端只要无条件解错误体,就会在 404/405 上炸,而 401/403/408/429/500 全都正常,
        // 正好破掉"每个错误都是 {code,error}"这条契约(本模块头注的核心承诺)。
        // 404 用 NotFound;405 归 BadRequest(错误码是闭集,不为此单开一个)。
        //
        // **必须注册在整条 `.layer()` 链之前**:`Router::layer` 只包"调用时已存在"的路由(含
        // fallback),而 `Router::fallback` 会用一个**全新未包装**的 handler 覆盖掉 catch-all ——
        // 放到链尾等于让 404/405 绕过整个栈:没 CORS(浏览器读不到跨域错误体)、没安全头、没
        // request-id。此处所有路由都已注册完毕,故也不影响 `method_not_allowed_fallback` 的遍历。
        .fallback(|| async {
            error_response(StatusCode::NOT_FOUND, ErrorCode::NotFound, "未找到")
        })
        .method_not_allowed_fallback(|| async {
            error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                ErrorCode::BadRequest,
                "该路径不支持此方法",
            )
        })
        // 内层中间件栈,**从外到内书写**(元组里第一个最外、请求最先过)。
        // 合成一次 `.layer()` 而不是一层调一次:axum 每调一次就多包一层 `Route`,请求每过一层 `Route` 都要把里面剩下的
        // 整条链(连同 handler 拿着的 `AppState`)重新克隆、装箱一遍,层数一多就是平方级的开销。
        // CORS / 安全响应头 / 限流刻意包在此栈**之外**(见下),好让限流 429、panic 500 等短路响应
        // 也带上 CORS 与安全头 —— 否则浏览器读不到跨域的错误响应。
        .layer((
            SetRequestIdLayer::x_request_id(MakeRequestUuid),
            PropagateRequestIdLayer::x_request_id(),
            // 鉴权:best-effort 解析 token(cookie 优先/Bearer 兜底),验过塞 AuthUser 进 extensions(无/非法不报错,下游决定)
            middleware::from_fn_with_state(state.clone(), auth::authenticate),
            // 可信反代跳数(TRUSTED_PROXY_HOPS)注入 extension,供 ClientContext 提取器解析真实客户端 IP
            Extension(TrustedHops(config.trusted_proxy_hops)),
            // Trace 必须在 panic/timeout **之外**:span 在它们之内才进得去。
            // 放最内(旧接法)时,`handle_panic` 的 error! 是在 unwind 过 Trace 之后才打的、
            // `timeout_or_408` 的 warn! 同理 —— 两条日志都不带 method/path/request_id,
            // 而"原始细节只进日志"的范式恰恰指望这些细节能对回某个请求;且 unwind/取消会让
            // `DefaultOnResponse` 根本不触发 → panic 与超时的请求**一条访问日志都没有**,
            // 偏偏它们正是你要翻日志找的那些。仍在 SetRequestId 之内(span 要读 x-request-id 头)。
            TraceLayer::new_for_http()
                .make_span_with(make_http_span)
                .on_response(on_http_response),
            // 请求统计(后台监控页):包在 panic 兜底之外,panic 转成的 500 也记得到;
            // 作为路由层中间件,读得到 MatchedPath(按路由模板聚合,不按带 id 的真实路径)。
            middleware::from_fn(monitor::track_requests),
            // panic:兜底为 500 + ErrorBody JSON(原始 panic 信息只进日志,绝不泄露给客户端)。
            // 本项目有意的取舍(见 AGENTS.md「CatchPanicLayer」):不依赖它保证任何性质(没有它 panic 的请求只是断连,
            // 同样不泄露);自己的代码不调 `catch_unwind`,也已禁 unwrap、expect 都写 `# Panics`。
            CatchPanicLayer::custom(handle_panic),
            // timeout:超时也走 ErrorBody JSON(tower-http TimeoutLayer 只给空体,故自己包一层)
            middleware::from_fn(timeout_middleware),
        ));

    // 限流(opt-in,RATE_LIMIT_ENABLED):按 IP 令牌桶,超限 429 + 统一 ErrorBody。
    // 加在最外(请求最先过),IP 滥用在鉴权/业务前就挡。配了 Redis 时同一角色的多个实例共用一份额度。
    let router = if config.rate_limit_enabled {
        let quota = RequestQuota::new(config.rate_limit_per_second, config.rate_limit_burst);
        let shared = redis.map(|client| SharedQuota {
            client,
            scope: mount.role_name(),
        });
        let limiter = Arc::new(RequestLimiter::new(quota, shared));
        let trusted_hops = config.trusted_proxy_hops;
        router.layer(middleware::from_fn(move |request: Request, next: Next| {
            let limiter = limiter.clone();
            async move {
                let Some(ip) = trusted_client_ip(&request, trusted_hops) else {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        ErrorCode::BadRequest,
                        "Could not identify request source",
                    );
                };
                match limiter.check(ip).await {
                    RequestDecision::Allowed => next.run(request).await,
                    RequestDecision::Limited { retry_after } => rate_limit_response(retry_after),
                }
            }
        }))
    } else {
        router
    };

    // CORS + 安全响应头包在**最外**(限流之外):限流 429 / panic 500 等短路响应也带上它们
    // —— 否则浏览器读不到跨域的错误响应(429 body 被 CORS 挡),且这些响应缺安全头。
    // 同上:从外到内书写,合成一层。
    let router = router.layer((
        cors_layer(config),
        // SSE 响应带 `X-Accel-Buffering: no`:前面的 nginx 看到它,只对**这一个响应**关缓冲、逐帧透传。
        // 把「事件流不许缓冲」写成显式约定,不依赖反代在缓冲模式下碰巧及时转发小帧(实测 nginx 1.31 会,
        // 但这不是它承诺的行为)。按 Content-Type 认,新加的 SSE 端点不用各自记得加;普通 JSON 响应不带,
        // 走反代默认的缓冲模式 —— 所以 nginx.conf 里不用整段 `proxy_buffering off`。
        SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("x-accel-buffering"),
            sse_proxy_buffering,
        ),
        SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        ),
        SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ),
        SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ),
    ));

    // 文档端点(/docs、/api-docs/*)只在**非 prod** 暴露,prod 收起减少攻击面。
    let router = if config.app_environment.expose_docs() {
        router.merge(openapi::doc_routes(api))
    } else {
        router
    };

    router.with_state(state)
}

/// 合并后的 OpenAPI 规范(`Both` 全量)。运行时 doc 端点与契约测试**同源**复用此装配
/// (镜像 `build_router` 的 `Mount::Both` 分支)—— 避免测试复制装配逻辑而与运行时漂移。
#[must_use]
pub fn api_spec() -> OpenApiSpec {
    let (_router, mut api) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(health::router())
        .nest(
            "/api/v1",
            OpenApiRouter::new()
                .nest(
                    "/public",
                    OpenApiRouter::new()
                        .merge(client_errors::public_router())
                        .merge(page_timings::public_router())
                        .merge(auth::public_router()),
                )
                .nest(
                    "/frontend",
                    OpenApiRouter::new()
                        .merge(widget::router())
                        .merge(content::router())
                        .merge(profile::router())
                        .merge(authorization::router())
                        .merge(auth::me_router()),
                )
                .nest(
                    "/admin",
                    OpenApiRouter::new()
                        .merge(widget::admin_router())
                        .merge(profile::admin_router())
                        .merge(monitoring::admin_router())
                        .merge(auth::admin_router())
                        .nest(
                            "/auth",
                            OpenApiRouter::new()
                                .merge(users::admin_router())
                                .merge(tenants::members_router())
                                .merge(auth_audit::admin_router()),
                        )
                        .nest("/platform", tenants::platform_router())
                        .merge(auth::admin_login_router()),
                ),
        )
        .split_for_parts();
    openapi::inject_operation_security(&mut api); // 与 build_router 同源:doc 端点与契约测试都经此注入
    api
}

/// CORS 层:prod 用配置白名单(空则等于不放行任何跨源);dev/staging 走 permissive(任意源,便于联调)。
fn cors_layer(config: &Config) -> CorsLayer {
    if config.app_environment.is_production() {
        let origins: Vec<HeaderValue> = config
            .cors_origins()
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods(cors::Any)
            .allow_headers(cors::Any)
    } else {
        CorsLayer::permissive()
    }
}

/// 请求超时中间件:超过 `REQUEST_TIMEOUT` 返回 408 + 统一 `ErrorBody`(非 tower-http 默认空体)。
async fn timeout_middleware(request: Request, next: Next) -> Response {
    timeout_or_408(REQUEST_TIMEOUT, next.run(request)).await
}

/// 把响应 future 套超时:超时 → 408 + 统一 `ErrorBody`(非 tower-http 默认空体)。
/// 抽出 `Duration` 形参 → 可用极短超时单测,逻辑零重复(避免测试复刻一份超时逻辑)。
async fn timeout_or_408(
    duration: Duration,
    response_future: impl Future<Output = Response>,
) -> Response {
    match time::timeout(duration, response_future).await {
        Ok(response) => response,
        Err(_) => {
            tracing::warn!(timeout_secs = duration.as_secs(), "request timed out");
            error_response(
                StatusCode::REQUEST_TIMEOUT,
                ErrorCode::Timeout,
                "Request timed out",
            )
        }
    }
}

/// `X-Accel-Buffering` 的取值:`Content-Type` 是 `text/event-stream` 的响应给 `no`(反代不缓冲),
/// 其余响应不设这个头。挂在 [`build_router`] 的响应头那一层。
fn sse_proxy_buffering(response: &Response) -> Option<HeaderValue> {
    let content_type = response.headers().get(CONTENT_TYPE)?.to_str().ok()?;
    content_type
        .starts_with("text/event-stream")
        .then(|| HeaderValue::from_static("no"))
}

/// panic 兜底:原始 panic 信息进**日志**,响应给统一的 500 `ErrorBody`(不泄露内部措辞)。
fn handle_panic(payload: Box<dyn Any + Send + 'static>) -> Response {
    let detail = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "unknown panic".to_owned());
    tracing::error!(detail, "request panicked, fell back to 500");
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::Internal,
        "Internal server error",
    )
}

/// 构造与 `AppError` 同形的 `{code,error}` 响应,供 panic/timeout 这类绕过 AppError 的路径复用。
fn error_response(status: StatusCode, code: ErrorCode, message: &str) -> Response {
    let body = ErrorBody {
        code,
        error: message.to_owned(),
    };
    (status, Json(body)).into_response()
}

/// 限流键 = 可信客户端 IP(与审计同源:`resolve_client_ip` 按"信任 N 层反代"取
/// `XFF[len-N]`,拒最左伪造值 —— 信最左的话,每个请求换一个假 IP 就绕过了限流;缺头回退 X-Real-IP → socket peer)。
/// 取不到 → 400。
fn trusted_client_ip(request: &Request, trusted_hops: usize) -> Option<IpAddr> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|connection| connection.0.ip());
    client_context::client_ip_from_headers(request.headers(), peer, trusted_hops)
}

/// 限流超限 → 统一 `ErrorBody`,带 `retry-after`(错误契约也覆盖限流)。
fn rate_limit_response(retry_after: Duration) -> Response {
    let mut response = error_response(
        StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::RateLimited,
        "Too many requests, please try again later",
    );
    let seconds = HeaderValue::from(retry_after.as_secs());
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("x-ratelimit-after"),
        seconds.clone(),
    );
    headers.insert(RETRY_AFTER, seconds);
    response
}

/// 探针 / 抓取路径:不建 span(编排健康检查每 10s、指标抓取每 15s,记下来只是噪音)。
const QUIET_PATHS: [&str; 6] = [
    "/health",
    "/livez",
    "/readyz",
    "/metrics",
    "/internal/monitoring",
    hidden_accounts::HIDDEN_ACCOUNTS_PATH,
];

/// 给每个请求建带 method/path/route/request_id 的 tracing span,日志即可按 request_id 关联。
fn make_http_span(request: &Request) -> Span {
    if QUIET_PATHS.contains(&request.uri().path()) {
        return Span::none();
    }
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-");
    // 路由模板(如 /api/v1/frontend/widgets/{id}):按接口筛日志用,不必从带 id 的真实路径反推。
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("", MatchedPath::as_str);
    // 鉴权中间件在 Trace 层之外先跑,验过的身份已在 extensions:user_id / tenant_id 进根 span,
    // 该请求的每条日志都带上它们(未认证 / 平台上下文没有值,字段就不出现)。
    // 建 span 时一次给全,别事后 `span.record`:JSON 日志每补记一次,都要把已有的字段整段解析出来再重写一遍。
    let user = request.extensions().get::<AuthUser>();
    tracing::info_span!(
        "http",
        method = %request.method(),
        path = %request.uri().path(),
        route = %route,
        request_id = %request_id,
        user_id = user.map(|user| field::display(user.id)),
        tenant_id = user.and_then(|user| user.tenant_id).map(field::display),
        status = field::Empty,
    )
}

/// 请求完成日志(探针路径没有 span,跳过)。字段同 tower-http 的 DefaultOnResponse。
fn on_http_response(response: &Response, latency: Duration, span: &Span) {
    if span.is_disabled() {
        return;
    }
    span.record("status", response.status().as_u16());
    tracing::info!(
        status = response.status().as_u16(),
        latency_ms = latency.as_millis() as u64,
        "finished processing request"
    );
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::mem;
    use std::sync::Mutex;

    use super::*;
    use axum::body::{self, Body};
    use axum::routing::get;
    use tower::ServiceExt;
    use tracing::{Dispatch, dispatcher};
    use tracing_subscriber::fmt;
    use tracing_subscriber::layer::SubscriberExt;
    use uuid::Uuid;

    /// panic 必须被兜成统一的 ErrorBody JSON,且原始 panic 信息不泄露给客户端。
    #[tokio::test]
    async fn panic_becomes_error_json_not_leaky_text() {
        // 具名 fn 给明确返回类型,避开闭包 `async { panic!() }` 的 never-type fallback。
        async fn boom() -> StatusCode {
            panic!("内部细节 boom-secret")
        }
        let app = Router::new()
            .route("/boom", get(boom))
            .layer(CatchPanicLayer::custom(handle_panic));
        let response = app
            .oneshot(Request::get("/boom").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            text.contains("\"code\":\"internal\""),
            "应是 ErrorBody JSON: {text}"
        );
        assert!(text.contains("Internal server error"));
        assert!(
            !text.contains("boom-secret"),
            "原始 panic 信息不可泄露: {text}"
        );
    }

    /// 鉴权身份进 http 根 span:user_id / tenant_id 字段有值(日志按租户、按人筛)。
    #[test]
    fn http_span_records_user_and_tenant() {
        use std::fmt::Debug;
        use std::sync::{Arc, Mutex};

        use tracing::field::{Field, Visit};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Subscriber, subscriber};
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::{Context, SubscriberExt};
        use uuid::Uuid;

        /// 收集 span 上记录的字段(name=value)。
        struct Fields(Arc<Mutex<Vec<String>>>);
        struct FieldCollector<'fields>(&'fields mut Vec<String>);
        impl Visit for FieldCollector<'_> {
            fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
                self.0.push(format!("{}={value:?}", field.name()));
            }
        }
        impl<S: Subscriber> Layer<S> for Fields {
            fn on_new_span(&self, attributes: &Attributes<'_>, _: &Id, _: Context<'_, S>) {
                attributes.record(&mut FieldCollector(&mut self.0.lock().unwrap()));
            }
            fn on_record(&self, _: &Id, values: &Record<'_>, _: Context<'_, S>) {
                values.record(&mut FieldCollector(&mut self.0.lock().unwrap()));
            }
        }

        let seen = Arc::new(Mutex::new(Vec::new()));
        let registry = tracing_subscriber::registry().with(Fields(seen.clone()));
        let user = Uuid::from_u128(7);
        let tenant = Uuid::from_u128(1);
        subscriber::with_default(registry, || {
            let mut request = Request::get("/api/v1/frontend/widgets")
                .body(Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(AuthUser::new(user, "u".into(), vec![]).in_tenant(tenant, vec![]));
            let _span = make_http_span(&request);
        });
        let seen = seen.lock().unwrap().join(" ");
        assert!(seen.contains(&format!("user_id={user}")), "{seen}");
        assert!(seen.contains(&format!("tenant_id={tenant}")), "{seen}");
    }

    /// 收日志输出的缓冲(`fmt` 层的 writer)。
    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl LogBuffer {
        fn take(&self) -> String {
            String::from_utf8(mem::take(&mut *self.0.lock().unwrap())).unwrap()
        }
    }

    impl Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// 走一遍「建 span → 响应 → 记访问日志」,返回打出来的那一行。
    fn access_log_line(user: Option<AuthUser>, log_as_json: bool) -> String {
        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let layer = fmt::layer()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone());
        let registry = tracing_subscriber::registry();
        let subscriber: Dispatch = if log_as_json {
            registry.with(layer.json()).into()
        } else {
            registry.with(layer).into()
        };
        dispatcher::with_default(&subscriber, || {
            let mut request = Request::get("/api/v1/frontend/widgets?page=1")
                .header("x-request-id", "r-1")
                .body(Body::empty())
                .unwrap();
            if let Some(user) = user {
                request.extensions_mut().insert(user);
            }
            let span = make_http_span(&request);
            let _entered = span.enter();
            let response = StatusCode::CREATED.into_response();
            on_http_response(&response, Duration::from_millis(12), &span);
        });
        buffer.take()
    }

    /// 访问日志的一行**逐字**不变(日志采集按字段名取值):租户成员带用户和组织,平台上下文只带用户,没登录的两个都没有
    /// (不是空串、也不是 null)。
    #[test]
    fn access_log_line_is_stable() {
        let id = Uuid::from_u128(7);
        let tenant = Uuid::from_u128(1);
        let platform_admin = || AuthUser::new(id, "u".into(), vec![]);
        let member = || platform_admin().in_tenant(tenant, vec![]);
        let json_span = |identity: &str| {
            format!(
                r#"{{"method":"GET","path":"/api/v1/frontend/widgets","request_id":"r-1","route":"","status":201,{identity}"name":"http"}}"#
            )
        };
        for (user, identity) in [
            (
                Some(member()),
                format!(r#""tenant_id":"{tenant}","user_id":"{id}","#),
            ),
            (Some(platform_admin()), format!(r#""user_id":"{id}","#)),
            (None, String::new()),
        ] {
            let span = json_span(&identity);
            assert_eq!(
                access_log_line(user, true),
                format!(
                    r#"{{"level":"INFO","fields":{{"message":"finished processing request","status":201,"latency_ms":12}},"target":"baserust::app::router","span":{span},"spans":[{span}]}}"#
                ) + "\n"
            );
        }
        for (user, identity) in [
            (Some(member()), format!(" user_id={id} tenant_id={tenant}")),
            (Some(platform_admin()), format!(" user_id={id}")),
            (None, String::new()),
        ] {
            assert_eq!(
                access_log_line(user, false),
                format!(
                    " INFO http{{method=GET path=/api/v1/frontend/widgets route= request_id=r-1{identity} status=201}}: \
                     baserust::app::router: finished processing request status=201 latency_ms=12\n"
                )
            );
        }
    }

    /// 横切错误契约:**超时也回统一 `ErrorBody`**(408 + `{code:"timeout"}`),不是空体。
    /// 直测抽出的 `timeout_or_408`(极短超时 + 永不返回的慢 future),不必等真实 30s。
    #[tokio::test]
    async fn timeout_yields_408_errorbody() {
        let response = timeout_or_408(Duration::from_millis(5), async {
            time::sleep(Duration::from_secs(30)).await;
            StatusCode::OK.into_response()
        })
        .await;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        let bytes = body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            text.contains("\"code\":\"timeout\""),
            "应是统一 ErrorBody: {text}"
        );
    }
}
