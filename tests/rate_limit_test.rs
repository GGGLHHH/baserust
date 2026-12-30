//! 限流契约测试:opt-in 开启后,**同一 IP** 连发超 burst → 429 + 统一 `ErrorBody`。
//! SmartIp 从 `X-Forwarded-For` 取 IP(oneshot 无 ConnectInfo,但带该 header 即可)。

use axum::body;
use baserust::app::adapters::RemoteAccountPlatformRoles;
use baserust::app::{AppAuthService, AppContentService};
use baserust::features::profile::{InMemoryProfileRepo, ProfileService, StaticAvatarProbe};
use baserust::features::tenants::{StaticMemberProfiles, TenantAdminService};
use baserust::features::users::{StaticProfileDirectory, UserAdminService};
use baserust::features::widget::{EventBus, MemoryEventBus};
use baserust::kernel::cache::Cache;
use baserust::kernel::in_memory_cache_store::InMemoryCacheStore;
use baserust::kernel::static_hidden_accounts::StaticHiddenAccounts;
use idm::{InMemoryMemberRepo, InMemoryTenantRepo};
use std::sync::Arc;
use std::time::Duration;
use tokio::time;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt; // oneshot

use baserust::app::{AppComponents, AppState, Mount, build_router};
use baserust::features::auth::{AppTokenSigner, AppTokenVerifier};
use baserust::features::phone_login::{CodeVerification, DevSmsSender, PhoneCodeService};
use baserust::features::widget::{InMemoryWidgetRepo, StaticUserDirectory, WidgetService};
use baserust::infra::config::Config;
use baserust::kernel::authorization::Policy;
use idm::{FakeHasher, InMemoryRoleRepo, InMemorySessionRepo, InMemoryUserRepo};

/// 内存 app + **限流开启**,配额由参数给(`per_second` = 每秒补的令牌数,`burst` = 桶容量)。
fn rate_limited_app(per_second: u32, burst: u32) -> Router {
    let bus: Arc<dyn EventBus> = Arc::new(MemoryEventBus::new());
    let state = AppState::new(AppComponents {
        widgets: WidgetService::new(
            Arc::new(InMemoryWidgetRepo::new()),
            Arc::new(StaticUserDirectory::new()),
            bus.clone(),
        ),
        widget_events: bus,
        profiles: ProfileService::new(
            Arc::new(InMemoryProfileRepo::new()),
            Arc::new(StaticAvatarProbe::new()),
        ),
        contents: AppContentService::new(
            Arc::new(content::InMemoryContentRepo::new()),
            Arc::new(content::InMemoryObjectRepo::new()),
            Arc::new(content::InMemoryObjectStore::new()),
            "memory",
        ),
        // 仅供 /health 用:此 fixture 的 AuthService 走 idm 默认 HS256 便捷构造,与 state 的
        // EdDSA token_verifier 算法不同 —— **不可扩展到登录/鉴权类断言**(HS256 签的 token 会被
        // EdDSA-only verifier 静默判空 scope 而非报错,假绿)。要打认证端点见 auth_api 的 fixture。
        auth: Arc::new(
            AppAuthService::builder(
                Arc::new(InMemoryUserRepo::new()),
                Arc::new(InMemorySessionRepo::new()),
                Arc::new(InMemoryRoleRepo::new()),
                Arc::new(InMemoryMemberRepo::new()),
            )
            .hasher(FakeHasher)
            .hs256_secret("test-secret")
            .unwrap()
            .access_ttl(::time::Duration::seconds(900))
            .refresh_ttl(::time::Duration::seconds(604_800))
            .build(),
        ),
        user_admin: UserAdminService::new(
            Arc::new(InMemoryUserRepo::new()),
            Arc::new(InMemoryRoleRepo::new()),
            Arc::new(InMemorySessionRepo::new()),
            Arc::new(FakeHasher),
            Arc::new(StaticProfileDirectory::new()),
            None,
        ),
        tenant_admin: TenantAdminService::new(
            Arc::new(InMemoryTenantRepo::new()),
            Arc::new(InMemoryMemberRepo::new()),
            Arc::new(InMemoryUserRepo::new()),
            Arc::new(InMemoryRoleRepo::new()),
            Arc::new(InMemorySessionRepo::new()),
            Arc::new(StaticMemberProfiles::new()),
            None,
        ),
        phone_codes: Arc::new(PhoneCodeService::new(
            Arc::new(DevSmsSender),
            CodeVerification::AnySixDigits,
        )),
        hidden_accounts: Arc::new(StaticHiddenAccounts::new_empty()),
        account_platform_roles: Arc::new(RemoteAccountPlatformRoles::new(None)),
        probes: Default::default(),
        monitoring: Default::default(),
        cookie_secure: false,
        cache: Cache::new(Arc::new(InMemoryCacheStore::new())),
        redis: None,
        policy: Arc::new(Policy::default()),
        token_signer: Some(Arc::new(AppTokenSigner::new_with_development_key())),
        token_verifier: Arc::new(AppTokenVerifier::new_with_development_key()),
        idm_outbox: None,
        auth_audit: None,
        auth_events_bus: None,
        app_system_pool: None,
        content_system_pool: None,
        search_system_pool: None,
    });
    let config = Config {
        rate_limit_enabled: true,
        rate_limit_per_second: per_second,
        rate_limit_burst: burst,
        ..Config::default()
    };
    build_router(state, &config, Mount::Both)
}

/// 打 /health,带固定 IP(oneshot 无 ConnectInfo,靠 XFF 给 key extractor 取键)。
async fn hit(app: &Router) -> StatusCode {
    app.clone()
        .oneshot(
            Request::get("/health")
                .header("x-forwarded-for", "1.2.3.4")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn over_burst_same_ip_gets_429_errorbody() {
    let app = rate_limited_app(1, 2);
    let mut last_status = StatusCode::OK;
    let mut body_429 = String::new();
    // burst=2、同 IP 连发 5 次 → 必触 429
    for _ in 0..5 {
        let request = Request::get("/health")
            .header("x-forwarded-for", "1.2.3.4")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        last_status = response.status();
        if last_status == StatusCode::TOO_MANY_REQUESTS {
            body_429 = String::from_utf8(
                body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            break;
        }
    }
    assert_eq!(
        last_status,
        StatusCode::TOO_MANY_REQUESTS,
        "同 IP 超 burst 应 429"
    );
    assert!(
        body_429.contains("\"code\":\"rate_limited\""),
        "429 必须走统一 ErrorBody 契约: {body_429}"
    );
}

/// **单位钉死**:`RATE_LIMIT_PER_SEC` 是"每秒补 N 个令牌",不是"每 N 秒补一个"。
/// 底层 `GovernorConfigBuilder::period` 要的是**补一个的间隔**,故接线必须取倒数(1s/N)。
/// per_sec=10 → 100ms 补一个:耗干 burst 后等 300ms 必须放行。
/// 曾经的 `per_second(10)` 把 period 设成 **10 秒**(慢 100 倍),这里会红;
/// 原有的 per_sec=1 用例两种接线同解(1s/1 = 1s),照不出来 —— 所以要这条。
#[tokio::test]
async fn per_sec_is_a_rate_not_an_interval() {
    let app = rate_limited_app(10, 1); // 容量 1,每 100ms 补一个
    assert_eq!(hit(&app).await, StatusCode::OK, "首个请求吃掉 burst");
    assert_eq!(
        hit(&app).await,
        StatusCode::TOO_MANY_REQUESTS,
        "桶空,紧接着必 429"
    );
    // 300ms > 100ms 的补充间隔(留足余量抗抖动);若 period 被当成 10s,这里仍是 429 → 红。
    time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        hit(&app).await,
        StatusCode::OK,
        "per_sec=10 → 100ms 应补回一个令牌;仍 429 说明 period 被当成了 10 秒(慢 100 倍)"
    );
}

/// per_sec / burst 配 0 不应炸进程:`finish()` 对零 period/burst 返 None → `expect` panic。
/// 钳到 1 = "最严但能跑"。零环境变量静默启动是本仓的硬约束,配错值不该是启动期 panic。
#[tokio::test]
async fn zero_quota_does_not_panic_at_build() {
    let app = rate_limited_app(0, 0);
    let status = hit(&app).await;
    assert!(
        status == StatusCode::OK || status == StatusCode::TOO_MANY_REQUESTS,
        "配 0 应能起且正常限流,得到 {status}"
    );
}

#[tokio::test]
async fn rate_limit_off_by_default_lets_all_through() {
    // Config::default() → rate_limit_enabled=false → 不挂限流,连发不 429。
    let bus: Arc<dyn EventBus> = Arc::new(MemoryEventBus::new());
    let state = AppState::new(AppComponents {
        widgets: WidgetService::new(
            Arc::new(InMemoryWidgetRepo::new()),
            Arc::new(StaticUserDirectory::new()),
            bus.clone(),
        ),
        widget_events: bus,
        profiles: ProfileService::new(
            Arc::new(InMemoryProfileRepo::new()),
            Arc::new(StaticAvatarProbe::new()),
        ),
        contents: AppContentService::new(
            Arc::new(content::InMemoryContentRepo::new()),
            Arc::new(content::InMemoryObjectRepo::new()),
            Arc::new(content::InMemoryObjectStore::new()),
            "memory",
        ),
        // 仅供 /health 用:此 fixture 的 AuthService 走 idm 默认 HS256 便捷构造,与 state 的
        // EdDSA token_verifier 算法不同 —— **不可扩展到登录/鉴权类断言**(HS256 签的 token 会被
        // EdDSA-only verifier 静默判空 scope 而非报错,假绿)。要打认证端点见 auth_api 的 fixture。
        auth: Arc::new(
            AppAuthService::builder(
                Arc::new(InMemoryUserRepo::new()),
                Arc::new(InMemorySessionRepo::new()),
                Arc::new(InMemoryRoleRepo::new()),
                Arc::new(InMemoryMemberRepo::new()),
            )
            .hasher(FakeHasher)
            .hs256_secret("test-secret")
            .unwrap()
            .access_ttl(::time::Duration::seconds(900))
            .refresh_ttl(::time::Duration::seconds(604_800))
            .build(),
        ),
        user_admin: UserAdminService::new(
            Arc::new(InMemoryUserRepo::new()),
            Arc::new(InMemoryRoleRepo::new()),
            Arc::new(InMemorySessionRepo::new()),
            Arc::new(FakeHasher),
            Arc::new(StaticProfileDirectory::new()),
            None,
        ),
        tenant_admin: TenantAdminService::new(
            Arc::new(InMemoryTenantRepo::new()),
            Arc::new(InMemoryMemberRepo::new()),
            Arc::new(InMemoryUserRepo::new()),
            Arc::new(InMemoryRoleRepo::new()),
            Arc::new(InMemorySessionRepo::new()),
            Arc::new(StaticMemberProfiles::new()),
            None,
        ),
        phone_codes: Arc::new(PhoneCodeService::new(
            Arc::new(DevSmsSender),
            CodeVerification::AnySixDigits,
        )),
        hidden_accounts: Arc::new(StaticHiddenAccounts::new_empty()),
        account_platform_roles: Arc::new(RemoteAccountPlatformRoles::new(None)),
        probes: Default::default(),
        monitoring: Default::default(),
        cookie_secure: false,
        cache: Cache::new(Arc::new(InMemoryCacheStore::new())),
        redis: None,
        policy: Arc::new(Policy::default()),
        token_signer: Some(Arc::new(AppTokenSigner::new_with_development_key())),
        token_verifier: Arc::new(AppTokenVerifier::new_with_development_key()),
        idm_outbox: None,
        auth_audit: None,
        auth_events_bus: None,
        app_system_pool: None,
        content_system_pool: None,
        search_system_pool: None,
    });
    let app = build_router(state, &Config::default(), Mount::Both);
    for _ in 0..10 {
        let response = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "默认关闭限流,不应 429");
    }
}

/// 限流的位置:在 CORS / 安全头**之内**(挡下的响应浏览器读得到)、在鉴权和 request-id **之外**(不验令牌、不生成 id);
/// 跨域预检在它之外,额度用完也照样应答。
#[tokio::test]
async fn limited_response_keeps_outer_headers_and_order() {
    let app = rate_limited_app(1, 1);
    let send = |method: &'static str, origin: Option<&'static str>| {
        let mut builder = Request::builder()
            .method(method)
            .uri("/api/v1/frontend/widgets")
            .header("x-forwarded-for", "1.2.3.4")
            .header("authorization", "Bearer not-a-token");
        if let Some(origin) = origin {
            builder = builder
                .header("origin", origin)
                .header("access-control-request-method", "GET");
        }
        app.clone().oneshot(builder.body(Body::empty()).unwrap())
    };
    let first = send("GET", None).await.unwrap();
    assert_eq!(first.status(), StatusCode::UNAUTHORIZED, "额度内:正常处理");
    assert!(first.headers().contains_key("x-request-id"));

    let limited = send("GET", Some("http://example.test")).await.unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let headers = limited.headers();
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(headers["x-frame-options"], "DENY");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert_eq!(headers["retry-after"], headers["x-ratelimit-after"]);
    assert!(!headers.contains_key("x-request-id"));
    assert!(!headers.contains_key("x-accel-buffering"));

    let preflight = send("OPTIONS", Some("http://example.test")).await.unwrap();
    assert_eq!(preflight.status(), StatusCode::OK, "预检不占额度");
    assert_eq!(preflight.headers()["access-control-allow-methods"], "*");
    assert!(!preflight.headers().contains_key("x-request-id"));
    assert!(!preflight.headers().contains_key("x-frame-options"));
}

/// 认不出来源(没有对端地址、也没有代理头)→ 400,同样带安全头。
#[tokio::test]
async fn request_without_a_source_is_rejected() {
    let response = rate_limited_app(1, 1)
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
}
