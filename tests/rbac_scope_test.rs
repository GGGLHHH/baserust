//! RBAC + scope 授权**契约测试** —— 用同一套 seed 数据(admin/user/superadmin,见 `seed.toml`)。
//!
//! 范式演示:授权归 app。这里把几个 **mock 端点** gate 在 `Permission` 上(`state.policy.require_scoped`),
//! 过**真实** `authenticate` 中间件 + 真实 `AppState::try_new`(进程内 seed,内存仓储,无 DB):
//! - **RBAC**:role→权限来自 seed.toml;admin 能写、user 只读、users:admin 仅 superadmin。
//! - **scope**:`mint_scoped` 签的降权令牌即便 role 够,scope 没给也拒(有效权限 = role 权限 ∩ scope)。
//!
//! 401(没认证)vs 403(认证了但无权限)严格区分。

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::routing::{delete, get, post};
use axum::{Router, body};
use baserust::features::auth::ScopedTenant;
use baserust::kernel::tenant_id::DEFAULT_TENANT_ID;
use serde_json::Value;
use tower::ServiceExt; // oneshot
use uuid::Uuid;

use baserust::app::{AppState, Mount, build_router};
use baserust::features::auth::{AppTokenSigner, authenticate};
use baserust::infra::authorization::TokenScope;
use baserust::infra::config::Config;
use baserust::infra::http::audit::CurrentUser;
use baserust::infra::http::error::ApiError;
use baserust::kernel::authorization::Permission;
use baserust::kernel::pagination::PageParams;
use idm::{AuthOutcome, LoginInput};

// ── mock 端点:每个 gate 在一个 Permission 上(范式:require_scoped 同时管 RBAC 与 scope)──

async fn demo_read(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
) -> Result<StatusCode, ApiError> {
    state
        .policy
        .require_scoped(&user.0, &scope.0, Permission::WidgetRead)?;
    Ok(StatusCode::OK)
}

async fn demo_write(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
) -> Result<StatusCode, ApiError> {
    state
        .policy
        .require_scoped(&user.0, &scope.0, Permission::WidgetWrite)?;
    Ok(StatusCode::OK)
}

async fn demo_admin(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
) -> Result<StatusCode, ApiError> {
    state
        .policy
        .require_scoped(&user.0, &scope.0, Permission::UsersAdmin)?;
    Ok(StatusCode::NO_CONTENT)
}

/// 真实 AppState(内存,进程内 seed 出 admin/user/superadmin)+ mock 端点 + 真实鉴权中间件。
async fn setup() -> (AppState, Router) {
    let state = AppState::try_new(&Config::default(), Mount::Both)
        .await
        .expect("内存模式 AppState 应可建(含进程内 seed)")
        .state;
    let app = Router::new()
        .route("/demo/read", get(demo_read))
        .route("/demo/write", post(demo_write))
        .route("/demo/admin", delete(demo_admin))
        .layer(from_fn_with_state(state.clone(), authenticate))
        .with_state(state.clone());
    (state, app)
}

async fn login(state: &AppState, who: &str) -> AuthOutcome {
    state
        .auth
        .login(LoginInput {
            identifier: who.to_owned(),
            password: "pwd".to_owned(),
            phone: None,
        })
        .await
        .unwrap_or_else(|_| panic!("seed 用户 {who}:pwd 应能登录"))
}

fn request(method: &str, uri: &str, bearer: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(Body::empty()).unwrap()
}

async fn status(app: &Router, method: &str, uri: &str, bearer: Option<&str>) -> StatusCode {
    app.clone()
        .oneshot(request(method, uri, bearer))
        .await
        .unwrap()
        .status()
}

// ── RBAC ──

#[tokio::test]
async fn rbac_admin_writes_user_cannot_but_user_reads() {
    let (state, app) = setup().await;
    let admin = login(&state, "admin").await.access_token;
    let user = login(&state, "user").await.access_token;

    // admin 有 widgets:write → 200;user 没有 → 403(认证了但无权限,非 401)
    assert_eq!(
        status(&app, "POST", "/demo/write", Some(&admin)).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, "POST", "/demo/write", Some(&user)).await,
        StatusCode::FORBIDDEN
    );
    // 两者都有 widgets:read → 200
    assert_eq!(
        status(&app, "GET", "/demo/read", Some(&admin)).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, "GET", "/demo/read", Some(&user)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn rbac_users_admin_perm_is_superadmin_only() {
    let (state, app) = setup().await;
    let admin = login(&state, "admin").await.access_token;
    let superadmin = login(&state, "superadmin").await.access_token;

    // users:admin 只给了 superadmin;admin 没有 → 403
    assert_eq!(
        status(&app, "DELETE", "/demo/admin", Some(&admin)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&app, "DELETE", "/demo/admin", Some(&superadmin)).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn unauthenticated_is_401_not_403() {
    let (_state, app) = setup().await;
    // 无 token → CurrentUser 提取失败 → 401(区别于"认证了但没权限"的 403)
    assert_eq!(
        status(&app, "GET", "/demo/read", None).await,
        StatusCode::UNAUTHORIZED
    );
}

// ── scope:降权令牌 ──

#[tokio::test]
async fn scope_downscopes_below_role_grant() {
    let (state, app) = setup().await;
    let admin = login(&state, "admin").await;

    // 给 admin 签一个**只含 widgets:read** 的降权令牌(模拟 PAT / 第三方授权)
    // state 的 verifier 用内嵌默认 dev 公钥,故本地 dev 私钥签的令牌它也认。
    let signer = AppTokenSigner::new_with_development_key();
    let scoped = signer
        .mint_scoped(
            admin.user.id,
            &admin.user.username,
            admin.user.roles.clone(),
            Some(ScopedTenant {
                id: admin.tenant_id.expect("admin 登录应进默认租户"),
                roles: admin.tenant_roles.clone(),
            }),
            vec![Permission::WidgetRead],
            900,
        )
        .unwrap();

    // 满权令牌:admin 能写;降权令牌:role 够但 scope 没给 write → 403
    assert_eq!(
        status(&app, "POST", "/demo/write", Some(&admin.access_token)).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, "POST", "/demo/write", Some(&scoped)).await,
        StatusCode::FORBIDDEN
    );
    // 降权令牌仍可读(scope 含 widgets:read,role 也有)
    assert_eq!(
        status(&app, "GET", "/demo/read", Some(&scoped)).await,
        StatusCode::OK
    );
}

// ── 数据所有权(ownership,行级):打**真实** /api/v1/frontend/widgets 端点(已 gate),数据来自 mock.toml seed ──
//
// 三轴扣点:RBAC∩scope 在边缘判"能不能读"+ data_access 推"看全部 or 自己",
// 过滤在查询层按 created_by 执行(repo)。superadmin/admin 有 read:all → 全见;user 无 → 只见自己的。

fn page_query() -> PageParams {
    PageParams::Offset {
        page: 1,
        size: 100,
        with_total: true,
    }
}

/// 真实全量 app(含 widget 路由 + 鉴权中间件 + 三轴 gate)。
fn real_app(state: &AppState) -> Router {
    build_router(state.clone(), &Config::default(), Mount::Both)
}

async fn body_of(app: &Router, method: &str, uri: &str, bearer: Option<&str>) -> String {
    let response = app
        .clone()
        .oneshot(request(method, uri, bearer))
        .await
        .unwrap();
    let bytes = body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// 经 service 直查某 mock widget 的 id(默认租户、owner=None 看全部;id 运行期生成,按 name 找)。
async fn widget_id(state: &AppState, name: &str) -> Uuid {
    state
        .widgets
        .list(DEFAULT_TENANT_ID, page_query(), None)
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|w| w.name == name)
        .unwrap_or_else(|| panic!("mock.toml 应 seed 出 widget {name}"))
        .id
}

#[tokio::test]
async fn ownership_user_sees_own_others_see_all() {
    // AppState::try_new 已从 mock.toml 幂等 seed:admin 拥 admin-w1/w2,user 拥 user-w1。
    let (state, _) = setup().await;
    let app = real_app(&state);
    let admin = login(&state, "admin").await.access_token;
    let user = login(&state, "user").await.access_token;
    let superadmin = login(&state, "superadmin").await.access_token;

    // user(无 read:all)→ /widgets 只列自己的 user-w1
    let user_body = body_of(&app, "GET", "/api/v1/frontend/widgets", Some(&user)).await;
    assert!(
        user_body.contains("user-w1"),
        "user 应见自己的: {user_body}"
    );
    assert!(
        !user_body.contains("admin-w1") && !user_body.contains("admin-w2"),
        "user 不该见别人的: {user_body}"
    );
    // admin(read:all)→ 见全部三个
    let admin_body = body_of(&app, "GET", "/api/v1/frontend/widgets", Some(&admin)).await;
    assert!(
        admin_body.contains("admin-w1")
            && admin_body.contains("admin-w2")
            && admin_body.contains("user-w1"),
        "admin 应见全部: {admin_body}"
    );
    // superadmin(read:all)→ 见全部
    let superadmin_body = body_of(&app, "GET", "/api/v1/frontend/widgets", Some(&superadmin)).await;
    assert!(
        superadmin_body.contains("admin-w1") && superadmin_body.contains("user-w1"),
        "superadmin 应见全部: {superadmin_body}"
    );
}

#[tokio::test]
async fn ownership_get_others_widget_is_404_not_403() {
    let (state, _) = setup().await;
    let app = real_app(&state);
    let user = login(&state, "user").await.access_token;
    let admin = login(&state, "admin").await.access_token;
    let others = format!(
        "/api/v1/frontend/widgets/{}",
        widget_id(&state, "admin-w1").await
    ); // admin 的
    let own = format!(
        "/api/v1/frontend/widgets/{}",
        widget_id(&state, "user-w1").await
    ); // user 自己的

    // user 取别人的 → 404(不泄露"这行存在",区别于 403)
    assert_eq!(
        status(&app, "GET", &others, Some(&user)).await,
        StatusCode::NOT_FOUND
    );
    // user 取自己的 → 200
    assert_eq!(status(&app, "GET", &own, Some(&user)).await, StatusCode::OK);
    // admin(read:all)取别人的 → 200
    assert_eq!(
        status(&app, "GET", &others, Some(&admin)).await,
        StatusCode::OK
    );
}

/// 跨模块富化**成功主路径** e2e:真实 `InProcessUserDirectory`(非内存桩)把 created_by 填成用户 brief。
/// user 列自己的 user-w1(created_by = user 的 id)→ 响应带 `created_by_user.username`。
#[tokio::test]
async fn enrichment_fills_created_by_user() {
    let (state, _) = setup().await;
    let app = real_app(&state);
    let user = login(&state, "user").await.access_token;
    let body = body_of(&app, "GET", "/api/v1/frontend/widgets", Some(&user)).await;
    assert!(
        body.contains("\"username\":\"user\""),
        "富化应把 created_by 解析成用户 brief(username): {body}"
    );
}

// ── 其余授权形态:仅登录 / superadmin-only(打真实新增的 /api/v1/frontend/widgets 端点)──

/// 仅登录:`/widgets/stats` 无 token → 401;登录后 200,数当前租户全部(mock seed 进默认租户的 3 个 widget,
/// user 自己只有 1 个也照样看到 3 —— 它是计数、不是列表)。
#[tokio::test]
async fn stats_needs_login_and_counts_current_tenant() {
    let (state, _) = setup().await;
    let app = real_app(&state);
    assert_eq!(
        status(&app, "GET", "/api/v1/frontend/widgets/stats", None).await,
        StatusCode::UNAUTHORIZED
    );
    let user = login(&state, "user").await.access_token;
    let body = body_of(&app, "GET", "/api/v1/frontend/widgets/stats", Some(&user)).await;
    assert!(
        body.contains("\"total\":3"),
        "应统计默认租户里 mock 的 3 个 widget: {body}"
    );
}

/// 仅登录:`/widgets/my-count` 无 token → 401;登录后 200,且只数自己的(user 拥 user-w1 → 1)。
#[tokio::test]
async fn my_count_needs_login_no_perm() {
    let (state, _) = setup().await;
    let app = real_app(&state);
    let user = login(&state, "user").await.access_token;
    assert_eq!(
        status(&app, "GET", "/api/v1/frontend/widgets/my-count", None).await,
        StatusCode::UNAUTHORIZED
    );
    let body = body_of(
        &app,
        "GET",
        "/api/v1/frontend/widgets/my-count",
        Some(&user),
    )
    .await;
    assert!(
        body.contains("\"total\":1"),
        "user 自己有 1 个 user-w1: {body}"
    );
}

/// 后台 widget 列表:admin 组闸(后台准入)+ 租户级 `widgets:read`。
/// **关键**:租户管理员(admin,有 admin:login)不要平台级 users:admin 就能看;普通 user 没有后台准入 → 403。
#[tokio::test]
async fn admin_list_needs_admin_entry_and_tenant_read() {
    let (state, _) = setup().await;
    let app = real_app(&state);
    let user = login(&state, "user").await.access_token;
    let admin = login(&state, "admin").await.access_token;
    let superadmin = login(&state, "superadmin").await.access_token;

    assert_eq!(
        status(&app, "GET", "/api/v1/admin/widgets", Some(&user)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&app, "GET", "/api/v1/admin/widgets", Some(&admin)).await,
        StatusCode::OK,
        "租户管理员:后台准入 + 租户级读权即可,不要平台级 users:admin"
    );
    assert_eq!(
        status(&app, "GET", "/api/v1/admin/widgets", Some(&superadmin)).await,
        StatusCode::OK
    );
}

/// 三轴扣点:scope 不含 `read:all` → 即便 admin 的 role 有,有效权限被 ∩ 掉 → ownership 跌回 Own。
#[tokio::test]
async fn scope_without_read_all_narrows_admin_to_own() {
    let (state, _) = setup().await;
    let app = real_app(&state);
    let admin = login(&state, "admin").await;

    // admin 满权令牌(role 含 read:all)→ 见全部(含 user-w1)
    let full = body_of(
        &app,
        "GET",
        "/api/v1/frontend/widgets",
        Some(&admin.access_token),
    )
    .await;
    assert!(full.contains("user-w1"), "满权应见全部: {full}");

    // admin 降权令牌:scope=[widgets:read],**不含 read:all** → 跌回 Own → 只见自己的
    let scoped = AppTokenSigner::new_with_development_key()
        .mint_scoped(
            admin.user.id,
            &admin.user.username,
            admin.user.roles.clone(),
            Some(ScopedTenant {
                id: admin.tenant_id.expect("admin 登录应进默认租户"),
                roles: admin.tenant_roles.clone(),
            }),
            vec![Permission::WidgetRead],
            900,
        )
        .unwrap();
    let narrowed = body_of(&app, "GET", "/api/v1/frontend/widgets", Some(&scoped)).await;
    assert!(narrowed.contains("admin-w1"), "降权仍见自己的: {narrowed}");
    assert!(
        !narrowed.contains("user-w1"),
        "降权(无 read:all)应只见自己的: {narrowed}"
    );
}

/// `GET /permissions/me`:有效权限 = role 展开(含 implies)∩ scope,wire 串排序;
/// 降权令牌拿到收窄集;零权限令牌可达(仅登录)且集合为空。打真实 build_router 路由。
#[tokio::test]
async fn my_permissions_reflect_role_and_scope() {
    let config = Config::default();
    let state = AppState::try_new(&config, Mount::Both).await.unwrap().state;
    let app = build_router(state.clone(), &config, Mount::Both);
    let admin = state
        .auth
        .login(LoginInput {
            identifier: "admin".to_owned(),
            password: "pwd".to_owned(),
            phone: None,
        })
        .await
        .unwrap();
    let signer = AppTokenSigner::new_with_development_key();
    // roles = 默认租户里的租户角色(admin 的权限都是租户级)
    let mint = |roles: Vec<String>, scope: Vec<Permission>| {
        signer
            .mint_scoped(
                admin.user.id,
                "probe",
                vec![],
                Some(ScopedTenant {
                    id: DEFAULT_TENANT_ID.as_uuid(),
                    roles,
                }),
                scope,
                900,
            )
            .unwrap()
    };
    let fetch = |token: String| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::get("/api/v1/frontend/permissions/me")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let permissions: Value = serde_json::from_slice(&bytes).unwrap();
            permissions
        }
    };

    // 满权令牌:admin 全部 13 权(含 admin:login 后台准入、members:read / members:admin 成员管理,
    // **无** users:admin、无 profiles:* —— 那些是平台级),
    // 含 implies 展开;排序稳定
    let me = fetch(admin.access_token.clone()).await;
    assert_eq!(me["roles"], serde_json::json!([]), "admin 没有平台角色");
    assert_eq!(me["tenant_roles"], serde_json::json!(["admin"]));
    assert_eq!(me["tenant"]["id"], DEFAULT_TENANT_ID.to_string());
    let permissions: Vec<&str> = me["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert_eq!(permissions.len(), 13, "admin 应 13 权,got {permissions:?}");
    assert!(permissions.contains(&"members:read") && permissions.contains(&"members:admin"));
    assert!(
        permissions.iter().all(|p| !p.starts_with("profiles:")),
        "资料全局一份:租户管理员没有 profiles:*"
    );
    assert!(permissions.contains(&"widgets:read:all"));
    assert!(
        permissions.contains(&"widgets:write:all"),
        "admin 跨用户改/删 widget(镜像 contents:write:all)"
    );
    assert!(permissions.contains(&"admin:login"), "admin 应有后台准入");
    assert!(
        !permissions.contains(&"users:admin"),
        "admin 无 users:admin(superadmin 专属)"
    );
    let mut sorted = permissions.clone();
    sorted.sort_unstable();
    assert_eq!(permissions, sorted, "应已排序");

    // 降权令牌 scope=[widgets:read:all]:implies 展开 → 恰好 read + read:all
    let me = fetch(mint(
        vec!["admin".to_owned()],
        vec![Permission::WidgetReadAll],
    ))
    .await;
    assert_eq!(
        me["permissions"],
        serde_json::json!(["widgets:read", "widgets:read:all"]),
        "scope 收窄集应精确"
    );

    // 零权限令牌(roles+scope 皆空):可达(仅登录),集合为空
    let me = fetch(mint(vec![], vec![])).await;
    assert_eq!(me["permissions"], serde_json::json!([]));
}
