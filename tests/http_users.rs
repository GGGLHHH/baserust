//! 后台用户管理(users 模块)的**黑盒 HTTP 验收测试**:真实端口 + reqwest,测试体不 import 任何 web 框架。
//! 与 `users_api.rs`(axum oneshot)覆盖同一组场景并补强:授权矩阵、列表过滤/排序/双模式分页、
//! 建/查/改/删/设角色/重置密码的正常与错误分支、自锁与提权闸(防越权),以及跨模块行为
//! (管理员建的号能在前台登录、改名/重置密码/删号/改角色后登录与会话的变化)。
//!
//! 大多数测试用 seed 策略(superadmin 满权、admin 只有后台准入无 `users:admin`、user 普通);
//! 提权闸测试另换一份带「中间管理员」`useradmin`(有 `users:admin` 但非满权)的策略。
//!
//! 多租户之后账号管理只授**平台角色**(`user_roles`);admin / user 是租户角色,经租户成员关系授予
//! (seed 账号都在默认租户里),这里的角色目录不列、建号 / 设角色传它们 → 422。
//! 2026-11-26 起 superadmin 不经接口授予 / 撤销(目录不列它),这里授出的平台角色一律用 `platform_admin`;
//! 平台管理员相关的独占 / 防接管场景在 `http_platform_admin.rs`。
//!
//! covers: GET /api/v1/admin/auth/users
//! covers: POST /api/v1/admin/auth/users
//! covers: GET /api/v1/admin/auth/users/{id}
//! covers: PUT /api/v1/admin/auth/users/{id}
//! covers: DELETE /api/v1/admin/auth/users/{id}
//! covers: PUT /api/v1/admin/auth/users/{id}/roles
//! covers: POST /api/v1/admin/auth/users/{id}/password
//! covers: GET /api/v1/admin/auth/roles

use crate::http_support;

use idm::RoleScope;
use std::collections::HashSet;
use std::sync::Arc;

use baserust::features::search::{AccountCreated, AccountUpdated, SearchIndexRepo};
use baserust::kernel::authorization::{Permission, Policy, RoleName};
use http_support::{
    ADMIN, Client, DEFAULT_TENANT, OWNER, PASSWORD, SUPERADMIN, TestServer, USER, expect,
    expect_error, expect_json, mint, user_token,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::time::Duration as StdDuration;
use time::format_description::well_known::Rfc3339;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::time::sleep;
use uuid::Uuid;

const USERS: &str = "/api/v1/admin/auth/users";
const ROLES: &str = "/api/v1/admin/auth/roles";
const FRONT_ME: &str = "/api/v1/frontend/auth/me";
const LOGIN: &str = "/api/v1/public/auth/login";
const ADMIN_LOGIN: &str = "/api/v1/admin/auth/login";
const REFRESH: &str = "/api/v1/public/auth/refresh";

/// 一个合法 UUID 但不对应任何用户 / 角色。
const NIL: &str = "00000000-0000-0000-0000-000000000000";

// ───────────────────────────── 帮手 ─────────────────────────────

/// 起服务(seed 策略)+ 已登录后台的系统所有者会话(cookie;平台权限最全,能管所有账号)。
async fn start() -> (TestServer, Client) {
    let server = TestServer::start().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    (server, owner)
}

/// 角色名 → 角色 id(经 `GET /roles` 目录解析;角色按 id 提交)。
async fn role_ids(client: &Client, names: &[&str]) -> Vec<String> {
    let catalog = expect_json(client.get(ROLES).await, StatusCode::OK).await;
    let items = catalog["items"].as_array().expect("items 应是数组");
    names
        .iter()
        .map(|name| {
            items
                .iter()
                .find(|r| r["name"] == *name)
                .unwrap_or_else(|| panic!("角色目录缺 {name}: {catalog}"))["id"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// 建号(断言 201),返回响应体。`roles` 是角色**名**,内部解析成 id。
async fn create(
    client: &Client,
    username: &str,
    email: Option<&str>,
    password: &str,
    roles: &[&str],
) -> Value {
    let ids = role_ids(client, roles).await;
    expect_json(
        client.post_json(
            USERS,
            &json!({ "username": username, "email": email, "password": password, "roles": ids }),
        )
        .await,
        StatusCode::CREATED,
    )
    .await
}

/// 建号(无 email,密码 `password123`),返回新 id。
async fn create_id(client: &Client, username: &str, roles: &[&str]) -> String {
    let created = create(client, username, None, "password123", roles).await;
    created["id"].as_str().unwrap().to_owned()
}

/// `GET /users?{query}` → 200 的 JSON。
async fn list(client: &Client, query: &str) -> Value {
    expect_json(
        client.get(&format!("{USERS}?{query}")).await,
        StatusCode::OK,
    )
    .await
}

/// 列表项的 username 序列(保序)。
fn usernames(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap_or_else(|| panic!("items 应是数组: {page}"))
        .iter()
        .map(|i| i["username"].as_str().unwrap().to_owned())
        .collect()
}

/// 按**精确**用户名查 id(列表 username 过滤是子串,这里再精确匹配一遍)。
async fn find_id(client: &Client, username: &str) -> String {
    let page = list(client, &format!("username={username}&size=100")).await;
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["username"] == username)
        .unwrap_or_else(|| panic!("列表里找不到 {username}: {page}"))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// 响应体 roles 数组排序后(角色比较不看顺序)。
fn sorted_roles(user: &Value) -> Vec<String> {
    let mut roles: Vec<String> = user["roles"]
        .as_array()
        .unwrap_or_else(|| panic!("roles 应是数组: {user}"))
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect();
    roles.sort();
    roles
}

/// 前台登录的状态码(不断言,用来验「登不进去」)。
async fn front_login_status(server: &TestServer, identifier: &str, password: &str) -> StatusCode {
    server
        .anonymous()
        .post_json(
            LOGIN,
            &json!({ "identifier": identifier, "password": password }),
        )
        .await
        .status()
}

fn user_url(id: &str) -> String {
    format!("{USERS}/{id}")
}

// ───────────────────────────── 1. 授权矩阵 ─────────────────────────────

/// 全部 8 个端点:无凭据 → 401;user(无 admin:login)→ 组闸 403;admin(有 admin:login
/// 无 users:admin)→ 端点闸 403;都是统一错误体。请求体都合法,确保打到的是授权而非解析。
#[tokio::test]
async fn authz_matrix_all_endpoints() {
    let (server, owner) = start().await;
    let target = create_id(&owner, "matrix-target", &["platform_admin"]).await;
    let id_url = user_url(&target);
    let endpoints: Vec<(Method, String, Option<Value>)> = vec![
        (Method::GET, USERS.to_owned(), None),
        (
            Method::POST,
            USERS.to_owned(),
            Some(json!({ "username": "x", "email": null, "password": "secret1", "roles": [] })),
        ),
        (Method::GET, id_url.clone(), None),
        (
            Method::PUT,
            id_url.clone(),
            Some(json!({ "username": "x", "email": null })),
        ),
        (Method::DELETE, id_url.clone(), None),
        (
            Method::PUT,
            format!("{id_url}/roles"),
            Some(json!({ "roles": [] })),
        ),
        (
            Method::POST,
            format!("{id_url}/password"),
            Some(json!({ "new_password": "secret1" })),
        ),
        (Method::GET, ROLES.to_owned(), None),
    ];

    let anonymous = server.anonymous();
    // 登录了但没有后台权限:用令牌(浏览器里前台会话本来就到不了后台接口,那是 401,见 http_auth)。
    let user = server.bearer(&user_token().0);
    let admin = server.login_admin(ADMIN, PASSWORD).await;
    for (client, status, code) in [
        (&anonymous, StatusCode::UNAUTHORIZED, "unauthorized"),
        (&user, StatusCode::FORBIDDEN, "forbidden"),
        (&admin, StatusCode::FORBIDDEN, "forbidden"),
    ] {
        for (method, path, body) in &endpoints {
            let mut request = client.request(method.clone(), path);
            if let Some(payload) = body {
                request = request.json(payload);
            }
            expect_error(request.send().await.unwrap(), status, code).await;
        }
    }

    // 以上都被拒 → 目标毫发无损
    let detail = expect_json(owner.get(&id_url).await, StatusCode::OK).await;
    assert_eq!(detail["username"], "matrix-target");
    assert_eq!(sorted_roles(&detail), vec!["platform_admin"]);
}

/// 系统所有者的会话能用;超管的 Bearer 令牌也行(不止 cookie)。
#[tokio::test]
async fn superadmin_cookie_and_bearer_both_work() {
    let (server, owner) = start().await;
    expect(owner.get(USERS).await, StatusCode::OK).await;
    let bearer = server.bearer(&mint(
        Uuid::now_v7(),
        SUPERADMIN,
        &[SUPERADMIN],
        Some(DEFAULT_TENANT),
        &[ADMIN],
        vec![],
    ));
    expect(bearer.get(USERS).await, StatusCode::OK).await;
    expect(bearer.get(ROLES).await, StatusCode::OK).await;
}

/// 降权令牌:scope 只收窄不放大。缺 users:admin → 端点 403;后台准入凭 admin:login **或**平台级权限
/// (users:admin 本身就是平台级,单给它也能过组闸);两样都没有 → 组闸 403。
#[tokio::test]
async fn scoped_token_needs_users_admin_and_an_admin_entry() {
    let server = TestServer::start().await;
    let superadmin_token = |scope| {
        mint(
            Uuid::now_v7(),
            SUPERADMIN,
            &[SUPERADMIN],
            Some(DEFAULT_TENANT),
            &[ADMIN],
            scope,
        )
    };
    let only_login = server.bearer(&superadmin_token(vec![Permission::AdminLogin]));
    expect_error(
        only_login.get(USERS).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    expect_error(
        only_login.get(ROLES).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    // 平台管理员:users:admin 是平台级权限 → 自身即后台准入
    let only_users = server.bearer(&superadmin_token(vec![Permission::UsersAdmin]));
    expect(only_users.get(USERS).await, StatusCode::OK).await;
    // 准入权限一个都不在 scope 里 → 组闸 403
    let neither = server.bearer(&superadmin_token(vec![Permission::WidgetRead]));
    expect_error(neither.get(USERS).await, StatusCode::FORBIDDEN, "forbidden").await;
    let both = server.bearer(&superadmin_token(vec![
        Permission::AdminLogin,
        Permission::UsersAdmin,
    ]));
    expect(both.get(USERS).await, StatusCode::OK).await;
}

// ───────────────────────────── 2. 角色目录 ─────────────────────────────

/// 角色目录:闭集里**能经接口授出的平台角色**(id + 机器码 + 展示名),单页 cursor 包络(has_more=false)。
/// 租户角色(admin / user)经租户成员关系授予,不在账号管理的目录里;superadmin 只由 seed 声明,也不在。
#[tokio::test]
async fn list_roles_returns_platform_roles_single_page() {
    let (_server, owner) = start().await;
    let catalog = expect_json(owner.get(ROLES).await, StatusCode::OK).await;
    let items = catalog["items"].as_array().unwrap();
    let platform: Vec<RoleName> = RoleName::ALL
        .into_iter()
        .filter(|r| r.scope() == RoleScope::Platform && *r != RoleName::Owner)
        .collect();
    assert_eq!(items.len(), platform.len(), "{catalog}");
    assert!(
        !items
            .iter()
            .any(|i| i["name"] == "admin" || i["name"] == "user" || i["name"] == "owner"),
        "租户角色 / owner 不进目录: {catalog}"
    );
    for role in platform {
        let item = items
            .iter()
            .find(|i| i["name"] == role.as_str())
            .unwrap_or_else(|| panic!("目录缺 {}: {catalog}", role.as_str()));
        assert!(
            Uuid::parse_str(item["id"].as_str().unwrap()).is_ok(),
            "id 应是 uuid: {item}"
        );
        assert_eq!(item["display_name"], role.display_name());
    }
    assert_eq!(catalog["page_info"]["mode"], "cursor");
    assert_eq!(catalog["page_info"]["has_more"], false);
    assert_eq!(catalog["page_info"]["next_cursor"], Value::Null);

    // 带分页参数也照返全量(参数被接受但不真分页)
    let paged_catalog =
        expect_json(owner.get(&format!("{ROLES}?size=1")).await, StatusCode::OK).await;
    assert_eq!(
        paged_catalog["items"].as_array().unwrap().len(),
        items.len()
    );
}

// ───────────────────────────── 3. 建号 ─────────────────────────────

/// 建号 → 201 + 完整视图;新号 display_name/avatar 为 null、email 未验证;
/// 之后 GET 详情一致,且能用这组凭据在**前台登录**(跨模块:管理员建号 → 认证)。
#[tokio::test]
async fn create_user_then_front_login_with_new_password() {
    let (server, owner) = start().await;
    let created = create(&owner, "neo", Some("neo@x.test"), "matrix123", &[]).await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert!(Uuid::parse_str(&id).is_ok(), "{created}");
    assert_eq!(created["username"], "neo");
    assert_eq!(created["email"], "neo@x.test");
    assert_eq!(created["email_verified"], false);
    assert_eq!(created["roles"], json!([]));
    assert_eq!(created["display_name"], Value::Null);
    assert_eq!(created["avatar_url"], Value::Null);
    assert!(created["created_at"].is_string(), "{created}");
    assert!(
        created.get("password").is_none() && created.get("password_hash").is_none(),
        "不应回显密码: {created}"
    );

    let got = expect_json(owner.get(&user_url(&id)).await, StatusCode::OK).await;
    assert_eq!(got["username"], "neo");
    assert_eq!(got["roles"], json!([]));

    // 前台登录:用户名 / 邮箱都行;错密码 401
    let client = server.login("neo", "matrix123").await;
    let me = expect_json(client.get(FRONT_ME).await, StatusCode::OK).await;
    assert_eq!(me["username"], "neo");
    assert_eq!(me["roles"], json!([]));
    server.login("neo@x.test", "matrix123").await;
    assert_eq!(
        front_login_status(&server, "neo", "wrong-password").await,
        StatusCode::UNAUTHORIZED
    );
    // 没有平台级权限、也不在任何租户里(管理员建的号不自动入租户)→ 后台登录 403 `tenant_required`
    // (前端据此显示「还没加入任何组织」)
    expect_error(
        server
            .anonymous()
            .post_json(
                ADMIN_LOGIN,
                &json!({ "identifier": "neo", "password": "matrix123" }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "tenant_required",
    )
    .await;
}

/// 建带平台角色(platform_admin)的号 → 不属于任何租户也能登后台(平台管理员凭平台级权限准入)、能管账号,
/// 但够不到租户级接口(tenant_required);不带角色(roles=[])→ roles 为空、前台照常能登。
#[tokio::test]
async fn create_with_platform_role_can_login_admin_and_no_roles_is_empty() {
    let (server, owner) = start().await;
    create(&owner, "ops", None, "opspass", &["platform_admin"]).await;
    let ops = server.login_admin("ops", "opspass").await;
    let me = expect_json(ops.get("/api/v1/admin/auth/me").await, StatusCode::OK).await;
    assert_eq!(me["username"], "ops");
    expect(ops.get(USERS).await, StatusCode::OK).await;
    expect_error(
        ops.get("/api/v1/frontend/widgets").await,
        StatusCode::FORBIDDEN,
        "tenant_required",
    )
    .await;

    let created = create(&owner, "bare", None, "barepass", &[]).await;
    assert_eq!(created["roles"], json!([]));
    let client = server.login("bare", "barepass").await;
    assert_eq!(
        expect_json(client.get(FRONT_ME).await, StatusCode::OK).await["roles"],
        json!([])
    );
}

/// 重复的角色 id 去重(响应与落库一致,不回显两份)。
#[tokio::test]
async fn create_dedups_repeated_role_ids() {
    let (_server, owner) = start().await;
    let ids = role_ids(&owner, &["platform_admin", "platform_admin"]).await;
    let created = expect_json(
        owner.post_json(
            USERS,
            &json!({ "username": "dup-roles", "email": null, "password": "secret1", "roles": ids }),
        )
        .await,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(sorted_roles(&created), vec!["platform_admin"], "{created}");
    let id = created["id"].as_str().unwrap();
    let got = expect_json(owner.get(&user_url(id)).await, StatusCode::OK).await;
    assert_eq!(sorted_roles(&got), vec!["platform_admin"], "{got}");
}

/// 建号错误分支:重名 / 重邮箱 409;未知角色 id、空用户名、超长用户名、非法邮箱、短密码 422;
/// 缺字段 / 非法 JSON 400 —— 全是统一错误体,且失败不留半态(不会建出号)。
#[tokio::test]
async fn create_user_error_cases() {
    let (server, owner) = start().await;
    let body = |username: &str, email: Value, password: &str, roles: Value| json!({ "username": username, "email": email, "password": password, "roles": roles });
    // 409:与 seed 账号撞名;与 seed superadmin 撞邮箱
    expect_error(
        owner
            .post_json(USERS, &body(USER, Value::Null, "secret1", json!([])))
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    expect_error(
        owner
            .post_json(
                USERS,
                &body("fresh", json!("superadmin@local"), "secret1", json!([])),
            )
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;

    // 422
    let long_name = "x".repeat(101);
    let cases = [
        body("ghost", Value::Null, "secret1", json!([NIL])),
        body("", Value::Null, "secret1", json!([])),
        body(&long_name, Value::Null, "secret1", json!([])),
        body("bad-mail", json!("not-an-email"), "secret1", json!([])),
        body("shortpw", Value::Null, "ab", json!([])),
    ];
    for case in &cases {
        expect_error(
            owner.post_json(USERS, case).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
    // 未知角色 id 夹在合法 id 中间也整单拒(原子)
    let mut mixed = role_ids(&owner, &[]).await;
    mixed.push(NIL.to_owned());
    expect_error(
        owner
            .post_json(USERS, &body("half", Value::Null, "secret1", json!(mixed)))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
    )
    .await;

    // 400:缺 roles 字段、roles 里不是 uuid、非法 JSON
    expect_error(
        owner
            .post_json(
                USERS,
                &json!({ "username": "noroles", "email": null, "password": "secret1" }),
            )
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
    expect_error(
        owner
            .post_json(
                USERS,
                &body("badid", Value::Null, "secret1", json!(["admin"])),
            )
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
    let response = owner
        .request(Method::POST, USERS)
        .header("content-type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    expect_error(response, StatusCode::BAD_REQUEST, "bad_request").await;

    // 以上全部失败 → 只剩 seed 的 4 个号(列表里看得到 3 个:系统所有者隐藏);失败的用户名也登不进
    let page = list(&owner, "").await;
    assert_eq!(
        page["page_info"]["total"], 3,
        "失败的建号不应留下数据: {page}"
    );
    for name in ["ghost", "half", "shortpw", "fresh"] {
        assert_eq!(
            front_login_status(&server, name, "secret1").await,
            StatusCode::UNAUTHORIZED,
            "{name} 不应被建出来"
        );
    }
}

// ───────────────────────────── 4. 列表 ─────────────────────────────

/// 默认:offset 第 1 页、size 20、带 total;seed 的 4 个号里列出 3 个(系统所有者隐藏,连它自己看也一样);
/// 按 created_at 倒序(新的在前);富化 display_name(seed 给 superadmin / admin 建了初始资料,user 没有 → null)。
#[tokio::test]
async fn list_default_offset_desc_and_enriched() {
    let (_server, owner) = start().await;
    let page = list(&owner, "").await;
    assert_eq!(page["page_info"]["mode"], "offset");
    assert_eq!(page["page_info"]["page"], 1);
    assert_eq!(page["page_info"]["size"], 20);
    assert_eq!(page["page_info"]["total"], 3);
    assert_eq!(page["page_info"]["total_pages"], 1);
    let names: HashSet<String> = usernames(&page).into_iter().collect();
    let expected: HashSet<String> = [SUPERADMIN, ADMIN, USER]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(names, expected);
    let row = |name: &str| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["username"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(row(SUPERADMIN)["display_name"], "Super Admin");
    assert_eq!(row(SUPERADMIN)["email"], "superadmin@local");
    assert_eq!(row(SUPERADMIN)["roles"], json!(["superadmin"]));
    assert_eq!(row(ADMIN)["display_name"], "Admin");
    assert_eq!(row(USER)["display_name"], Value::Null);
    assert_eq!(row(USER)["email"], Value::Null);

    // 新建的号排最前(默认 created_at desc);order=asc 时排最后
    create_id(&owner, "newest", &[]).await;
    assert_eq!(usernames(&list(&owner, "").await)[0], "newest");
    let ascending = usernames(&list(&owner, "order=asc").await);
    assert_eq!(ascending.last().unwrap(), "newest");
}

/// username 过滤:子串 + 大小写不敏感;无命中 → 空页 total 0。
/// 多租户:`GET /users` 是**平台账号列表** —— 不论后台会话在哪个租户,都列全部账号:平台管理员新建、
/// 不属于任何租户的账号也在里面;角色列是平台角色(租户角色不出现)。租户成员列表是另外的接口。
#[tokio::test]
async fn list_is_platform_account_list_including_accounts_in_no_tenant() {
    let (_server, owner) = start().await;
    let lonely = create_id(&owner, "lonely_acct", &[]).await;

    let page = list(&owner, "size=100").await;
    let names = usernames(&page);
    for expected in ["lonely_acct", SUPERADMIN, ADMIN, USER] {
        assert!(
            names.iter().any(|n| n == expected),
            "{expected} 应在平台账号列表里(不属于任何租户的账号也在): {names:?}"
        );
    }
    let item = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == lonely.as_str())
        .expect("新账号在列表里");
    assert_eq!(item["roles"], json!([]), "不属于任何租户、没有平台角色");
    assert!(
        !names.iter().any(|n| n == OWNER),
        "系统所有者是隐藏账号,不在平台账号列表里: {names:?}"
    );
    // seed 的 admin / user 是租户角色:平台账号列表的角色列不显示它们。
    let admin = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["username"] == ADMIN)
        .unwrap();
    assert_eq!(
        admin["roles"],
        json!([]),
        "租户角色不进平台账号列表的角色列"
    );
}

#[tokio::test]
async fn list_filter_username_substring_case_insensitive() {
    let (_server, owner) = start().await;
    for name in ["alice", "bob", "carol"] {
        create_id(&owner, name, &[]).await;
    }
    let page = list(&owner, "username=A&sort_by=username&order=asc").await;
    assert_eq!(
        usernames(&page),
        vec!["admin", "alice", "carol", "superadmin"]
    );
    assert_eq!(page["page_info"]["total"], 4);
    let page = list(&owner, "username=ADMIN&sort_by=username&order=asc").await;
    assert_eq!(usernames(&page), vec!["admin", "superadmin"]);
    let page = list(&owner, "username=zzz").await;
    assert!(usernames(&page).is_empty(), "{page}");
    assert_eq!(page["page_info"]["total"], 0);
}

/// 角色过滤:正选 role(重复 key = 任一)/ 反选 role_not / 二者组合 / 与 username 组合。
#[tokio::test]
async fn list_filter_roles_any_none_and_combined() {
    let (_server, owner) = start().await;
    // 账号管理只授平台角色(经接口能授的是 platform_admin,以及所有者能授的 superadmin;owner 只由 seed 声明);
    // seed 的 admin / user 只在默认租户里有租户角色,user_roles 里没有 → 按角色过滤时算「无角色」。
    create_id(&owner, "alice", &["platform_admin"]).await;
    create_id(&owner, "bob", &["platform_admin"]).await;
    create_id(&owner, "nobody", &[]).await;
    let sorted = |filter: &str| format!("{filter}&sort_by=username&order=asc");

    assert_eq!(
        usernames(&list(&owner, &sorted("role=platform_admin")).await),
        vec!["alice", "bob"]
    );
    assert_eq!(
        usernames(&list(&owner, &sorted("role=platform_admin&role=superadmin")).await),
        vec!["alice", "bob", "superadmin"],
        "重复 key = 任一"
    );
    assert_eq!(
        usernames(
            &list(
                &owner,
                &sorted("role_not=platform_admin&role_not=superadmin&role_not=owner")
            )
            .await
        ),
        vec!["admin", "nobody", "user"]
    );
    assert_eq!(
        usernames(&list(&owner, &sorted("role=platform_admin&username=o")).await),
        vec!["bob"]
    );
    let page = list(&owner, "role=platform_admin").await;
    assert_eq!(page["page_info"]["total"], 2);

    // 不在闭集的角色名 → 400(query 反序列化失败,统一错误体)
    expect_error(
        owner.get(&format!("{USERS}?role=editor")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

/// 创建时间区间过滤(RFC3339,闭区间)。
#[tokio::test]
async fn list_filter_created_range() {
    let (_server, owner) = start().await;
    // seed 的 4 个号里看得到 3 个(系统所有者隐藏)
    let page = list(&owner, "created_from=2000-01-01T00:00:00Z").await;
    assert_eq!(page["page_info"]["total"], 3);
    let page = list(&owner, "created_from=2999-01-01T00:00:00Z").await;
    assert_eq!(page["page_info"]["total"], 0);
    let page = list(&owner, "created_to=2000-01-01T00:00:00Z").await;
    assert_eq!(page["page_info"]["total"], 0);
    let page = list(
        &owner,
        "created_from=2000-01-01T00:00:00Z&created_to=2999-01-01T00:00:00Z",
    )
    .await;
    assert_eq!(page["page_info"]["total"], 3);

    // 用某个号自己的 created_at 当两端 → 恰好命中它(闭区间)
    let created = create(&owner, "pinpoint", None, "secret1", &[]).await;
    let at = created["created_at"].as_str().unwrap().replace('+', "%2B");
    let page = list(&owner, &format!("created_from={at}&created_to={at}")).await;
    assert_eq!(usernames(&page), vec!["pinpoint"], "{page}");

    // 非法时间 → 400
    expect_error(
        owner.get(&format!("{USERS}?created_from=yesterday")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

/// 排序:username asc/desc、email asc(null 排在有值之后)、created_at;未知排序字段 → 400。
#[tokio::test]
async fn list_sort_by_username_email_created_at() {
    let (_server, owner) = start().await;
    create(&owner, "zed", Some("a@x.test"), "secret1", &[]).await;
    create(&owner, "amy", Some("z@x.test"), "secret1", &[]).await;

    assert_eq!(
        usernames(&list(&owner, "sort_by=username&order=asc").await),
        vec!["admin", "amy", "superadmin", "user", "zed"]
    );
    assert_eq!(
        usernames(&list(&owner, "sort_by=username&order=desc").await),
        vec!["zed", "user", "superadmin", "amy", "admin"]
    );

    let page = list(&owner, "sort_by=email&order=asc").await;
    let emails: Vec<Value> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["email"].clone())
        .collect();
    assert_eq!(
        emails[..3],
        [
            json!("a@x.test"),
            json!("superadmin@local"),
            json!("z@x.test")
        ],
        "{page}"
    );
    assert!(
        emails[3..].iter().all(Value::is_null),
        "无邮箱的排后: {page}"
    );
    let page = list(&owner, "sort_by=email&order=desc").await;
    assert_eq!(page["items"][0]["email"], "z@x.test", "{page}");

    // created_at 显式 asc:最早的是 seed 账号,最后建的 amy 在末尾
    let ascending = usernames(&list(&owner, "sort_by=created_at&order=asc").await);
    assert_eq!(ascending.last().unwrap(), "amy");
    assert_eq!(ascending[3], "zed");

    expect_error(
        owner.get(&format!("{USERS}?sort_by=password")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
    expect_error(
        owner.get(&format!("{USERS}?order=sideways")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

/// offset 分页:page/size/total/total_pages;越界页空;with_total=false 不算 total;size 越界 clamp。
#[tokio::test]
async fn list_offset_pagination() {
    let (_server, owner) = start().await;
    for name in ["u1", "u2", "u3"] {
        create_id(&owner, name, &[]).await;
    }
    // 列得出的共 6 个号(系统所有者隐藏),按 username 升序:admin, superadmin, u1, u2, u3, user
    let query = "sort_by=username&order=asc&size=2";
    let first_page = list(&owner, &format!("{query}&page=1")).await;
    assert_eq!(usernames(&first_page), vec!["admin", "superadmin"]);
    assert_eq!(first_page["page_info"]["total"], 6);
    assert_eq!(first_page["page_info"]["total_pages"], 3);
    assert_eq!(first_page["page_info"]["size"], 2);
    let second_page = list(&owner, &format!("{query}&page=2")).await;
    assert_eq!(usernames(&second_page), vec!["u1", "u2"]);
    assert_eq!(second_page["page_info"]["page"], 2);
    let third_page = list(&owner, &format!("{query}&page=3")).await;
    assert_eq!(usernames(&third_page), vec!["u3", "user"]);
    let out_of_range_page = list(&owner, &format!("{query}&page=9")).await;
    assert!(
        usernames(&out_of_range_page).is_empty(),
        "{out_of_range_page}"
    );
    assert_eq!(out_of_range_page["page_info"]["total"], 6);

    let no_total = list(&owner, &format!("{query}&page=1&with_total=false")).await;
    assert_eq!(no_total["page_info"]["total"], Value::Null);
    assert_eq!(usernames(&no_total).len(), 2);

    // size clamp 到 [1,100];page=0 视为第 1 页
    let page = list(&owner, "size=0").await;
    assert_eq!(page["page_info"]["size"], 1);
    assert_eq!(usernames(&page).len(), 1);
    let page = list(&owner, "size=1000").await;
    assert_eq!(page["page_info"]["size"], 100);
    let page = list(&owner, "page=0&size=2&sort_by=username&order=asc").await;
    assert_eq!(page["page_info"]["page"], 1);
    assert_eq!(usernames(&page), vec!["admin", "superadmin"]);

    // 类型不对 → 400
    expect_error(
        owner.get(&format!("{USERS}?page=abc")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

/// cursor 分页(默认排序):空 cursor = 首页;逐页走完覆盖全部、无重复、末页 has_more=false;可与过滤组合。
#[tokio::test]
async fn list_cursor_pagination_walks_all() {
    let (_server, owner) = start().await;
    // 列得出的 seed 号是 3 个(系统所有者隐藏),补一个普通号凑成 8 个
    create_id(&owner, "c0", &[]).await;
    for name in ["c1", "c2", "c3", "c4"] {
        create_id(&owner, name, &["platform_admin"]).await;
    }
    let mut seen: Vec<String> = Vec::new();
    let mut cursor = String::new();
    let mut pages = 0;
    loop {
        let page = list(&owner, &format!("cursor={cursor}&size=3")).await;
        assert_eq!(page["page_info"]["mode"], "cursor", "{page}");
        assert_eq!(page["page_info"]["limit"], 3);
        assert!(
            page["page_info"].get("total").is_none(),
            "cursor 模式不带 total: {page}"
        );
        seen.extend(usernames(&page));
        pages += 1;
        if page["page_info"]["has_more"] == true {
            cursor = page["page_info"]["next_cursor"]
                .as_str()
                .unwrap()
                .to_owned();
        } else {
            assert_eq!(page["page_info"]["next_cursor"], Value::Null);
            break;
        }
        assert!(pages < 10, "cursor 翻页不收敛");
    }
    assert_eq!(pages, 3, "8 个号每页 3 → 3 页");
    assert_eq!(seen.len(), 8);
    let unique: HashSet<_> = seen.iter().collect();
    assert_eq!(unique.len(), 8, "不应重复: {seen:?}");
    assert_eq!(seen[0], "c4", "默认 created_at desc:最新的在首页首位");

    // 与过滤组合:role=platform_admin 共 4 个(c1..c4),size=3 → 首页 3 条且 has_more
    let page = list(&owner, "cursor=&size=3&role=platform_admin").await;
    assert_eq!(usernames(&page).len(), 3);
    assert_eq!(page["page_info"]["has_more"], true);
    let next = page["page_info"]["next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let page = list(&owner, &format!("cursor={next}&size=3&role=platform_admin")).await;
    assert_eq!(usernames(&page).len(), 1);
    assert_eq!(page["page_info"]["has_more"], false);
}

/// RFC 3339 时间串 → 时刻(响应里的 `created_at` / `updated_at`)。
fn instant(value: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(
        value
            .as_str()
            .unwrap_or_else(|| panic!("不是时间串: {value}")),
        &Rfc3339,
    )
    .unwrap()
}

/// 按账号更新时间排(内存模式没接 search = idm 直查,只能 offset):新建时 `updated_at` = `created_at`;
/// 改信息刷新它、改角色不刷新;改过的账号倒序排最前、正序排最后,正序 = 倒序反过来;
/// cursor + `sort_by=updated_at` 没接投影 → 422;账号列表没有 `added_at` 这个排序 → 400。
#[tokio::test]
async fn list_sort_by_updated_at() {
    let (_server, owner) = start().await;
    let amy = create_id(&owner, "amy", &[]).await;
    let zed = create_id(&owner, "zed", &[]).await;
    let created = expect_json(owner.get(&user_url(&amy)).await, StatusCode::OK).await;
    assert_eq!(
        instant(&created["updated_at"]),
        instant(&created["created_at"]),
        "新建时更新时间 = 创建时间: {created}"
    );

    sleep(StdDuration::from_millis(5)).await;
    let renamed = expect_json(
        owner
            .put_json(
                &user_url(&amy),
                &json!({ "username": "amy2", "email": null }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert!(
        instant(&renamed["updated_at"]) > instant(&created["updated_at"]),
        "改信息刷新更新时间: {renamed}"
    );

    // 改平台角色不算账号更新
    let before = expect_json(owner.get(&user_url(&zed)).await, StatusCode::OK).await;
    let ids = role_ids(&owner, &["platform_admin"]).await;
    expect(
        owner
            .put_json(
                &format!("{}/roles", user_url(&zed)),
                &json!({ "roles": ids }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let after = expect_json(owner.get(&user_url(&zed)).await, StatusCode::OK).await;
    assert_eq!(
        after["updated_at"], before["updated_at"],
        "改角色不刷新更新时间"
    );

    let descending = usernames(&list(&owner, "sort_by=updated_at&order=desc").await);
    assert_eq!(descending[0], "amy2", "{descending:?}");
    let page = list(&owner, "sort_by=updated_at&order=desc").await;
    assert!(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["updated_at"].is_string()),
        "列表项带 updated_at: {page}"
    );
    let mut ascending = usernames(&list(&owner, "sort_by=updated_at&order=asc").await);
    assert_eq!(ascending.last().map(String::as_str), Some("amy2"));
    ascending.reverse();
    assert_eq!(ascending, descending, "正序 = 倒序反过来");

    expect_error(
        owner
            .get(&format!("{USERS}?cursor=&sort_by=updated_at"))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
    )
    .await;
    expect_error(
        owner.get(&format!("{USERS}?sort_by=added_at")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

/// 接了 search 投影(账号目录):按账号更新时间 offset 两个方向(有值部分互为反序,还没回填的老行两个方向都排最后、
/// `updated_at` 为 null),cursor 逐页走完 = offset 同序;默认排序发出的 cursor(只有 id)拿来翻它 → 400。
#[tokio::test]
async fn list_sort_by_updated_at_over_projection() {
    let (server, index) = TestServer::start_with_search_index().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let base = OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
    // (用户名, 更新时间):b / c 同一时刻(id 兜底),e 还没回填。
    let accounts = [
        ("acct-a", Some(base + TimeDuration::days(2))),
        ("acct-b", Some(base + TimeDuration::hours(1))),
        ("acct-c", Some(base + TimeDuration::hours(1))),
        ("acct-d", Some(base)),
        ("acct-e", None),
    ];
    for (username, updated_at) in accounts {
        let id = Uuid::now_v7();
        index
            .apply_user_created(
                AccountCreated {
                    user_id: id,
                    username,
                    email: None,
                    email_verified: false,
                    roles: &[],
                    created_at: base - TimeDuration::days(30),
                },
                1,
            )
            .await
            .unwrap();
        match updated_at {
            Some(updated_at) => index
                .apply_user_updated(
                    AccountUpdated {
                        user_id: id,
                        username,
                        email: None,
                        email_verified: false,
                        updated_at,
                    },
                    2,
                )
                .await
                .unwrap(),
            // 迁移 0005 之前投影的老行:账号更新时间是空的(rebuild_search 回填前)。
            None => {
                let mut row = index.get_account(id).await.unwrap().unwrap();
                row.account_updated_at = None;
                index.rebuild_account(row).await.unwrap();
            }
        }
    }
    // b / c 同值:按 id 兜底(倒序 id 大的在前;c 的 v7 id 更大)。
    let descending = usernames(&list(&owner, "sort_by=updated_at&order=desc").await);
    assert_eq!(
        descending,
        vec!["acct-a", "acct-c", "acct-b", "acct-d", "acct-e"]
    );
    let ascending = usernames(&list(&owner, "sort_by=updated_at&order=asc").await);
    assert_eq!(
        ascending,
        vec!["acct-d", "acct-b", "acct-c", "acct-a", "acct-e"]
    );
    let page = list(&owner, "sort_by=updated_at&order=asc").await;
    assert_eq!(
        instant(&page["items"][0]["updated_at"]),
        base,
        "带出账号更新时间: {page}"
    );
    assert_eq!(page["items"][4]["updated_at"], Value::Null, "{page}");

    for (order, offset) in [("desc", &descending), ("asc", &ascending)] {
        let mut walked = Vec::new();
        let mut cursor = String::new();
        for _ in 0..10 {
            let page = list(
                &owner,
                &format!("cursor={cursor}&size=2&sort_by=updated_at&order={order}"),
            )
            .await;
            assert_eq!(page["page_info"]["mode"], "cursor", "{page}");
            walked.extend(usernames(&page));
            match page["page_info"]["next_cursor"].as_str() {
                Some(next) => cursor = next.to_owned(),
                None => break,
            }
        }
        assert_eq!(&walked, offset, "cursor 逐页走完 = offset 同序({order})");
    }

    let default_page = list(&owner, "cursor=&size=2").await;
    let id_only = default_page["page_info"]["next_cursor"]
        .as_str()
        .expect("默认排序还有下一页")
        .to_owned();
    expect_error(
        owner
            .get(&format!("{USERS}?cursor={id_only}&sort_by=updated_at"))
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

/// 分页参数冲突 / 非法:cursor + 非默认排序 → 422;page + cursor → 422;坏 cursor → 400。
#[tokio::test]
async fn list_pagination_param_errors() {
    let (_server, owner) = start().await;
    for query in [
        "cursor=&sort_by=username",
        "cursor=&order=asc",
        "cursor=&sort_by=created_at&order=asc",
        "page=1&cursor=",
        "page=1&cursor=xxx",
    ] {
        expect_error(
            owner.get(&format!("{USERS}?{query}")).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
    // 显式写出默认排序(created_at desc)可以配 cursor
    let page = list(&owner, "cursor=&sort_by=created_at&order=desc").await;
    assert_eq!(page["page_info"]["mode"], "cursor");

    expect_error(
        owner.get(&format!("{USERS}?cursor=!!!bad")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

/// 内存模式无 search 投影后端:q(非空白)/ sort_by=display_name → 422;纯空白 q 视为未搜索 → 200。
#[tokio::test]
async fn list_without_search_backend_rejects_q_and_display_name_sort() {
    let (_server, owner) = start().await;
    for query in ["q=admin", "sort_by=display_name", "q=a&sort_by=username"] {
        expect_error(
            owner.get(&format!("{USERS}?{query}")).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
    // seed 的 4 个号里看得到 3 个(系统所有者隐藏)
    let page = list(&owner, "q=%20%20").await;
    assert_eq!(page["page_info"]["total"], 3);
    let page = list(&owner, "q=").await;
    assert_eq!(page["page_info"]["total"], 3);
}

// ───────────────────────────── 5. 详情 ─────────────────────────────

/// 详情:200 带富化;不存在 404;路径不是 uuid → 400。
#[tokio::test]
async fn get_user_found_missing_and_bad_id() {
    let (_server, owner) = start().await;
    let id = find_id(&owner, SUPERADMIN).await;
    let user = expect_json(owner.get(&user_url(&id)).await, StatusCode::OK).await;
    assert_eq!(user["id"], id.as_str());
    assert_eq!(user["username"], SUPERADMIN);
    assert_eq!(user["email"], "superadmin@local");
    assert_eq!(user["roles"], json!(["superadmin"]));
    assert_eq!(user["display_name"], "Super Admin");
    assert!(user["created_at"].is_string());

    expect_error(
        owner.get(&user_url(&Uuid::now_v7().to_string())).await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    expect_error(
        owner.get(&user_url("not-a-uuid")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

// ───────────────────────────── 6. 改身份 ─────────────────────────────

/// PUT 全量:改名 + 邮箱 → 200 且持久;email=null 清空;改名后新名能登、旧名不能(会话凭据跟着变)。
#[tokio::test]
async fn update_user_full_replace_and_relogin_by_new_name() {
    let (server, owner) = start().await;
    let id = create_id(&owner, "gina", &["platform_admin"]).await;
    let url = user_url(&id);
    let updated = expect_json(
        owner
            .put_json(&url, &json!({ "username": "gina2", "email": "g@x.test" }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(updated["id"], id.as_str());
    assert_eq!(updated["username"], "gina2");
    assert_eq!(updated["email"], "g@x.test");
    assert_eq!(updated["email_verified"], false);
    assert_eq!(
        updated["roles"],
        json!(["platform_admin"]),
        "改身份不动角色"
    );
    let got = expect_json(owner.get(&url).await, StatusCode::OK).await;
    assert_eq!(got["username"], "gina2");
    assert_eq!(got["email"], "g@x.test");

    server.login("gina2", "password123").await;
    server.login("g@x.test", "password123").await;
    assert_eq!(
        front_login_status(&server, "gina", "password123").await,
        StatusCode::UNAUTHORIZED
    );

    // email=null 清空;同名同邮箱(自己的)不算冲突
    let updated = expect_json(
        owner
            .put_json(&url, &json!({ "username": "gina2", "email": null }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(updated["email"], Value::Null);
    expect(
        owner
            .put_json(&url, &json!({ "username": "gina2", "email": null }))
            .await,
        StatusCode::OK,
    )
    .await;
}

/// 改身份错误分支:撞名 / 撞邮箱 409;空名 / 非法邮箱 422;缺字段 400;不存在 404;坏 id 400。
#[tokio::test]
async fn update_user_error_cases() {
    let (_server, owner) = start().await;
    let id = create_id(&owner, "hank", &[]).await;
    let url = user_url(&id);
    expect_error(
        owner
            .put_json(&url, &json!({ "username": ADMIN, "email": null }))
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    expect_error(
        owner
            .put_json(
                &url,
                &json!({ "username": "hank", "email": "superadmin@local" }),
            )
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    for body in [
        json!({ "username": "", "email": null }),
        json!({ "username": "x".repeat(101), "email": null }),
        json!({ "username": "hank", "email": "nope" }),
    ] {
        expect_error(
            owner.put_json(&url, &body).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
    expect_error(
        owner.put_json(&url, &json!({ "email": null })).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
    expect_error(
        owner
            .put_json(
                &user_url(&Uuid::now_v7().to_string()),
                &json!({ "username": "ghost", "email": null }),
            )
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    expect_error(
        owner
            .put_json(&user_url("123"), &json!({ "username": "x", "email": null }))
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
    // 全部失败 → 原样
    let got = expect_json(owner.get(&url).await, StatusCode::OK).await;
    assert_eq!(got["username"], "hank");
    assert_eq!(got["email"], Value::Null);
}

// ───────────────────────────── 7. 删号 ─────────────────────────────

/// 软删 → 204 空 body;之后详情 404、再删 404、列表里没了、登录 401、旧会话 refresh 401;
/// 用户名释放(可再建同名号)。
#[tokio::test]
async fn delete_user_soft_deletes_and_kills_login() {
    let (server, owner) = start().await;
    let id = create_id(&owner, "doomed", &[]).await;
    let session = server.login("doomed", "password123").await;
    expect(session.post_empty(REFRESH).await, StatusCode::OK).await;

    let body = expect(owner.delete(&user_url(&id)).await, StatusCode::NO_CONTENT).await;
    assert!(body.is_empty(), "204 不应有 body: {body}");

    expect_error(
        owner.get(&user_url(&id)).await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    expect_error(
        owner.delete(&user_url(&id)).await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    let page = list(&owner, "").await;
    assert!(!usernames(&page).contains(&"doomed".to_owned()), "{page}");
    assert_eq!(
        page["page_info"]["total"], 3,
        "seed 的 4 个号减去隐藏的系统所有者"
    );

    assert_eq!(
        front_login_status(&server, "doomed", "password123").await,
        StatusCode::UNAUTHORIZED
    );
    expect(session.post_empty(REFRESH).await, StatusCode::UNAUTHORIZED).await;

    // 已删号的其它写操作也是 404
    expect_error(
        owner
            .put_json(
                &user_url(&id),
                &json!({ "username": "zombie", "email": null }),
            )
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    expect_error(
        owner
            .put_json(&format!("{}/roles", user_url(&id)), &json!({ "roles": [] }))
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    expect_error(
        owner
            .post_json(
                &format!("{}/password", user_url(&id)),
                &json!({ "new_password": "revive1" }),
            )
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;

    // 用户名释放:再建同名号是个新 id
    let again = create_id(&owner, "doomed", &[]).await;
    assert_ne!(again, id);
}

/// 删号错误分支:不存在 404;坏 id 400;**删自己** 409(自锁)。
#[tokio::test]
async fn delete_user_missing_bad_id_and_self_is_409() {
    let (server, owner) = start().await;
    expect_error(
        owner.delete(&user_url(&Uuid::now_v7().to_string())).await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    expect_error(
        owner.delete(&user_url("nope")).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;

    // 删自己 → 409(自锁,先于防接管闸):用超管(系统所有者按 id 对后台不存在,见 hidden_owner_* 测试)
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;
    let me = find_id(&owner, SUPERADMIN).await;
    expect_error(
        superadmin.delete(&user_url(&me)).await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    // 自己还在、还能登
    expect(owner.get(&user_url(&me)).await, StatusCode::OK).await;
    server.login_admin(SUPERADMIN, PASSWORD).await;
}

// ───────────────────────────── 8. 设角色 ─────────────────────────────

/// 全量替换角色:设 [platform_admin] → 200;再设 [] 清空;改动反映在后续登录(能否进后台)。
#[tokio::test]
async fn set_roles_full_replace_affects_next_login() {
    let (server, owner) = start().await;
    let id = create_id(&owner, "promo", &[]).await;
    let url = format!("{}/roles", user_url(&id));
    // 还没平台角色(也不在任何租户里)→ 后台登录 403
    expect(
        server
            .anonymous()
            .post_json(
                ADMIN_LOGIN,
                &json!({ "identifier": "promo", "password": "password123" }),
            )
            .await,
        StatusCode::FORBIDDEN,
    )
    .await;

    let ids = role_ids(&owner, &["platform_admin"]).await;
    let updated = expect_json(
        owner.put_json(&url, &json!({ "roles": ids })).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(updated["id"], id.as_str());
    assert_eq!(sorted_roles(&updated), vec!["platform_admin"]);
    let got = expect_json(owner.get(&user_url(&id)).await, StatusCode::OK).await;
    assert_eq!(sorted_roles(&got), vec!["platform_admin"]);
    server.login_admin("promo", "password123").await;
    assert!(usernames(&list(&owner, "role=platform_admin").await).contains(&"promo".to_owned()));

    // 全量替换(不是追加):清空
    let updated = expect_json(
        owner.put_json(&url, &json!({ "roles": [] })).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(updated["roles"], json!([]));
    expect(
        server
            .anonymous()
            .post_json(
                ADMIN_LOGIN,
                &json!({ "identifier": "promo", "password": "password123" }),
            )
            .await,
        StatusCode::FORBIDDEN,
    )
    .await;
    // 列表的角色过滤也跟着变
    assert!(!usernames(&list(&owner, "role=platform_admin").await).contains(&"promo".to_owned()));
}

/// 设角色错误分支:未知角色 id 422(原子,不留半态);不存在 404;坏 body 400。
#[tokio::test]
async fn set_roles_error_cases() {
    let (_server, owner) = start().await;
    let id = create_id(&owner, "roleuser", &["platform_admin"]).await;
    let url = format!("{}/roles", user_url(&id));
    let mut ids = role_ids(&owner, &["platform_admin"]).await;
    ids.push(NIL.to_owned());
    expect_error(
        owner.put_json(&url, &json!({ "roles": ids })).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
    )
    .await;
    let got = expect_json(owner.get(&user_url(&id)).await, StatusCode::OK).await;
    assert_eq!(got["roles"], json!(["platform_admin"]), "失败不应留半态");

    expect_error(
        owner
            .put_json(
                &format!("{}/roles", user_url(&Uuid::now_v7().to_string())),
                &json!({ "roles": [] }),
            )
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    expect_error(
        owner.put_json(&url, &json!({ "roles": "admin" })).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
    expect_error(
        owner.put_json(&url, &json!({})).await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

// ───────────────────────────── 9. 重置密码 ─────────────────────────────

/// 重置密码 → 204;旧密码登不进、新密码能登;**既有会话被撤**(refresh 401)。
#[tokio::test]
async fn reset_password_switches_password_and_revokes_sessions() {
    let (server, owner) = start().await;
    let user_id = find_id(&owner, USER).await;
    let old_session = server.login(USER, PASSWORD).await;
    expect(old_session.post_empty(REFRESH).await, StatusCode::OK).await;

    let body = expect(
        owner
            .post_json(
                &format!("{}/password", user_url(&user_id)),
                &json!({ "new_password": "brand-new-1" }),
            )
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    assert!(body.is_empty(), "204 不应有 body: {body}");

    assert_eq!(
        front_login_status(&server, USER, PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    let fresh = server.login(USER, "brand-new-1").await;
    assert_eq!(
        expect_json(fresh.get(FRONT_ME).await, StatusCode::OK).await["username"],
        USER
    );
    expect_error(
        old_session.post_empty(REFRESH).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    )
    .await;
    // 新会话不受影响
    expect(fresh.post_empty(REFRESH).await, StatusCode::OK).await;
}

/// **系统所有者是隐藏账号**:列表、按 username 过滤、`role=owner` 筛选都看不到它(`role=owner` 单独筛 → 空页,
/// total 0;和别的角色一起筛 → 只按别的角色筛);按 id 的详情 / 改 / 删 / 设角色 / 重置密码 → 404 —— 对任何调用者都一样,
/// 包括它自己(在任何写之前判定:被拒后账号原样)。它自己照常登录、读写 `/me`、走 `/me` 改密码;角色目录不列 owner。
#[tokio::test]
async fn hidden_owner_is_invisible_and_404_by_id_even_for_itself() {
    let (server, owner) = start().await;
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;
    let me = expect_json(owner.get(FRONT_ME).await, StatusCode::OK).await;
    assert_eq!(me["username"], OWNER);
    assert!(
        me["roles"].as_array().unwrap().contains(&json!("owner")),
        "/me 照常带 owner(前端靠它判断能否进后台): {me}"
    );
    let owner_id = me["id"].as_str().unwrap().to_owned();

    for client in [&owner, &superadmin] {
        for query in [
            "size=100",
            "username=owner",
            "role=owner",
            "q=",
            "sort_by=email",
        ] {
            let page = list(client, query).await;
            assert!(
                !usernames(&page).contains(&OWNER.to_owned()),
                "{query}: 不应看到系统所有者: {page}"
            );
        }
        let only_owner = list(client, "role=owner").await;
        assert_eq!(only_owner["page_info"]["total"], 0, "{only_owner}");
        let cursor_page = list(client, "role=owner&cursor=").await;
        assert_eq!(cursor_page["page_info"]["has_more"], false, "{cursor_page}");
        assert!(usernames(&cursor_page).is_empty());
        let mixed = list(client, "role=owner&role=superadmin").await;
        assert_eq!(usernames(&mixed), vec![SUPERADMIN], "{mixed}");

        let url = user_url(&owner_id);
        expect_error(client.get(&url).await, StatusCode::NOT_FOUND, "not_found").await;
        expect_error(
            client
                .put_json(&url, &json!({ "username": "renamed", "email": null }))
                .await,
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await;
        expect_error(
            client.delete(&url).await,
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await;
        expect_error(
            client
                .put_json(&format!("{url}/roles"), &json!({ "roles": [] }))
                .await,
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await;
        expect_error(
            client
                .post_json(
                    &format!("{url}/password"),
                    &json!({ "new_password": "taken-over" }),
                )
                .await,
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await;
        let catalog = expect_json(client.get(ROLES).await, StatusCode::OK).await;
        assert!(
            catalog["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|role| role["name"] != "owner"),
            "角色目录不列 owner: {catalog}"
        );
    }

    // 一个写都没发生:账号原样、密码没变、还是所有者
    assert_eq!(
        front_login_status(&server, "taken-over", PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    let again = server.login_admin(OWNER, PASSWORD).await;
    let me = expect_json(again.get(FRONT_ME).await, StatusCode::OK).await;
    assert_eq!(me["username"], OWNER);
    assert!(me["roles"].as_array().unwrap().contains(&json!("owner")));
    // 自己的密码走 /me
    expect(
        again
            .post_json(
                &format!("{FRONT_ME}/password"),
                &json!({ "current_password": PASSWORD, "new_password": "rotated-1" }),
            )
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    server.login_admin(OWNER, "rotated-1").await;
}

/// 重置密码错误分支:短密码 422(且旧密码仍有效);不存在 404;缺字段 400;坏 id 400。
#[tokio::test]
async fn reset_password_error_cases() {
    let (server, owner) = start().await;
    let user_id = find_id(&owner, USER).await;
    let url = format!("{}/password", user_url(&user_id));
    expect_error(
        owner
            .post_json(&url, &json!({ "new_password": "ab" }))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
    )
    .await;
    server.login(USER, PASSWORD).await; // 没改成

    expect_error(
        owner
            .post_json(
                &format!("{}/password", user_url(&Uuid::now_v7().to_string())),
                &json!({ "new_password": "secret1" }),
            )
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    expect_error(
        owner
            .post_json(&url, &json!({ "password": "secret1" }))
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
    expect_error(
        owner
            .post_json(
                &format!("{}/password", user_url("zzz")),
                &json!({ "new_password": "secret1" }),
            )
            .await,
        StatusCode::BAD_REQUEST,
        "bad_request",
    )
    .await;
}

// ───────────────────────────── 10. 提权闸(防越权) ─────────────────────────────

/// 带「中间管理员」的策略:`useradmin` 有 users:admin + admin:login 但非满权。
/// user 角色不带权限 → 中间管理员够得着它(打「同级/更低权目标」照常放行)。
fn escalation_policy() -> Policy {
    Policy::new([
        ("superadmin".to_owned(), Permission::ALL.to_vec()),
        ("admin".to_owned(), vec![Permission::AdminLogin]),
        ("user".to_owned(), vec![]),
        (
            "useradmin".to_owned(),
            vec![Permission::AdminLogin, Permission::UsersAdmin],
        ),
    ])
}

/// 中间管理员策略下起好的服务和两个会话。
struct EscalationSetup {
    server: TestServer,
    superadmin: Client,
    /// 中间管理员(`useradmin`)会话。
    user_admin: Client,
}

/// 起服务(中间管理员策略)并登好 superadmin 与中间管理员会话。
async fn start_escalation() -> EscalationSetup {
    let server = TestServer::start_with(|state| state.policy = Arc::new(escalation_policy())).await;
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;
    let user_admin = server.bearer(&mint(
        Uuid::now_v7(),
        "useradmin",
        &["useradmin"],
        Some(DEFAULT_TENANT),
        &["useradmin"],
        vec![],
    ));
    EscalationSetup {
        server,
        superadmin,
        user_admin,
    }
}

/// 中间管理员能读(列表 / 详情 / 角色目录),但对 superadmin 的四个写操作全 403,
/// 且 superadmin 毫发无损(原密码能登、名字/角色不变、没被删)。
#[tokio::test]
async fn intermediate_admin_cannot_touch_superadmin() {
    let EscalationSetup {
        server,
        superadmin,
        user_admin,
    } = start_escalation().await;
    expect(user_admin.get(USERS).await, StatusCode::OK).await;
    expect(user_admin.get(ROLES).await, StatusCode::OK).await;
    let victim = find_id(&user_admin, SUPERADMIN).await;
    let url = user_url(&victim);
    expect(user_admin.get(&url).await, StatusCode::OK).await;

    expect_error(
        user_admin
            .post_json(
                &format!("{url}/password"),
                &json!({ "new_password": "pwned123" }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    expect_error(
        user_admin
            .put_json(&url, &json!({ "username": "hijacked", "email": null }))
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    expect_error(
        user_admin
            .put_json(&format!("{url}/roles"), &json!({ "roles": [] }))
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    expect_error(
        user_admin.delete(&url).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;

    let got = expect_json(superadmin.get(&url).await, StatusCode::OK).await;
    assert_eq!(got["username"], SUPERADMIN);
    assert_eq!(got["roles"], json!(["superadmin"]));
    server.login_admin(SUPERADMIN, PASSWORD).await;
}

/// 对同级/更低权目标,中间管理员四个写操作照常放行(闸别收成谁都改不了)。
#[tokio::test]
async fn intermediate_admin_can_manage_lower_users() {
    let EscalationSetup {
        server,
        superadmin,
        user_admin,
    } = start_escalation().await;
    let plain = create_id(&superadmin, "plain", &[]).await;
    let url = user_url(&plain);
    let updated = expect_json(
        user_admin
            .put_json(&url, &json!({ "username": "plain2", "email": null }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(updated["username"], "plain2");
    let updated = expect_json(
        user_admin
            .put_json(&format!("{url}/roles"), &json!({ "roles": [] }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert!(sorted_roles(&updated).is_empty(), "{updated}");
    expect(
        user_admin
            .post_json(
                &format!("{url}/password"),
                &json!({ "new_password": "reset-ok" }),
            )
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    server.login("plain2", "reset-ok").await;
    expect(user_admin.delete(&url).await, StatusCode::NO_CONTENT).await;
    expect(superadmin.get(&url).await, StatusCode::NOT_FOUND).await;
}

/// 授出去的角色也闸:中间管理员(无 platform:roles)不能建平台管理员号、不能把别人升成平台管理员(403,不落库);
/// 目录里也看不到可授的平台角色(id 取自 superadmin 的目录)。superadmin 授出后,中间管理员反过来动不了那个号。
#[tokio::test]
async fn intermediate_admin_cannot_grant_platform_admin() {
    let EscalationSetup {
        superadmin,
        user_admin,
        ..
    } = start_escalation().await;
    let catalog = expect_json(user_admin.get(ROLES).await, StatusCode::OK).await;
    assert_eq!(catalog["items"], json!([]), "无 platform:roles → 目录为空");
    let super_role = role_ids(&superadmin, &["platform_admin"]).await;
    expect_error(
        user_admin.post_json(
            USERS,
            &json!({ "username": "sneaky", "email": null, "password": "secret1", "roles": super_role }),
        )
        .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    assert!(
        !usernames(&list(&superadmin, "username=sneaky").await).contains(&"sneaky".to_owned()),
        "被拒的建号不应落库"
    );

    let plain = create_id(&user_admin, "plain", &[]).await;
    let with_super = super_role.clone();
    expect_error(
        user_admin
            .put_json(
                &format!("{}/roles", user_url(&plain)),
                &json!({ "roles": with_super }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    let got = expect_json(superadmin.get(&user_url(&plain)).await, StatusCode::OK).await;
    assert_eq!(got["roles"], json!([]), "被拒后角色不变");

    // superadmin(持 platform:roles)授平台管理员照常
    let updated = expect_json(
        superadmin
            .put_json(
                &format!("{}/roles", user_url(&plain)),
                &json!({ "roles": super_role }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(updated["roles"], json!(["platform_admin"]));
    // 现在 plain 是平台管理员了 → 中间管理员反过来动不了它
    expect_error(
        user_admin.delete(&user_url(&plain)).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
}

/// seed 策略下的提权闸(scope 收窄的超管令牌 = 非满权主体):授 / 动带权限的角色 → 403,
/// 不带权限的操作照常。验证闸看的是 role ∩ scope,而不只是 role。
#[tokio::test]
async fn scoped_superadmin_token_cannot_grant_or_touch_beyond_scope() {
    let (server, owner) = start().await;
    let narrow = server.bearer(&mint(
        Uuid::now_v7(),
        SUPERADMIN,
        &[SUPERADMIN],
        Some(DEFAULT_TENANT),
        &[ADMIN],
        vec![Permission::AdminLogin, Permission::UsersAdmin],
    ));
    // scope 只给了 admin:login + users:admin,没给 platform:roles / tenants:admin
    let super_role = role_ids(&owner, &["platform_admin"]).await;
    // 授平台管理员(要 platform:roles,且含 tenants:admin,都在 scope 外)→ 403
    expect_error(
        narrow
            .post_json(
                USERS,
                &json!({ "username": "scoped", "email": null, "password": "secret1", "roles": super_role }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    // 不授角色 → 201
    let created = expect_json(
        narrow
            .post_json(
                USERS,
                &json!({ "username": "scoped", "email": null, "password": "secret1", "roles": [] }),
            )
            .await,
        StatusCode::CREATED,
    )
    .await;
    let bare = created["id"].as_str().unwrap().to_owned();
    // 目标持平台角色(平台管理员,要 platform:roles,scope 外)→ 改密 403;无角色的号 → 204
    let boss = create_id(&owner, "boss", &["platform_admin"]).await;
    expect_error(
        narrow
            .post_json(
                &format!("{}/password", user_url(&boss)),
                &json!({ "new_password": "pwned123" }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    server.login("boss", "password123").await; // 没被改
    expect(
        narrow
            .post_json(
                &format!("{}/password", user_url(&bare)),
                &json!({ "new_password": "fine123" }),
            )
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
}

/// 账号管理只给平台管理员(`users:admin` 是平台级权限):租户管理员(默认租户 admin)能进后台,
/// 但账号的列 / 建 / 查 / 改 / 删 / 设平台角色 / 重置密码 / 角色目录一律 403 —— 账号是全局的,可能也属于别的租户。
#[tokio::test]
async fn tenant_admin_cannot_manage_accounts() {
    let (server, owner) = start().await;
    let target = create_id(&owner, "victim", &[]).await;
    let admin = server.login_admin(ADMIN, PASSWORD).await;
    let requests: Vec<(Method, String, Option<Value>)> = vec![
        (Method::GET, USERS.to_owned(), None),
        (
            Method::POST,
            USERS.to_owned(),
            Some(json!({ "username": "x", "password": "pwd123", "roles": [] })),
        ),
        (Method::GET, format!("{USERS}/{target}"), None),
        (
            Method::PUT,
            format!("{USERS}/{target}"),
            Some(json!({ "username": "victim2", "email": null })),
        ),
        (Method::DELETE, format!("{USERS}/{target}"), None),
        (
            Method::PUT,
            format!("{USERS}/{target}/roles"),
            Some(json!({ "roles": [] })),
        ),
        (
            Method::POST,
            format!("{USERS}/{target}/password"),
            Some(json!({ "new_password": "hijack1" })),
        ),
        (Method::GET, ROLES.to_owned(), None),
    ];
    for (method, path, body) in requests {
        let mut request = admin.request(method.clone(), &path);
        if let Some(payload) = &body {
            request = request.json(payload);
        }
        expect_error(
            request.send().await.unwrap(),
            StatusCode::FORBIDDEN,
            "forbidden",
        )
        .await;
    }
    // 账号原样:没被改名 / 删除 / 改密
    let user = expect_json(
        owner.get(&format!("{USERS}/{target}")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(user["username"], "victim");
    server.login("victim", "password123").await;
}

/// 接了 search 投影(账号目录):持 owner 平台角色的账号同样不出现(两条路口径一致):默认列表、`q` 搜它的名字、
/// `role=owner` 单独筛(空页,total 0)、`role=owner` 加别的角色筛(只按别的角色)、cursor 分页。
#[tokio::test]
async fn list_over_projection_hides_owner() {
    let (server, index) = TestServer::start_with_search_index().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let created_at = OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
    for (sequence, (username, roles)) in [
        ("boss-owner", vec!["owner".to_owned()]),
        ("boss-super", vec!["superadmin".to_owned()]),
        ("boss-plain", Vec::new()),
    ]
    .into_iter()
    .enumerate()
    {
        index
            .apply_user_created(
                AccountCreated {
                    user_id: Uuid::now_v7(),
                    username,
                    email: None,
                    email_verified: false,
                    roles: &roles,
                    created_at: created_at + TimeDuration::minutes(sequence as i64),
                },
                1,
            )
            .await
            .unwrap();
    }
    let page = list(&owner, "").await;
    assert_eq!(usernames(&page), vec!["boss-plain", "boss-super"]);
    assert_eq!(page["page_info"]["total"], 2);
    let page = list(&owner, "q=boss-own").await;
    assert_eq!(page["page_info"]["total"], 0, "{page}");
    let page = list(&owner, "role=owner").await;
    assert_eq!(page["page_info"]["total"], 0, "{page}");
    let page = list(&owner, "role=owner&role=superadmin").await;
    assert_eq!(usernames(&page), vec!["boss-super"]);
    let page = list(&owner, "cursor=&size=10").await;
    assert_eq!(usernames(&page), vec!["boss-plain", "boss-super"]);
}
