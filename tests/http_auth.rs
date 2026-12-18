//! 认证的**黑盒 HTTP 验收测试**:注册 / 登录 / 刷新 / 登出 / 个人信息 / 改密 / 注销 / 后台登录。
//! 用浏览器式会话(httponly cookie),不碰任何 web 框架类型。
//!
//! covers: POST /api/v1/public/auth/register
//! covers: POST /api/v1/public/auth/login
//! covers: POST /api/v1/public/auth/refresh
//! covers: POST /api/v1/public/auth/logout
//! covers: POST /api/v1/frontend/auth/logout-all
//! covers: GET /api/v1/frontend/auth/me
//! covers: PUT /api/v1/frontend/auth/me
//! covers: DELETE /api/v1/frontend/auth/me
//! covers: POST /api/v1/frontend/auth/me/password
//! covers: POST /api/v1/admin/auth/login
//! covers: GET /api/v1/admin/auth/me

use crate::http_support;

use http_support::{
    ADMIN, OWNER, PASSWORD, SUPERADMIN, TestServer, USER, expect, expect_error, expect_json,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const ME: &str = "/api/v1/frontend/auth/me";

/// 注册 → 201 + httponly cookie(token 不进 body);注册后同一会话即已登录。
#[tokio::test]
async fn register_sets_httponly_cookies_and_logs_in() {
    let server = TestServer::start().await;
    let client = server.anonymous();
    let response = client
        .post_json(
            "/api/v1/public/auth/register",
            &json!({ "username": "newbie", "email": "newbie@x.test", "password": "secret1" }),
        )
        .await;
    let cookies: Vec<String> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    let user = expect_json(response, StatusCode::CREATED).await;
    assert_eq!(user["username"], "newbie");
    assert!(
        user.get("access_token").is_none(),
        "token 不进响应体: {user}"
    );
    let access = cookies
        .iter()
        .find(|cookie| cookie.starts_with("access_token="))
        .expect("应下发 access_token cookie");
    assert!(access.contains("HttpOnly"), "{access}");
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("refresh_token="))
    );

    let me = expect_json(client.get(ME).await, StatusCode::OK).await;
    assert_eq!(me["username"], "newbie");
    assert_eq!(
        me["roles"],
        json!([]),
        "自助注册的新用户不带角色(授权由管理员分配)"
    );
}

#[tokio::test]
async fn register_duplicate_username_is_409_and_bad_input_422() {
    let server = TestServer::start().await;
    let client = server.anonymous();
    expect_error(
        client
            .post_json(
                "/api/v1/public/auth/register",
                &json!({ "username": USER, "password": "secret1" }),
            )
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    expect_error(
        client
            .post_json(
                "/api/v1/public/auth/register",
                &json!({ "username": "", "password": "secret1" }),
            )
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
    )
    .await;
}

/// 登录:对 → 200 + 会话可用;错密码 / 不存在的用户 → 401 `invalid_credentials`(不区分,防枚举)。
#[tokio::test]
async fn login_ok_and_wrong_password_401() {
    let server = TestServer::start().await;
    let client = server.login(USER, PASSWORD).await;
    let me = expect_json(client.get(ME).await, StatusCode::OK).await;
    assert_eq!(me["username"], USER);

    for (id, password) in [(USER, "wrong"), ("nobody", PASSWORD)] {
        expect_error(
            server
                .anonymous()
                .post_json(
                    "/api/v1/public/auth/login",
                    &json!({ "identifier": id, "password": password }),
                )
                .await,
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
        )
        .await;
    }
}

/// 登录可用 email 作标识。
#[tokio::test]
async fn login_by_email() {
    let server = TestServer::start().await;
    let client = server.login("superadmin@local", PASSWORD).await;
    let me = expect_json(client.get(ME).await, StatusCode::OK).await;
    assert_eq!(me["username"], SUPERADMIN);
}

/// 未登录访问 me → 401。
#[tokio::test]
async fn me_requires_login() {
    let server = TestServer::start().await;
    expect_error(
        server.anonymous().get(ME).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    )
    .await;
}

/// 刷新:带 refresh cookie → 200(换新 cookie);无 cookie → 401。
#[tokio::test]
async fn refresh_with_cookie_ok_without_401() {
    let server = TestServer::start().await;
    let client = server.login(USER, PASSWORD).await;
    let user = expect_json(
        client.post_empty("/api/v1/public/auth/refresh").await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(user["username"], USER);
    expect(client.get(ME).await, StatusCode::OK).await;

    expect_error(
        server
            .anonymous()
            .post_empty("/api/v1/public/auth/refresh")
            .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    )
    .await;
}

/// 登出 → 204 + 清 cookie,之后 me 401、refresh 401;幂等(未登录也 204)。
#[tokio::test]
async fn logout_clears_session() {
    let server = TestServer::start().await;
    let client = server.login(USER, PASSWORD).await;
    expect(
        client.post_empty("/api/v1/public/auth/logout").await,
        StatusCode::NO_CONTENT,
    )
    .await;
    expect(client.get(ME).await, StatusCode::UNAUTHORIZED).await;
    expect(
        client.post_empty("/api/v1/public/auth/refresh").await,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    expect(
        server
            .anonymous()
            .post_empty("/api/v1/public/auth/logout")
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
}

/// 登出全部:另一个会话的 refresh 也失效。
#[tokio::test]
async fn logout_all_revokes_other_sessions() {
    let server = TestServer::start().await;
    let first_session = server.login(USER, PASSWORD).await;
    let second_session = server.login(USER, PASSWORD).await;
    expect(
        first_session
            .post_empty("/api/v1/frontend/auth/logout-all")
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    expect(
        second_session
            .post_empty("/api/v1/public/auth/refresh")
            .await,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    expect(
        server
            .anonymous()
            .post_empty("/api/v1/frontend/auth/logout-all")
            .await,
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

/// PUT me 全量替换:改用户名 + 邮箱;邮箱给 null = 清空。
#[tokio::test]
async fn update_me_full_replace() {
    let server = TestServer::start().await;
    let client = server.login(USER, PASSWORD).await;
    let me = expect_json(
        client
            .put_json(ME, &json!({ "username": "renamed", "email": "r@x.test" }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(me["username"], "renamed");
    assert_eq!(me["email"], "r@x.test");
    let me = expect_json(
        client
            .put_json(ME, &json!({ "username": "renamed", "email": null }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(me["email"], Value::Null);
    // 改名撞已有用户 → 409
    expect(
        client
            .put_json(ME, &json!({ "username": ADMIN, "email": null }))
            .await,
        StatusCode::CONFLICT,
    )
    .await;
}

/// 改密:旧密码错 → 401 `invalid_credentials`(会话照旧可用);对 → 204 + 清 cookie,新密码能登、旧密码不能。
/// 机器码和「没登录 / token 失效」的 `unauthorized` 分开:前端靠它区分「密码输错」和「会话过期」。
#[tokio::test]
async fn change_password_then_relogin() {
    let server = TestServer::start().await;
    expect_error(
        server
            .anonymous()
            .post_json(
                "/api/v1/frontend/auth/me/password",
                &json!({ "current_password": PASSWORD, "new_password": "newpwd123" }),
            )
            .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    )
    .await;
    let client = server.login(USER, PASSWORD).await;
    expect_error(
        client
            .post_json(
                "/api/v1/frontend/auth/me/password",
                &json!({ "current_password": "wrong", "new_password": "newpwd123" }),
            )
            .await,
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
    )
    .await;
    expect(client.get(ME).await, StatusCode::OK).await;

    expect(
        client
            .post_json(
                "/api/v1/frontend/auth/me/password",
                &json!({ "current_password": PASSWORD, "new_password": "newpwd123" }),
            )
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    server.login(USER, "newpwd123").await;
    expect(
        server
            .anonymous()
            .post_json(
                "/api/v1/public/auth/login",
                &json!({ "identifier": USER, "password": PASSWORD }),
            )
            .await,
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

/// 系统所有者不能注销自己(不经任何接口撤销):密码对也 403,账号照旧能登录。超管(可以有多个、可任免)能注销自己。
#[tokio::test]
async fn owner_cannot_delete_self_but_superadmin_can() {
    let server = TestServer::start().await;
    let client = server.login(OWNER, PASSWORD).await;
    expect_error(
        client
            .delete_json(ME, &json!({ "password": PASSWORD }))
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    expect(
        server
            .anonymous()
            .post_json(
                "/api/v1/public/auth/login",
                &json!({ "identifier": OWNER, "password": PASSWORD }),
            )
            .await,
        StatusCode::OK,
    )
    .await;

    let superadmin = server.login(SUPERADMIN, PASSWORD).await;
    expect(
        superadmin
            .delete_json(ME, &json!({ "password": PASSWORD }))
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
}

/// 注销账号:要密码确认(密码错 → 401 `invalid_credentials`,会话照旧可用;没登录 → `unauthorized`);之后无法登录。
#[tokio::test]
async fn delete_me_requires_password_then_account_gone() {
    let server = TestServer::start().await;
    expect_error(
        server
            .anonymous()
            .delete_json(ME, &json!({ "password": PASSWORD }))
            .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    )
    .await;
    let client = server.login(USER, PASSWORD).await;
    expect_error(
        client
            .delete_json(ME, &json!({ "password": "wrong" }))
            .await,
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
    )
    .await;
    expect(client.get(ME).await, StatusCode::OK).await;
    expect(
        client
            .delete_json(ME, &json!({ "password": PASSWORD }))
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    expect(
        server
            .anonymous()
            .post_json(
                "/api/v1/public/auth/login",
                &json!({ "identifier": USER, "password": PASSWORD }),
            )
            .await,
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

/// 后台登录:无 admin:login 的 user → 403 且不发 cookie;admin → 200,后台 me 可用。
#[tokio::test]
async fn admin_login_gate_and_admin_me() {
    let server = TestServer::start().await;
    let client = server.anonymous();
    let response = client
        .post_json(
            "/api/v1/admin/auth/login",
            &json!({ "identifier": USER, "password": PASSWORD }),
        )
        .await;
    assert!(
        response.headers().get("set-cookie").is_none(),
        "被拒不应发 cookie"
    );
    expect_error(response, StatusCode::FORBIDDEN, "forbidden").await;
    expect(
        client.get("/api/v1/admin/auth/me").await,
        StatusCode::UNAUTHORIZED,
    )
    .await;

    let admin = server.login_admin(ADMIN, PASSWORD).await;
    let me = expect_json(admin.get("/api/v1/admin/auth/me").await, StatusCode::OK).await;
    assert_eq!(me["username"], ADMIN);
}

/// 前台、后台各一套会话 cookie:同一个浏览器(同一个 cookie 存储)先后台登录 ADMIN、再前台登录 USER,
/// 两边各认各的、互不覆盖;后台页面调前台接口(带 `x-auth-surface: admin`,或带不了头的 `<img>` /
/// EventSource 靠 Referer)用的是后台会话;一边刷新 / 登出不碰另一边。
#[tokio::test]
async fn admin_and_frontend_sessions_do_not_overwrite_each_other() {
    let server = TestServer::start().await;
    let browser = server.anonymous();
    let admin_login = browser
        .post_json(
            "/api/v1/admin/auth/login",
            &json!({ "identifier": ADMIN, "password": PASSWORD }),
        )
        .await;
    let admin_cookies: Vec<String> = admin_login
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    expect(admin_login, StatusCode::OK).await;
    for name in ["admin_access_token=", "admin_refresh_token="] {
        assert!(
            admin_cookies.iter().any(|cookie| cookie.starts_with(name)),
            "后台登录应写 {name}: {admin_cookies:?}"
        );
    }
    assert!(
        !admin_cookies
            .iter()
            .any(|cookie| cookie.starts_with("access_token=")
                || cookie.starts_with("refresh_token=")),
        "后台登录不该碰前台的 cookie: {admin_cookies:?}"
    );
    expect(
        browser
            .post_json(
                "/api/v1/public/auth/login",
                &json!({ "identifier": USER, "password": PASSWORD }),
            )
            .await,
        StatusCode::OK,
    )
    .await;

    let username = |response: Value| response["username"].as_str().unwrap().to_owned();
    let admin_me = expect_json(browser.get("/api/v1/admin/auth/me").await, StatusCode::OK).await;
    assert_eq!(username(admin_me), ADMIN, "前台登录不该顶掉后台会话");
    let frontend_me = expect_json(browser.get(ME).await, StatusCode::OK).await;
    assert_eq!(username(frontend_me), USER);

    let from_admin_page =
        |builder: reqwest::RequestBuilder| builder.header("x-auth-surface", "admin");
    let me = expect_json(
        from_admin_page(browser.request(Method::GET, ME))
            .send()
            .await
            .unwrap(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(username(me), ADMIN, "后台页面调前台接口用后台会话");
    let me = expect_json(
        browser
            .request(Method::GET, ME)
            .header("referer", format!("{}/admin/users?page=2", server.base))
            .send()
            .await
            .unwrap(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(username(me), ADMIN, "带不了头的请求按来源页认");
    let me = expect_json(
        browser
            .request(Method::GET, ME)
            .header("referer", format!("{}/administrators", server.base))
            .send()
            .await
            .unwrap(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(username(me), USER, "/administrators 不是后台页");

    let refreshed = expect_json(
        from_admin_page(browser.request(Method::POST, "/api/v1/public/auth/refresh"))
            .send()
            .await
            .unwrap(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(username(refreshed), ADMIN, "后台刷新的是后台会话");

    expect(
        browser.post_empty("/api/v1/public/auth/logout").await,
        StatusCode::NO_CONTENT,
    )
    .await;
    expect(browser.get(ME).await, StatusCode::UNAUTHORIZED).await;
    let admin_me = expect_json(browser.get("/api/v1/admin/auth/me").await, StatusCode::OK).await;
    assert_eq!(username(admin_me), ADMIN, "前台登出不影响后台");

    let frontend_only = server.login(USER, PASSWORD).await;
    expect(
        frontend_only.get("/api/v1/admin/auth/me").await,
        StatusCode::UNAUTHORIZED,
    )
    .await;
}
