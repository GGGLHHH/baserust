//! 平台角色分级的**黑盒 HTTP 验收测试**(2026-11-26 角色补充,2026-12-17 加系统所有者):
//! - 系统所有者(owner)独占:运维(系统监控 `ops:read`)、任免超管(`platform:superadmins`);只由 seed 声明,接口授不出 / 撤不掉;
//! - 超管(superadmin,可多个)才有:认证审计(`audit:read`)、任命 / 撤销平台管理员(`platform:roles`);超管之间不能互相管;
//! - 平台管理员:组织管理 + 普通账号管理都能做,但碰不到持有平台角色的账号(superadmin / 其他平台管理员);
//! - 防接管:组织成员接口(平台 / 组织内)改角色 / 移出持平台角色的账号同样按分级要 `platform:roles` / `platform:superadmins`。
//!
//! 平台管理员都经真实接口产生:superadmin 后台登录 → 角色目录取 `platform_admin` → 建号授予 → 该账号后台登录。

use crate::http_support;

use reqwest::Response;
use reqwest::multipart::{Form, Part};
use serde_json::Value;
use std::slice;
use std::sync::{Arc, Mutex};

use baserust::app::Mount;
use baserust::app::account_platform_roles::account_platform_roles_for;
use baserust::features::users::UserAdminService;
use baserust::infra::config::Config;
use http_support::{
    ADMIN, Client, OWNER, PASSWORD, SUPERADMIN, TestServer, USER, expect, expect_error, expect_json,
};
use reqwest::StatusCode;
use serde_json::json;

const USERS: &str = "/api/v1/admin/auth/users";
const ROLES: &str = "/api/v1/admin/auth/roles";
const TENANTS: &str = "/api/v1/admin/platform/tenants";
const MEMBERS: &str = "/api/v1/admin/auth/members";
const PERMS_ME: &str = "/api/v1/frontend/permissions/me";
const FRONT_ME: &str = "/api/v1/frontend/auth/me";
const DEFAULT_TENANT: &str = "00000000-0000-0000-0000-000000000001";

// ───────────────────────────── 帮手 ─────────────────────────────

/// 起服务 + superadmin 后台会话。
async fn start() -> (TestServer, Client) {
    let server = TestServer::start().await;
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;
    (server, superadmin)
}

/// 角色目录(`GET /roles`)里的角色名。
async fn catalog_names(client: &Client) -> Vec<String> {
    let roles = expect_json(client.get(ROLES).await, StatusCode::OK).await;
    roles["items"]
        .as_array()
        .unwrap_or_else(|| panic!("items 应是数组: {roles}"))
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_owned())
        .collect()
}

/// 目录里某角色的 id(目录里没有 → panic)。
async fn role_id(client: &Client, name: &str) -> String {
    let roles = expect_json(client.get(ROLES).await, StatusCode::OK).await;
    roles["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("角色目录缺 {name}: {roles}"))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// 建号(断言 201),返回 id。`role_ids` 是角色 id。
async fn create_account(client: &Client, username: &str, role_ids: &[String]) -> String {
    let account = expect_json(
        client.post_json(
            USERS,
            &json!({ "username": username, "email": null, "password": "pwd123", "roles": role_ids }),
        )
        .await,
        StatusCode::CREATED,
    )
    .await;
    account["id"].as_str().unwrap().to_owned()
}

/// superadmin 任命一个平台管理员(建号授 platform_admin),返回 (id, 该账号的后台会话)。
async fn appoint(server: &TestServer, superadmin: &Client, username: &str) -> (String, Client) {
    let platform_admin_role = role_id(superadmin, "platform_admin").await;
    let id = create_account(superadmin, username, &[platform_admin_role]).await;
    let client = server.login_admin(username, "pwd123").await;
    (id, client)
}

/// 按精确用户名查账号 id。
async fn find_id(client: &Client, username: &str) -> String {
    let users = expect_json(
        client
            .get(&format!("{USERS}?username={username}&size=100"))
            .await,
        StatusCode::OK,
    )
    .await;
    users["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["username"] == username)
        .unwrap_or_else(|| panic!("找不到 {username}: {users}"))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn list_permissions(client: &Client) -> Vec<String> {
    let me = expect_json(client.get(PERMS_ME).await, StatusCode::OK).await;
    me["permissions"]
        .as_array()
        .unwrap_or_else(|| panic!("permissions 应是数组: {me}"))
        .iter()
        .map(|p| p.as_str().unwrap().to_owned())
        .collect()
}

/// 1×1 PNG(后台代传头像用)。
const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

fn avatar_form() -> Form {
    Form::new().part(
        "file",
        Part::bytes(PNG.to_vec())
            .file_name("a.png")
            .mime_str("image/png")
            .unwrap(),
    )
}

fn user_url(id: &str) -> String {
    format!("{USERS}/{id}")
}

/// 后台改别人的资料 / 头像(`{..}/profile`、`{..}/avatar`):归 app 进程,不在 /admin/auth 下。
fn profile_base(id: &str) -> String {
    format!("/api/v1/admin/users/{id}")
}

/// 对某账号的全部账号管理写操作(改账号信息 / 改资料 / 改角色 / 重置密码 / 删除)都应 403。
async fn assert_account_writes_forbidden(client: &Client, target: &str) {
    assert_account_writes_status(client, target, StatusCode::FORBIDDEN).await;
}

/// 对某账号的全部账号管理写操作都回 `expected`(403 防接管 / 404 隐藏账号)。
async fn assert_account_writes_status(client: &Client, target: &str, expected: StatusCode) {
    let url = user_url(target);
    let cases: Vec<(&str, Response)> = vec![
        (
            "改账号信息",
            client.put_json(&url, &json!({ "username": "hijacked", "email": null }))
                .await,
        ),
        (
            "改资料",
            client.put_json(
                &format!("{}/profile", profile_base(target)),
                &json!({ "display_name": "hijacked", "phone": null, "avatar_content_id": null }),
            )
            .await,
        ),
        (
            "改角色",
            client.put_json(&format!("{url}/roles"), &json!({ "roles": [] }))
                .await,
        ),
        (
            "重置密码",
            client.post_json(
                &format!("{url}/password"),
                &json!({ "new_password": "hijacked1" }),
            )
            .await,
        ),
        (
            "代传头像",
            client.post_multipart(&format!("{}/avatar", profile_base(target)), avatar_form())
                .await,
        ),
        ("删除", client.delete(&url).await),
    ];
    for (what, response) in cases {
        let got = response.status();
        let body = response.text().await.unwrap_or_default();
        assert_eq!(got, expected, "{what} 应 {expected},body: {body}");
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

/// 平台管理员:组织管理(建 / 改名 / 停用、指定成员与组织管理员、移出)、普通账号管理(建号 / 改 / 重置密码 / 删除)都能做;
/// 不属于任何组织也能进后台(平台上下文);角色目录里没有可授的平台角色。
#[tokio::test]
async fn platform_admin_can_manage_orgs_and_plain_accounts() {
    let (server, superadmin) = start().await;
    let (_platform_admin_id, platform_admin) = appoint(&server, &superadmin, "pa1").await;

    // 平台上下文(不是任何组织的成员)
    let me = expect_json(platform_admin.get(PERMS_ME).await, StatusCode::OK).await;
    assert!(me["tenant"].is_null(), "{me}");

    // 组织:建 / 改名 / 停用 / 恢复
    let tenant = expect_json(
        platform_admin
            .post_json(TENANTS, &json!({ "slug": "pa-org", "name": "PA Org" }))
            .await,
        StatusCode::CREATED,
    )
    .await;
    let organization_id = tenant["id"].as_str().unwrap().to_owned();
    for status in ["suspended", "active"] {
        let tenant = expect_json(
            platform_admin
                .put_json(
                    &format!("{TENANTS}/{organization_id}"),
                    &json!({ "name": "PA Org 2", "status": status }),
                )
                .await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(tenant["status"], status);
    }

    // 普通账号:建号(不带角色)→ 指定为组织管理员 → 改角色 → 移出
    let plain = create_account(&platform_admin, "plain1", &[]).await;
    let member = format!("{TENANTS}/{organization_id}/members/{plain}");
    let membership = expect_json(
        platform_admin
            .put_json(&member, &json!({ "roles": ["admin"] }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(membership["roles"], json!(["admin"]), "{membership}");
    expect_json(
        platform_admin
            .put_json(&member, &json!({ "roles": ["user"] }))
            .await,
        StatusCode::OK,
    )
    .await;
    expect(platform_admin.delete(&member).await, StatusCode::NO_CONTENT).await;

    // 普通账号的账号管理:读 / 改 / 改资料 / 重置密码 / 设角色(空)/ 删除
    expect_json(platform_admin.get(&user_url(&plain)).await, StatusCode::OK).await;
    expect_json(
        platform_admin
            .put_json(
                &user_url(&plain),
                &json!({ "username": "plain1b", "email": null }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    expect_json(
        platform_admin
            .put_json(
                &format!("{}/profile", profile_base(&plain)),
                &json!({ "display_name": "Plain", "phone": null, "avatar_content_id": null }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    expect_json(
        platform_admin
            .post_multipart(&format!("{}/avatar", profile_base(&plain)), avatar_form())
            .await,
        StatusCode::OK,
    )
    .await;
    expect(
        platform_admin
            .post_json(
                &format!("{}/password", user_url(&plain)),
                &json!({ "new_password": "newpass1" }),
            )
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    expect_json(
        platform_admin
            .put_json(
                &format!("{}/roles", user_url(&plain)),
                &json!({ "roles": [] }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    expect(
        platform_admin.delete(&user_url(&plain)).await,
        StatusCode::NO_CONTENT,
    )
    .await;

    // seed 的 admin(只在默认组织里是 admin,没有平台角色)= 普通账号:平台管理员能管
    let admin_id = find_id(&platform_admin, ADMIN).await;
    expect(
        platform_admin
            .post_json(
                &format!("{}/password", user_url(&admin_id)),
                &json!({ "new_password": "newpass1" }),
            )
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    server.login_admin(ADMIN, "newpass1").await;

    // 角色目录:平台管理员没有 platform:roles → 没有可授的平台角色
    assert!(catalog_names(&platform_admin).await.is_empty());
}

/// 系统监控(所有者独占)与认证审计(超管与所有者):平台管理员都 403,且 /permissions/me 里没有 ops:read / audit:read / platform:roles。
#[tokio::test]
async fn platform_admin_cannot_see_monitoring_or_audit() {
    let (server, superadmin) = start().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let (platform_admin_id, platform_admin) = appoint(&server, &superadmin, "pa1").await;

    for path in [
        "/api/v1/admin/monitoring".to_owned(),
        "/api/v1/admin/monitoring/history".to_owned(),
        "/api/v1/admin/monitoring/logs".to_owned(),
        "/api/v1/admin/auth/auth-events".to_owned(),
        "/api/v1/admin/auth/auth-events/stats".to_owned(),
        "/api/v1/admin/auth/auth-events/stream".to_owned(),
        format!("{USERS}/{platform_admin_id}/auth-events"),
    ] {
        expect_error(
            platform_admin.get(&path).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        )
        .await;
        // 对照:系统所有者都能看;超管能看登录日志(audit:read),看不到系统监控(ops:read 归所有者独占)。
        // stream 是 SSE 长连接,只看状态码。
        let response = owner.get(&path).await;
        assert_eq!(response.status(), StatusCode::OK, "系统所有者应能读 {path}");
        let expected = if path.starts_with("/api/v1/admin/monitoring") {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        let response = superadmin.get(&path).await;
        assert_eq!(response.status(), expected, "超管读 {path}");
    }

    let permissions = list_permissions(&platform_admin).await;
    for absent in ["ops:read", "ops:manage", "audit:read", "platform:roles"] {
        assert!(
            !permissions.contains(&absent.to_owned()),
            "平台管理员不该有 {absent}: {permissions:?}"
        );
    }
    for present in ["users:admin", "tenants:admin"] {
        assert!(
            permissions.contains(&present.to_owned()),
            "平台管理员应有 {present}: {permissions:?}"
        );
    }
    let permissions = list_permissions(&superadmin).await;
    for present in [
        "audit:read",
        "platform:roles",
        "users:admin",
        "tenants:admin",
    ] {
        assert!(
            permissions.contains(&present.to_owned()),
            "superadmin 应有 {present}: {permissions:?}"
        );
    }
    for absent in ["ops:read", "ops:manage", "platform:superadmins"] {
        assert!(
            !permissions.contains(&absent.to_owned()),
            "superadmin 不该有所有者独占的 {absent}: {permissions:?}"
        );
    }
    let permissions = list_permissions(&owner).await;
    for present in [
        "ops:read",
        "ops:manage",
        "platform:superadmins",
        "audit:read",
        "platform:roles",
    ] {
        assert!(
            permissions.contains(&present.to_owned()),
            "系统所有者应有 {present}: {permissions:?}"
        );
    }
}

/// 平台管理员碰不到 superadmin:改账号信息 / 改资料 / 改角色 / 重置密码 / 删除 → 403;
/// 也不能把 superadmin 移出组织或改他在组织里的角色。superadmin 原样可登录。
#[tokio::test]
async fn platform_admin_cannot_touch_superadmin() {
    let (server, superadmin) = start().await;
    let (_platform_admin, platform_admin) = appoint(&server, &superadmin, "pa1").await;
    let superadmin_id = find_id(&platform_admin, SUPERADMIN).await;

    assert_account_writes_forbidden(&platform_admin, &superadmin_id).await;
    let member = format!("{TENANTS}/{DEFAULT_TENANT}/members/{superadmin_id}");
    expect_error(
        platform_admin
            .put_json(&member, &json!({ "roles": ["user"] }))
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    expect_error(
        platform_admin.delete(&member).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;

    // 什么都没变:superadmin 照旧用原密码登录,仍是默认组织 admin
    let again = server.login_admin(SUPERADMIN, PASSWORD).await;
    let me = expect_json(again.get(PERMS_ME).await, StatusCode::OK).await;
    assert_eq!(me["tenant_roles"], json!(["admin"]), "{me}");
    let user = expect_json(
        superadmin.get(&user_url(&superadmin_id)).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(user["username"], SUPERADMIN);
    assert_eq!(user["roles"], json!(["superadmin"]));
}

/// 平台管理员之间互相也碰不到(只有超管 / 系统所有者能管平台管理员)。
#[tokio::test]
async fn platform_admin_cannot_touch_other_platform_admin() {
    let (server, superadmin) = start().await;
    let (_platform_admin1, platform_admin1) = appoint(&server, &superadmin, "pa1").await;
    let (platform_admin2_id, _platform_admin2) = appoint(&server, &superadmin, "pa2").await;

    assert_account_writes_forbidden(&platform_admin1, &platform_admin2_id).await;

    // 组织成员接口:pa2 在某组织里时,pa1 改不了他的角色、移不走他
    let tenant = expect_json(
        superadmin
            .post_json(TENANTS, &json!({ "slug": "org2", "name": "Org2" }))
            .await,
        StatusCode::CREATED,
    )
    .await;
    let organization_id = tenant["id"].as_str().unwrap().to_owned();
    let member = format!("{TENANTS}/{organization_id}/members/{platform_admin2_id}");
    expect_json(
        superadmin
            .put_json(&member, &json!({ "roles": ["admin"] }))
            .await,
        StatusCode::OK,
    )
    .await;
    expect_error(
        platform_admin1
            .put_json(&member, &json!({ "roles": ["user"] }))
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    expect_error(
        platform_admin1.delete(&member).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;

    // pa2 仍可用原密码登录
    server.login_admin("pa2", "pwd123").await;
}

/// 平台管理员授不出平台管理员(建号带、改角色带都 403);目录里也看不到它。
#[tokio::test]
async fn platform_admin_cannot_grant_platform_admin() {
    let (server, superadmin) = start().await;
    let (_platform_admin, platform_admin) = appoint(&server, &superadmin, "pa1").await;
    let platform_admin_role = role_id(&superadmin, "platform_admin").await; // 拿 superadmin 看得到的 id 去试

    assert!(
        !catalog_names(&platform_admin)
            .await
            .contains(&"platform_admin".to_owned())
    );
    expect_error(
        platform_admin.post_json(
            USERS,
            &json!({ "username": "sneaky", "email": null, "password": "pwd123", "roles": [platform_admin_role] }),
        )
        .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    let plain = create_account(&platform_admin, "plain1", &[]).await;
    expect_error(
        platform_admin
            .put_json(
                &format!("{}/roles", user_url(&plain)),
                &json!({ "roles": [platform_admin_role] }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    let user = expect_json(superadmin.get(&user_url(&plain)).await, StatusCode::OK).await;
    assert_eq!(user["roles"], json!([]), "角色没被改: {user}");
}

/// superadmin 任命 / 撤销平台管理员;被任命的人能进后台管组织,撤销后就没有平台权限了。
#[tokio::test]
async fn superadmin_can_appoint_and_revoke_platform_admin() {
    let (server, superadmin) = start().await;
    // 目录:superadmin 看得到 platform_admin,看不到 superadmin
    let names = catalog_names(&superadmin).await;
    assert!(names.contains(&"platform_admin".to_owned()), "{names:?}");
    assert!(!names.contains(&"superadmin".to_owned()), "{names:?}");

    // 任命:先建普通号,再改角色
    let id = create_account(&superadmin, "cand", &[]).await;
    let platform_admin_role = role_id(&superadmin, "platform_admin").await;
    let user = expect_json(
        superadmin
            .put_json(
                &format!("{}/roles", user_url(&id)),
                &json!({ "roles": [platform_admin_role] }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(user["roles"], json!(["platform_admin"]), "{user}");
    let candidate = server.login_admin("cand", "pwd123").await;
    expect_json(candidate.get(TENANTS).await, StatusCode::OK).await;

    // superadmin 能管平台管理员:重置密码
    expect(
        superadmin
            .post_json(
                &format!("{}/password", user_url(&id)),
                &json!({ "new_password": "newpass1" }),
            )
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;

    // 撤销
    let user = expect_json(
        superadmin
            .put_json(&format!("{}/roles", user_url(&id)), &json!({ "roles": [] }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(user["roles"], json!([]), "{user}");
    // 不是任何组织成员、也没有平台权限 → 后台登录 403 tenant_required
    expect_error(
        server
            .anonymous()
            .post_json(
                "/api/v1/admin/auth/login",
                &json!({ "identifier": "cand", "password": "newpass1" }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "tenant_required",
    )
    .await;
    // superadmin 也能删平台管理员
    let (platform_admin2, _) = appoint(&server, &superadmin, "pa2").await;
    expect(
        superadmin.delete(&user_url(&platform_admin2)).await,
        StatusCode::NO_CONTENT,
    )
    .await;
}

/// 系统所有者角色不经任何接口授出 / 撤销(只由 seed 声明):
/// 目录里没有它;拿到它的 id 建号 / 改角色也 403(所有者本人去授给别人也一样);
/// 组织成员接口里它不是组织角色 → 422。所有者是**隐藏账号**:后台按 id 的账号管理写操作对任何人(包括它自己)都 404,
/// 它改自己走 `/me`。
#[tokio::test]
async fn owner_role_never_grantable_via_api() {
    // 从组合根拿到账号管理服务:目录接口不列 owner,只有服务层的平台角色目录里查得到它的 id
    let slot: Arc<Mutex<Option<UserAdminService>>> = Arc::default();
    let server = {
        let slot = slot.clone();
        TestServer::start_with(move |state| *slot.lock().unwrap() = Some(state.user_admin.clone()))
            .await
    };
    let service = slot.lock().unwrap().clone().unwrap();
    let owner_role = service
        .list_roles()
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|r| r.name.as_str() == "owner")
        .expect("服务层平台角色目录应有 owner")
        .id
        .to_string();
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;
    let (_platform_admin, platform_admin) = appoint(&server, &owner, "pa1").await;

    let catalog = catalog_names(&owner).await;
    assert!(!catalog.contains(&"owner".to_owned()), "{catalog:?}");
    assert!(
        catalog.contains(&"superadmin".to_owned()),
        "所有者能任免超管:{catalog:?}"
    );

    // 建号带 owner:所有者本人、超管、平台管理员都 403
    for client in [&owner, &superadmin, &platform_admin] {
        expect_error(
            client.post_json(
                USERS,
                &json!({ "username": "second-owner", "email": null, "password": "pwd123", "roles": [owner_role] }),
            )
            .await,
            StatusCode::FORBIDDEN,
            "forbidden",
        )
        .await;
    }
    // 改角色授 owner:403
    let plain = create_account(&owner, "plain1", &[]).await;
    for client in [&owner, &superadmin, &platform_admin] {
        expect_error(
            client
                .put_json(
                    &format!("{}/roles", user_url(&plain)),
                    &json!({ "roles": [owner_role] }),
                )
                .await,
            StatusCode::FORBIDDEN,
            "forbidden",
        )
        .await;
    }
    // 所有者是隐藏账号:后台按 id 的账号管理写操作对任何人(所有者本人、超管、平台管理员)都 404,
    // 先于「不能撤 owner」的 403 与防接管闸;它的 id 只有它自己经 /me 拿得到。
    let me = expect_json(owner.get(FRONT_ME).await, StatusCode::OK).await;
    let owner_id = me["id"].as_str().unwrap().to_owned();
    for client in [&owner, &superadmin, &platform_admin] {
        assert_account_writes_status(client, &owner_id, StatusCode::NOT_FOUND).await;
    }
    // 没有任何写生效:还是所有者、密码没变;改自己的资料走 /me
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let me = expect_json(owner.get(FRONT_ME).await, StatusCode::OK).await;
    assert_eq!(me["roles"], json!(["owner"]), "{me}");
    expect(
        owner
            .put_json(
                "/api/v1/frontend/profiles/me",
                &json!({ "display_name": "Root", "phone": null, "avatar_content_id": null }),
            )
            .await,
        StatusCode::OK,
    )
    .await;

    // 组织成员接口:owner / superadmin 都不是组织角色 → 422(平台 PUT 与组织内加成员都一样)
    for role in ["owner", "superadmin"] {
        expect_error(
            owner
                .put_json(
                    &format!("{TENANTS}/{DEFAULT_TENANT}/members/{plain}"),
                    &json!({ "roles": [role] }),
                )
                .await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
        expect_error(
            owner
                .post_json(MEMBERS, &json!({ "username": "plain1", "roles": [role] }))
                .await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
}

/// 系统所有者任免超管(可以有多个);超管之间不能互相管,也任免不了超管:
/// 超管的目录里没有 superadmin,拿到 id 建号 / 授予也 403;对另一个超管的任何账号管理写操作都 403。
#[tokio::test]
async fn owner_appoints_and_revokes_superadmins() {
    let server = TestServer::start().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;
    let superadmin_role = role_id(&owner, "superadmin").await;

    // 所有者任命第二个超管:建号即授予,对方能进后台、拿到超管的权限(不含所有者独占的)
    let second = create_account(&owner, "sa2", slice::from_ref(&superadmin_role)).await;
    let sa2 = server.login_admin("sa2", "pwd123").await;
    let permissions = list_permissions(&sa2).await;
    assert!(
        permissions.contains(&"platform:roles".to_owned()),
        "{permissions:?}"
    );
    assert!(
        permissions.contains(&"audit:read".to_owned()),
        "{permissions:?}"
    );
    for absent in ["platform:superadmins", "ops:read", "ops:manage"] {
        assert!(
            !permissions.contains(&absent.to_owned()),
            "超管不该有 {absent}:{permissions:?}"
        );
    }

    // 超管任免不了超管:目录里没有,拿到 id 建号 / 授予也 403
    assert!(
        !catalog_names(&superadmin)
            .await
            .contains(&"superadmin".to_owned())
    );
    expect_error(
        superadmin
            .post_json(
                USERS,
                &json!({ "username": "sa3", "email": null, "password": "pwd123", "roles": [superadmin_role] }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    let plain = create_account(&superadmin, "plain2", &[]).await;
    expect_error(
        superadmin
            .put_json(
                &format!("{}/roles", user_url(&plain)),
                &json!({ "roles": [superadmin_role] }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    // 超管之间不能互相管(改信息 / 资料 / 角色 / 密码 / 头像 / 删除都 403),两个方向都一样
    assert_account_writes_forbidden(&superadmin, &second).await;
    let first = find_id(&owner, SUPERADMIN).await;
    assert_account_writes_forbidden(&sa2, &first).await;

    // 所有者撤销超管:200,之后它的新令牌不再有超管权限
    expect_json(
        owner
            .put_json(
                &format!("{}/roles", user_url(&second)),
                &json!({ "roles": [] }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let demoted = server.login("sa2", "pwd123").await;
    let permissions = list_permissions(&demoted).await;
    assert!(
        !permissions.contains(&"users:admin".to_owned()),
        "{permissions:?}"
    );
}

/// 组织成员接口防接管:组织管理员(默认组织 admin)不能把 superadmin 移出组织、也不能改他在组织里的角色
/// (superadmin 在默认组织里也只是 admin,按组织角色比较本来拦不住)。普通成员照常能管。
#[tokio::test]
async fn tenant_admin_cannot_remove_superadmin_from_org() {
    let (server, superadmin) = start().await;
    let superadmin_id = find_id(&superadmin, SUPERADMIN).await;
    let user_id = find_id(&superadmin, USER).await;
    let admin = server.login_admin(ADMIN, PASSWORD).await;

    expect_error(
        admin
            .put_json(
                &format!("{MEMBERS}/{superadmin_id}/roles"),
                &json!({ "roles": ["user"] }),
            )
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    expect_error(
        admin.delete(&format!("{MEMBERS}/{superadmin_id}")).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    // 平台管理员在组织里同样受保护;组织管理员也不能按用户名把持平台角色的账号加进来(加进来就移不走)
    let (platform_admin_id, _) = appoint(&server, &superadmin, "pa1").await;
    expect_error(
        admin
            .post_json(MEMBERS, &json!({ "username": "pa1", "roles": ["user"] }))
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;
    // 对照:加普通账号照常;查不到的用户名仍是 404(不因闸改变)
    create_account(&superadmin, "plain-joiner", &[]).await;
    expect_json(
        admin
            .post_json(
                MEMBERS,
                &json!({ "username": "plain-joiner", "roles": ["user"] }),
            )
            .await,
        StatusCode::CREATED,
    )
    .await;
    expect_error(
        admin
            .post_json(
                MEMBERS,
                &json!({ "username": "nobody-here", "roles": ["user"] }),
            )
            .await,
        StatusCode::NOT_FOUND,
        "account_not_found",
    )
    .await;
    // 平台 PUT 成员「加入新组织」仍放行(平台管理员 / superadmin 可以把平台账号加进组织)
    expect_json(
        superadmin
            .put_json(
                &format!("{TENANTS}/{DEFAULT_TENANT}/members/{platform_admin_id}"),
                &json!({ "roles": ["user"] }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    expect_error(
        admin
            .delete(&format!("{MEMBERS}/{platform_admin_id}"))
            .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    )
    .await;

    // 对照:普通成员照常能改
    expect_json(
        admin
            .put_json(
                &format!("{MEMBERS}/{user_id}/roles"),
                &json!({ "roles": ["admin"] }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    // superadmin 自己(持 platform:roles)可以改组织里持平台角色的成员
    expect_json(
        superadmin
            .put_json(
                &format!("{MEMBERS}/{platform_admin_id}/roles"),
                &json!({ "roles": ["admin"] }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let me = expect_json(
        server
            .login_admin(SUPERADMIN, PASSWORD)
            .await
            .get(PERMS_ME)
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        me["tenant_roles"],
        json!(["admin"]),
        "superadmin 仍是默认组织 admin: {me}"
    );
}

/// 两个成员列表接口都标出「持平台角色」的成员(看原始平台角色名)和管他要的权限(`manage_permission`,按平台角色分级),
/// 前端据此隐藏改角色 / 移出;写操作的成员响应同样带这两个字段。系统所有者(隐藏账号)不在任何成员列表里。
#[tokio::test]
async fn member_lists_flag_platform_role_holders() {
    let (server, superadmin) = start().await;
    let (platform_admin_id, _) = appoint(&server, &superadmin, "pa1").await;
    // 平台管理员加进默认组织(响应即带标记)
    let member = expect_json(
        superadmin
            .put_json(
                &format!("{TENANTS}/{DEFAULT_TENANT}/members/{platform_admin_id}"),
                &json!({ "roles": ["user"] }),
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(member["holds_platform_role"], true, "{member}");
    assert_eq!(member["manage_permission"], "platform:roles", "{member}");

    let flags = |list: &Value| -> Vec<(String, bool, Value)> {
        let mut out: Vec<(String, bool, Value)> = list["items"]
            .as_array()
            .unwrap_or_else(|| panic!("items 应是数组: {list}"))
            .iter()
            .map(|row| {
                (
                    row["username"].as_str().unwrap().to_owned(),
                    row["holds_platform_role"]
                        .as_bool()
                        .unwrap_or_else(|| panic!("缺 holds_platform_role: {row}")),
                    row.get("manage_permission")
                        .cloned()
                        .unwrap_or_else(|| panic!("缺 manage_permission: {row}")),
                )
            })
            .collect();
        out.sort_by(|left, right| left.0.cmp(&right.0));
        out
    };
    let expected = vec![
        (ADMIN.to_owned(), false, Value::Null),
        ("pa1".to_owned(), true, json!("platform:roles")),
        (SUPERADMIN.to_owned(), true, json!("platform:superadmins")),
        (USER.to_owned(), false, Value::Null),
    ];
    // 平台接口
    let members = expect_json(
        superadmin
            .get(&format!("{TENANTS}/{DEFAULT_TENANT}/members?size=100"))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(flags(&members), expected);
    // 组织内接口(组织管理员看本组织)
    let admin = server.login_admin(ADMIN, PASSWORD).await;
    let members = expect_json(
        admin.get(&format!("{MEMBERS}?size=100")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(flags(&members), expected);
}

/// 分进程:账号在 idm 进程,资料接口在 app 进程,闸照样按目标账号的平台角色判;问不到 idm 一律 503,不放行。
#[tokio::test]
async fn profile_gates_hold_when_app_and_idm_are_separate_processes() {
    let idm = TestServer::start_mounted(Mount::Idm, |_| {}).await;
    let app_asking = async |idm_internal_url: Option<String>| {
        let config = Config {
            idm_internal_url,
            ..Config::default()
        };
        TestServer::start_mounted(Mount::App, move |state| {
            state.account_platform_roles =
                account_platform_roles_for(&config, Mount::App, &state.user_admin);
        })
        .await
    };
    let app = app_asking(Some(idm.base.clone())).await;
    // 会话 cookie 按主机名存、不分端口:同一个浏览器会话换个地址就是去请求另一个进程
    let on = |server: &TestServer, client: &Client| Client {
        base: server.base.clone(),
        ..client.clone()
    };
    let owner = idm.login_admin(OWNER, PASSWORD).await;
    let superadmin = idm.login_admin(SUPERADMIN, PASSWORD).await;
    let (platform_admin_id, platform_admin) = appoint(&idm, &superadmin, "pa1").await;
    let plain = create_account(&superadmin, "plain1", &[]).await;
    let superadmin_id = find_id(&superadmin, SUPERADMIN).await;
    let me = expect_json(owner.get("/api/v1/frontend/auth/me").await, StatusCode::OK).await;
    let owner_id = me["id"].as_str().unwrap().to_owned();
    let body = json!({ "display_name": "Renamed", "phone": null, "avatar_content_id": null });

    let statuses = async |server: &TestServer, client: &Client, target: &str| {
        let client = on(server, client);
        let base = profile_base(target);
        [
            client
                .put_json(&format!("{base}/profile"), &body)
                .await
                .status(),
            client
                .post_multipart(&format!("{base}/avatar"), avatar_form())
                .await
                .status(),
            client.get(&format!("{base}/profile")).await.status(),
        ]
    };
    const OK: StatusCode = StatusCode::OK;
    const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
    for (who, client, target, expected) in [
        (
            "平台管理员 → 普通账号",
            &platform_admin,
            &plain,
            [OK, OK, OK],
        ),
        // 读不过防接管闸;资料还没建过 → 404
        (
            "平台管理员 → 超管",
            &platform_admin,
            &superadmin_id,
            [FORBIDDEN, FORBIDDEN, StatusCode::NOT_FOUND],
        ),
        (
            "超管 → 平台管理员",
            &superadmin,
            &platform_admin_id,
            [OK, OK, OK],
        ),
        (
            "超管 → 系统所有者",
            &superadmin,
            &owner_id,
            [StatusCode::NOT_FOUND; 3],
        ),
        ("系统所有者 → 超管", &owner, &superadmin_id, [OK, OK, OK]),
    ] {
        assert_eq!(statuses(&app, client, target).await, expected, "{who}");
    }

    let unreachable = app_asking(Some("http://127.0.0.1:9".to_owned())).await;
    let unconfigured = app_asking(None).await;
    for server in [&unreachable, &unconfigured] {
        assert_eq!(
            statuses(server, &superadmin, &plain).await,
            [StatusCode::SERVICE_UNAVAILABLE; 3]
        );
    }
    // 内部端点只挂在 idm 进程
    let internal = format!("/internal/account-platform-roles/{superadmin_id}");
    let roles = expect_json(idm.anonymous().get(&internal).await, StatusCode::OK).await;
    assert_eq!(
        roles,
        json!({ "account": { "role_names": ["superadmin"] } })
    );
    expect(app.anonymous().get(&internal).await, StatusCode::NOT_FOUND).await;
}
