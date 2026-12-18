//! 运维(1Panel 面板设置与批量建站)的**黑盒 HTTP 验收测试**:鉴权(系统所有者独占)、主密钥没配 / 配了的两种状态、
//! 输入校验、面板连不上时的表现。真面板上的建站流程由核心的假面板测试和本机 1Panel 实测覆盖(见 docs/ops-1panel.md)。
//!
//! covers: GET /api/v1/admin/ops/panel-settings
//! covers: PUT /api/v1/admin/ops/panel-settings
//! covers: POST /api/v1/admin/ops/panel-settings/test
//! covers: POST /api/v1/admin/ops/panel-settings/certificate
//! covers: POST /api/v1/admin/ops/site-batches/preview
//! covers: POST /api/v1/admin/ops/site-batches
//! covers: GET /api/v1/admin/ops/site-batches
//! covers: GET /api/v1/admin/ops/site-batches/{id}

use crate::http_support;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use baserust::app::ops::OpsServices;
use baserust::infra::config::Config;
use http_support::{
    ADMIN, OWNER, PASSWORD, SUPERADMIN, TestServer, expect, expect_error, expect_json,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

const SETTINGS: &str = "/api/v1/admin/ops/panel-settings";
const TEST: &str = "/api/v1/admin/ops/panel-settings/test";
const CERTIFICATE: &str = "/api/v1/admin/ops/panel-settings/certificate";
const PREVIEW: &str = "/api/v1/admin/ops/site-batches/preview";
const BATCHES: &str = "/api/v1/admin/ops/site-batches";
/// 没人监听的端口(discard):连面板一定失败。
const DEAD_PANEL: &str = "http://127.0.0.1:9";
const API_KEY: &str = "panel-api-key-for-tests";

/// 配了主密钥的服务(其余照默认的内存装配)。
async fn server_with_master_key() -> TestServer {
    let config = Config {
        ops_secret_key: Some(STANDARD.encode([42_u8; 32])),
        ..Config::default()
    };
    TestServer::start_with(|state| {
        state.ops = OpsServices::try_new(&config, None).unwrap().0;
    })
    .await
}

fn settings_body(api_key: Option<&str>) -> Value {
    json!({
        "address": DEAD_PANEL,
        "api_key": api_key,
        "allowed_proxies": ["127.0.0.1:8868"],
    })
}

fn batch_body() -> Value {
    json!({
        "domains": "a.example.com, b.example.com",
        "proxy": "127.0.0.1:8868",
        "cdn": "none",
    })
}

/// 八个接口都只给系统所有者:未登录 401,租户管理员、超管都 403(超管也拿不到、授不出 ops:manage)。
#[tokio::test]
async fn every_ops_endpoint_is_owner_only() {
    let server = TestServer::start().await;
    let admin = server.login_admin(ADMIN, PASSWORD).await;
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;
    let id = Uuid::now_v7();
    let endpoints: Vec<(Method, String, Option<Value>)> = vec![
        (Method::GET, SETTINGS.to_owned(), None),
        (Method::PUT, SETTINGS.to_owned(), Some(settings_body(None))),
        (Method::POST, TEST.to_owned(), None),
        (
            Method::POST,
            CERTIFICATE.to_owned(),
            Some(json!({"address": "https://127.0.0.1:9"})),
        ),
        (Method::POST, PREVIEW.to_owned(), Some(batch_body())),
        (
            Method::POST,
            BATCHES.to_owned(),
            Some(
                json!({"domains": "a.example.com", "proxy": "127.0.0.1:8868", "cdn": "none", "fingerprint": "x"}),
            ),
        ),
        (Method::GET, BATCHES.to_owned(), None),
        (Method::GET, format!("{BATCHES}/{id}"), None),
    ];
    for (method, path, body) in &endpoints {
        let send = |client: &http_support::Client| {
            let request = client.request(method.clone(), path);
            match body {
                Some(body) => request.json(body),
                None => request,
            }
            .send()
        };
        expect(
            send(&server.anonymous()).await.unwrap(),
            StatusCode::UNAUTHORIZED,
        )
        .await;
        expect(send(&admin).await.unwrap(), StatusCode::FORBIDDEN).await;
        expect(send(&superadmin).await.unwrap(), StatusCode::FORBIDDEN).await;
    }
    let owner = server.login_admin(OWNER, PASSWORD).await;
    expect(owner.get(SETTINGS).await, StatusCode::OK).await;
    expect(owner.get(BATCHES).await, StatusCode::OK).await;
}

/// 没配主密钥:设置页看得到「未启用」;地址、白名单照样能存,存面板密钥 409。
#[tokio::test]
async fn without_master_key_the_panel_key_cannot_be_stored() {
    let server = TestServer::start().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let settings = expect_json(owner.get(SETTINGS).await, StatusCode::OK).await;
    assert_eq!(settings["master_key_configured"], false, "{settings}");
    assert_eq!(settings["api_key_state"], "missing", "{settings}");
    assert_eq!(settings["address"], "", "{settings}");

    expect_error(
        owner
            .put_json(SETTINGS, &settings_body(Some(API_KEY)))
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    let saved = expect_json(
        owner.put_json(SETTINGS, &settings_body(None)).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(saved["address"], DEAD_PANEL, "{saved}");
    assert_eq!(
        saved["allowed_proxies"],
        json!(["http://127.0.0.1:8868"]),
        "{saved}"
    );
    assert_eq!(saved["updated_by"], OWNER, "{saved}");
    // 没有密钥就连不了面板
    expect_error(
        owner.post_empty(TEST).await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    expect_error(
        owner.post_json(PREVIEW, &batch_body()).await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
}

/// 配了主密钥:密钥存下来只回状态,任何响应里都没有它;留空 = 沿用。
#[tokio::test]
async fn panel_key_is_stored_encrypted_and_never_returned() {
    let server = server_with_master_key().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let saved = expect(
        owner
            .put_json(SETTINGS, &settings_body(Some(API_KEY)))
            .await,
        StatusCode::OK,
    )
    .await;
    assert!(!saved.contains(API_KEY), "响应里不能有密钥: {saved}");
    let saved: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(saved["master_key_configured"], true, "{saved}");
    assert_eq!(saved["api_key_state"], "set", "{saved}");

    // 再存一次不带密钥:沿用
    let kept = expect_json(
        owner.put_json(SETTINGS, &settings_body(None)).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(kept["api_key_state"], "set", "{kept}");
    let read = expect(owner.get(SETTINGS).await, StatusCode::OK).await;
    assert!(!read.contains(API_KEY), "{read}");
}

/// 输入不对是 422:地址、证书指纹、检测主机、反代地址;明文地址读不了证书。
#[tokio::test]
async fn invalid_settings_are_rejected() {
    let server = server_with_master_key().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    for body in [
        json!({"address": "ftp://panel", "allowed_proxies": []}),
        json!({"address": "https://panel:8443", "trusted_certificate": "zz", "allowed_proxies": []}),
        json!({"address": DEAD_PANEL, "https_check_host": "https://host/", "allowed_proxies": []}),
        json!({"address": DEAD_PANEL, "allowed_proxies": ["127.0.0.1:8868;"]}),
    ] {
        expect_error(
            owner.put_json(SETTINGS, &body).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
    expect_error(
        owner
            .post_json(CERTIFICATE, &json!({"address": DEAD_PANEL}))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
    )
    .await;
    // https 但连不上:409,原因写给人看
    expect_error(
        owner
            .post_json(CERTIFICATE, &json!({"address": "https://127.0.0.1:9"}))
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
}

/// 面板连不上:测试连接是 200 + connected=false + 原因;预览 409。批次的输入校验先于连面板。
#[tokio::test]
async fn unreachable_panel_is_reported() {
    let server = server_with_master_key().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    expect(
        owner
            .put_json(SETTINGS, &settings_body(Some(API_KEY)))
            .await,
        StatusCode::OK,
    )
    .await;
    let result = expect_json(owner.post_empty(TEST).await, StatusCode::OK).await;
    assert_eq!(result["connected"], false, "{result}");
    assert_eq!(result["cloudflare"], Value::Null, "{result}");
    assert!(
        result["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{result}"
    );

    expect_error(
        owner.post_json(PREVIEW, &batch_body()).await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    // 没有可用的域名 / 反代地址不在白名单:422,不用连面板
    for body in [
        json!({"domains": "1.2.3.4 *.example.com", "proxy": "127.0.0.1:8868", "cdn": "none"}),
        json!({"domains": "a.example.com", "proxy": "127.0.0.1:9999", "cdn": "none"}),
    ] {
        expect_error(
            owner.post_json(PREVIEW, &body).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
    let too_many: Vec<String> = (0..101).map(|i| format!("d{i}.example.com")).collect();
    expect_error(
        owner
            .post_json(
                PREVIEW,
                &json!({"domains": too_many.join(" "), "proxy": "127.0.0.1:8868", "cdn": "none"}),
            )
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
    )
    .await;
    expect_error(
        owner
            .post_json(
                BATCHES,
                &json!({"domains": "a.example.com", "proxy": "127.0.0.1:8868", "cdn": "none", "fingerprint": "x"}),
            )
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
}

/// 历史:空列表是一页 offset 分页;没有的批次 404。
#[tokio::test]
async fn batch_history_is_paged_and_unknown_batch_is_404() {
    let server = TestServer::start().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let page = expect_json(
        owner.get(&format!("{BATCHES}?page=1&size=5")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["items"], json!([]), "{page}");
    assert_eq!(page["page_info"]["mode"], "offset", "{page}");
    assert_eq!(page["page_info"]["size"], 5, "{page}");
    assert_eq!(page["page_info"]["total"], 0, "{page}");
    expect_error(
        owner.get(&format!("{BATCHES}/{}", Uuid::now_v7())).await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
}

const CLOUDFLARE_TOKEN: &str = "cloudflare-token-for-tests";

/// Cloudflare API Token 和面板密钥一样:只回状态,任何响应里都没有它;留空 = 沿用。
#[tokio::test]
async fn cloudflare_token_is_stored_and_never_returned() {
    let server = server_with_master_key().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let before = expect_json(owner.get(SETTINGS).await, StatusCode::OK).await;
    assert_eq!(before["cloudflare_token_state"], "missing", "{before}");
    let mut body = settings_body(Some(API_KEY));
    body["cloudflare_token"] = json!(CLOUDFLARE_TOKEN);
    let saved = expect(owner.put_json(SETTINGS, &body).await, StatusCode::OK).await;
    assert!(!saved.contains(CLOUDFLARE_TOKEN), "{saved}");
    let saved: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(saved["cloudflare_token_state"], "set", "{saved}");
    let kept = expect_json(
        owner.put_json(SETTINGS, &settings_body(None)).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(kept["cloudflare_token_state"], "set", "{kept}");
    let read = expect(owner.get(SETTINGS).await, StatusCode::OK).await;
    assert!(!read.contains(CLOUDFLARE_TOKEN), "{read}");
}

/// 一批要说清楚走不走 CDN(缺了 400);要走 Cloudflare 却没存 Token 是 409(不用连面板就知道)。
#[tokio::test]
async fn a_batch_says_whether_it_goes_through_a_cdn() {
    let server = server_with_master_key().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    expect(
        owner
            .put_json(SETTINGS, &settings_body(Some(API_KEY)))
            .await,
        StatusCode::OK,
    )
    .await;
    for cdn in [Value::Null, json!("akamai")] {
        let mut body = batch_body();
        body["cdn"] = cdn;
        // 请求体反序列化不了(缺必填 / 不认识的值)是 400,和其它接口一致。
        expect_error(
            owner.post_json(PREVIEW, &body).await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        )
        .await;
    }
    let mut body = batch_body();
    body["cdn"] = json!("cloudflare");
    let refused = expect(owner.post_json(PREVIEW, &body).await, StatusCode::CONFLICT).await;
    assert!(refused.contains("Cloudflare API Token"), "{refused}");
}
