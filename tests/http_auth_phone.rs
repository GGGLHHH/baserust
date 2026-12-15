//! 手机号 + 短信验证码登录的**黑盒 HTTP 验收测试**:发码(格式 / 频率)、登录即注册、同号再登是同一账号、
//! 给手机号账号设初始密码后能用用户名 + 密码登录。测试服务是零配置(`SMS_PROVIDER` 缺省 dev):不发短信,
//! 任意 6 位数字验证码都能通过,发码照常限流。只认真发出的验证码(错码 401、错满次数、过期、按号码 / IP 的
//! 日 / 时限额)由核心 `phone_login` 的单元测试覆盖。
//!
//! covers: POST /api/v1/public/auth/phone/code
//! covers: POST /api/v1/public/auth/phone/login
//! covers: POST /api/v1/frontend/auth/me/password/initial

use crate::http_support;

use http_support::{PASSWORD, TestServer, USER, expect, expect_error, expect_json};
use reqwest::StatusCode;
use serde_json::{Value, json};

const SEND_CODE: &str = "/api/v1/public/auth/phone/code";
const PHONE_LOGIN: &str = "/api/v1/public/auth/phone/login";
const INITIAL_PASSWORD: &str = "/api/v1/frontend/auth/me/password/initial";
const ME: &str = "/api/v1/frontend/auth/me";
const PHONE: &str = "+8613800000000";

/// 发码 → 204;同一号码 60 秒内再发 → 429 `rate_limited`;别的号码不受影响。
#[tokio::test]
async fn send_code_is_204_then_429_within_60_seconds() {
    let server = TestServer::start().await;
    let client = server.anonymous();
    expect(
        client
            .post_json(SEND_CODE, &json!({ "phone": PHONE }))
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    expect_error(
        client
            .post_json(SEND_CODE, &json!({ "phone": PHONE }))
            .await,
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
    )
    .await;
    expect(
        client
            .post_json(SEND_CODE, &json!({ "phone": "+8613900000000" }))
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
}

/// 手机号不是 E.164 → 422 `validation`(发码和登录都是)。
#[tokio::test]
async fn malformed_phone_is_422() {
    let server = TestServer::start().await;
    let client = server.anonymous();
    for phone in [
        "13800000000",
        "+86 13800000000",
        "+1234567",
        "+86138000000ab",
        "",
    ] {
        expect_error(
            client
                .post_json(SEND_CODE, &json!({ "phone": phone }))
                .await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
        expect_error(
            client
                .post_json(PHONE_LOGIN, &json!({ "phone": phone, "code": "123456" }))
                .await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
}

/// 同一 IP 每小时最多发 30 次(换号码也算):第 31 次 429。
#[tokio::test]
async fn one_ip_gets_at_most_30_codes_per_hour() {
    let server = TestServer::start().await;
    let client = server.anonymous();
    for i in 0..30 {
        expect(
            client
                .post_json(SEND_CODE, &json!({ "phone": format!("+86137{i:08}") }))
                .await,
            StatusCode::NO_CONTENT,
        )
        .await;
    }
    expect_error(
        client
            .post_json(SEND_CODE, &json!({ "phone": PHONE }))
            .await,
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
    )
    .await;
}

/// 验证码不是 6 位数字 → 422(5 位、7 位、带字母)。
#[tokio::test]
async fn code_must_be_six_digits() {
    let server = TestServer::start().await;
    let client = server.anonymous();
    for code in ["12345", "1234567", "12345a", ""] {
        expect_error(
            client
                .post_json(PHONE_LOGIN, &json!({ "phone": PHONE, "code": code }))
                .await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
        )
        .await;
    }
}

/// dev 下任意 6 位数字:没有账号的号码 → 200 + 新注册(`created = true`,带手机号、生成的用户名)+ 会话可用;
/// 同号再登(另一个会话、另一个验证码)→ 200、`created = false`、同一账号。
#[tokio::test]
async fn any_six_digits_register_then_log_in_the_same_account() {
    let server = TestServer::start().await;
    let client = server.anonymous();
    expect(
        client
            .post_json(SEND_CODE, &json!({ "phone": PHONE }))
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    let response = client
        .post_json(PHONE_LOGIN, &json!({ "phone": PHONE, "code": "123456" }))
        .await;
    let has_access_cookie = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|cookie| cookie.to_str().unwrap().starts_with("access_token="));
    let first = expect_json(response, StatusCode::OK).await;
    assert!(has_access_cookie, "应下发 access_token cookie");
    assert_eq!(first["created"], true, "{first}");
    assert_eq!(first["phone"], PHONE);
    assert!(
        first.get("access_token").is_none(),
        "token 不进响应体: {first}"
    );
    let username = first["username"].as_str().unwrap().to_owned();
    assert!(username.starts_with('u'), "自动生成的用户名: {username}");

    let me = expect_json(client.get(ME).await, StatusCode::OK).await;
    assert_eq!(me["id"], first["id"]);
    assert_eq!(me["phone"], PHONE);

    let again = server.anonymous();
    let second = expect_json(
        again
            .post_json(PHONE_LOGIN, &json!({ "phone": PHONE, "code": "654321" }))
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(second["created"], false, "{second}");
    assert_eq!(second["id"], first["id"], "同一个号码是同一个账号");
    assert_eq!(second["username"], username.as_str());
}

/// 手机号账号没有密码:设初始密码 → 204,之后能用(生成的)用户名 + 密码登录;再设 → 409。
/// 已经有密码的账号(seed 的 user)设初始密码 → 409;没登录 → 401。
#[tokio::test]
async fn initial_password_enables_password_login_once() {
    let server = TestServer::start().await;
    expect_error(
        server
            .anonymous()
            .post_json(INITIAL_PASSWORD, &json!({ "password": "secret1" }))
            .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    )
    .await;

    let client = server.anonymous();
    let user: Value = expect_json(
        client
            .post_json(PHONE_LOGIN, &json!({ "phone": PHONE, "code": "000000" }))
            .await,
        StatusCode::OK,
    )
    .await;
    let username = user["username"].as_str().unwrap().to_owned();
    // 还没有密码:用户名 + 任何密码都登不了
    expect_error(
        server
            .anonymous()
            .post_json(
                "/api/v1/public/auth/login",
                &json!({ "identifier": username, "password": "secret1" }),
            )
            .await,
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
    )
    .await;
    // 长度规则同注册
    expect_error(
        client
            .post_json(INITIAL_PASSWORD, &json!({ "password": "ab" }))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
    )
    .await;

    expect(
        client
            .post_json(INITIAL_PASSWORD, &json!({ "password": "secret1" }))
            .await,
        StatusCode::NO_CONTENT,
    )
    .await;
    expect(client.get(ME).await, StatusCode::OK).await;
    let by_password = server.login(&username, "secret1").await;
    let me = expect_json(by_password.get(ME).await, StatusCode::OK).await;
    assert_eq!(me["id"], user["id"]);

    expect_error(
        client
            .post_json(INITIAL_PASSWORD, &json!({ "password": "another1" }))
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
    let seeded = server.login(USER, PASSWORD).await;
    expect_error(
        seeded
            .post_json(INITIAL_PASSWORD, &json!({ "password": "another1" }))
            .await,
        StatusCode::CONFLICT,
        "conflict",
    )
    .await;
}
