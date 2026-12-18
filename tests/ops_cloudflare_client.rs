//! Cloudflare 客户端:对着本地起的假 Cloudflare 接口,看 Token 校验和 IP 段的读法。

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use baserust::features::ops::{Cloudflare as _, CloudflareClient, CloudflareToken};
use serde_json::{Value, json};
use tokio::net::TcpListener;

type Reply = dyn Fn(&str) -> Response + Send + Sync;
/// 收到的请求:路径和 Authorization 头。
type Seen = Vec<(String, Option<String>)>;

#[derive(Clone)]
struct Api {
    seen: Arc<Mutex<Seen>>,
    reply: Arc<Reply>,
}

async fn handle(State(api): State<Api>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let authorization = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    api.seen
        .lock()
        .expect("seen")
        .push((path.clone(), authorization));
    (api.reply)(&path)
}

async fn start(
    reply: impl Fn(&str) -> Response + Send + Sync + 'static,
) -> (CloudflareClient, Api) {
    let api = Api {
        seen: Arc::default(),
        reply: Arc::new(reply),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let router = Router::new().fallback(handle).with_state(api.clone());
    drop(tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    }));
    let client = CloudflareClient::try_new(&format!("http://{address}/client/v4")).expect("client");
    (client, api)
}

fn reply(status: StatusCode, body: &Value) -> Response {
    (status, axum::Json(body.clone())).into_response()
}

fn token() -> CloudflareToken {
    CloudflareToken::new("cf-token".to_owned())
}

#[tokio::test]
async fn an_active_token_is_accepted_and_sent_as_a_bearer_token() {
    let (client, api) = start(|_| {
        reply(
            StatusCode::OK,
            &json!({"success": true, "result": {"id": "t", "status": "active"}}),
        )
    })
    .await;
    assert_eq!(client.verify_token(&token()).await, Ok(()));
    let seen = api.seen.lock().expect("seen");
    assert_eq!(
        seen[0],
        (
            "/client/v4/user/tokens/verify".to_owned(),
            Some("Bearer cf-token".to_owned())
        )
    );
}

#[tokio::test]
async fn a_token_that_is_not_active_is_refused_with_its_status() {
    let (client, _api) = start(|_| {
        reply(
            StatusCode::OK,
            &json!({"success": true, "result": {"id": "t", "status": "disabled"}}),
        )
    })
    .await;
    let error = client.verify_token(&token()).await.expect_err("disabled");
    assert!(error.0.contains("disabled"), "{}", error.0);
}

#[tokio::test]
async fn a_rejected_token_carries_cloudflares_reason() {
    let (client, _api) = start(|_| {
        reply(
            StatusCode::UNAUTHORIZED,
            &json!({"success": false, "errors": [{"code": 1000, "message": "Invalid API Token"}]}),
        )
    })
    .await;
    let error = client.verify_token(&token()).await.expect_err("invalid");
    assert!(error.0.contains("Invalid API Token"), "{}", error.0);
    assert!(!error.0.contains("cf-token"), "{}", error.0);
}

#[tokio::test]
async fn ip_ranges_list_ipv4_before_ipv6_without_a_token() {
    let (client, api) = start(|_| {
        reply(
            StatusCode::OK,
            &json!({"success": true, "result": {
                "ipv4_cidrs": ["173.245.48.0/20", "103.21.244.0/22"],
                "ipv6_cidrs": ["2400:cb00::/32"],
                "etag": "x"
            }}),
        )
    })
    .await;
    assert_eq!(
        client.ip_ranges().await,
        Ok(vec![
            "173.245.48.0/20".to_owned(),
            "103.21.244.0/22".to_owned(),
            "2400:cb00::/32".to_owned()
        ])
    );
    let seen = api.seen.lock().expect("seen");
    assert_eq!(seen[0], ("/client/v4/ips".to_owned(), None));
}

#[tokio::test]
async fn an_empty_or_failed_ip_list_is_an_error() {
    let (client, _api) = start(|_| {
        reply(
            StatusCode::OK,
            &json!({"success": true, "result": {"ipv4_cidrs": [], "ipv6_cidrs": []}}),
        )
    })
    .await;
    assert!(client.ip_ranges().await.is_err());
    let (client, _api) = start(|_| reply(StatusCode::BAD_GATEWAY, &json!("<html>"))).await;
    assert!(client.ip_ranges().await.is_err());
}

#[tokio::test]
async fn an_unreachable_api_says_why() {
    let client = CloudflareClient::try_new("http://127.0.0.1:9/client/v4").expect("client");
    let error = client.ip_ranges().await.expect_err("unreachable");
    assert!(!error.0.is_empty());
}
