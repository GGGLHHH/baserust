//! 1Panel 客户端：对着本地起的假服务，看发出去的请求和对各种应答的处理。

use std::sync::{Arc, Mutex};

use aws_lc_rs::hmac;
use axum::Router;
use axum::body::{self, Body};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use baserust::features::ops::{
    CertificateChallenge, CertificateStatus, CloudflareToken, DomainName, HostingPanel as _,
    NewProxySite, OnePanelClient, PanelApiKey, PanelConnection, PanelError, RealIp,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::net::TcpListener;

struct Recorded {
    path: String,
    headers: HeaderMap,
    body: Value,
}

type Reply = dyn Fn(&str, &Value) -> Response + Send + Sync;

#[derive(Clone)]
struct Panel {
    requests: Arc<Mutex<Vec<Recorded>>>,
    reply: Arc<Reply>,
}

async fn handle(State(panel): State<Panel>, request: Request) -> Response {
    let (parts, payload) = request.into_parts();
    let bytes = body::to_bytes(payload, usize::MAX).await.expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let path = format!("{} {}", parts.method, parts.uri.path());
    let response = (panel.reply)(&path, &json);
    panel.requests.lock().expect("requests").push(Recorded {
        path,
        headers: parts.headers,
        body: json,
    });
    response
}

/// 起一个假面板，返回连着它的客户端。
async fn start(
    reply: impl Fn(&str, &Value) -> Response + Send + Sync + 'static,
) -> (OnePanelClient, Panel) {
    let panel = Panel {
        requests: Arc::default(),
        reply: Arc::new(reply),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let router = Router::new().fallback(handle).with_state(panel.clone());
    drop(tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    }));
    let client = OnePanelClient::try_new(&PanelConnection {
        address: address.to_string().parse().expect("address"),
        trusted_certificate: None,
        api_key: PanelApiKey::new("top-secret".to_owned()),
        https_check_host: "127.0.0.1".to_owned(),
    })
    .expect("client");
    (client, panel)
}

fn ok(data: &Value) -> Response {
    axum::Json(json!({"code": 200, "message": "", "data": data})).into_response()
}

#[tokio::test]
async fn requests_carry_the_documented_signature_and_never_the_key() {
    let (client, panel) = start(|_, _| ok(&json!({"isExist": false}))).await;
    assert_eq!(client.open_resty().await, Ok(None));

    let requests = panel.requests.lock().expect("requests");
    let request = &requests[0];
    assert_eq!(request.path, "POST /api/v2/apps/installed/check");
    let timestamp = request.headers["1panel-timestamp"].to_str().expect("text");
    let age = OffsetDateTime::now_utc().unix_timestamp()
        - timestamp.parse::<i64>().expect("unix seconds");
    assert!((0..60).contains(&age));
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"top-secret");
    let tag = hmac::sign(&key, format!("1panel:{timestamp}").as_bytes());
    assert_eq!(
        request.headers["1panel-token"].to_str().expect("text"),
        hex::encode(tag.as_ref())
    );
    for value in request.headers.values() {
        assert!(!value.to_str().unwrap_or_default().contains("top-secret"));
    }
    assert!(!format!("{client:?}").contains("top-secret"));
}

#[tokio::test]
async fn a_panel_error_code_becomes_the_panels_message() {
    let (client, _panel) = start(|_, _| {
        axum::Json(json!({"code": 500, "message": "ErrAliasIsExist", "data": null})).into_response()
    })
    .await;
    assert_eq!(
        client.delete_site(1).await,
        Err(PanelError::Rejected("ErrAliasIsExist".to_owned()))
    );
}

#[tokio::test]
async fn an_html_reply_is_unrecognised_and_its_body_is_not_in_the_error() {
    let (client, _panel) =
        start(|_, _| (StatusCode::OK, "<html>somebody else's page</html>").into_response()).await;
    let error = client.sites("").await.expect_err("html");
    assert_eq!(error, PanelError::Unrecognised(200));
    assert!(!error.to_string().contains("somebody"));
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (_, elsewhere) = start(|_, _| ok(&json!({}))).await;
    let target = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let router = Router::new().fallback(handle).with_state(elsewhere.clone());
        drop(tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve");
        }));
        format!("http://{address}/stolen")
    };
    let (client, _panel) = start(move |_, _| {
        Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(header::LOCATION, &target)
            .body(Body::empty())
            .expect("response")
    })
    .await;
    assert_eq!(
        client.open_resty().await,
        Err(PanelError::Unrecognised(307))
    );
    assert!(elsewhere.requests.lock().expect("requests").is_empty());
}

#[tokio::test]
async fn an_unreachable_panel_says_why() {
    let client = OnePanelClient::try_new(&PanelConnection {
        address: "127.0.0.1:1".parse().expect("address"),
        trusted_certificate: None,
        api_key: PanelApiKey::new("key".to_owned()),
        https_check_host: String::new(),
    })
    .expect("client");
    assert!(matches!(
        client.open_resty().await,
        Err(PanelError::Unreachable(reason)) if !reason.is_empty()
    ));
}

#[tokio::test]
async fn search_reads_every_page_and_accepts_null_lists() {
    let (client, panel) = start(|path, body| {
        if path.ends_with("/ssl/search") {
            return ok(&json!({"total": 0, "items": null}));
        }
        let page = body["page"].as_i64().expect("page");
        let count = if page == 3 { 50 } else { 100 };
        let items: Vec<Value> = (0..count)
            .map(
                |index| json!({"id": page * 1000 + index, "primaryDomain": "a.com", "alias": null}),
            )
            .collect();
        ok(&json!({"total": 250, "items": items}))
    })
    .await;
    assert_eq!(client.sites("a.com").await.expect("sites").len(), 250);
    assert_eq!(panel.requests.lock().expect("requests").len(), 3);
    assert!(
        client
            .certificates("")
            .await
            .expect("certificates")
            .is_empty()
    );
}

#[tokio::test]
async fn renaming_a_site_sends_back_everything_the_panel_would_otherwise_clear() {
    let (client, panel) = start(|_, _| {
        ok(&json!({
            "webSiteGroupId": 4, "remark": "keep me", "IPV6": false, "favorite": true
        }))
    })
    .await;
    client.rename_site(9, "b.com").await.expect("rename");
    let requests = panel.requests.lock().expect("requests");
    assert_eq!(requests[0].path, "GET /api/v2/websites/9");
    assert_eq!(requests[1].path, "POST /api/v2/websites/update");
    assert_eq!(
        requests[1].body,
        json!({
            "id": 9, "primaryDomain": "b.com", "remark": "keep me", "webSiteGroupID": 4,
            "IPV6": false, "favorite": true
        })
    );
}

#[tokio::test]
async fn a_site_with_https_switched_off_has_no_certificate() {
    let (client, _panel) = start(|path, _| {
        let enabled = path.contains("/2/");
        ok(&json!({"enable": enabled, "SSL": {"id": 5, "primaryDomain": "a.com", "domains": null}}))
    })
    .await;
    assert_eq!(client.site_https(1).await.expect("https").certificate, None);
    let bound = client.site_https(2).await.expect("https").certificate;
    assert_eq!(bound.map(|certificate| certificate.id), Some(5));
}

#[tokio::test]
async fn the_private_key_in_a_certificate_reply_goes_nowhere() {
    let (client, _panel) = start(|_, _| {
        ok(&json!({
            "id": 5, "primaryDomain": "a.com", "status": "ready", "pem": "PEM",
            "privateKey": "PRIVATE", "expireDate": "2027-03-01T00:00:00Z"
        }))
    })
    .await;
    let certificate = client.certificate(5).await.expect("certificate");
    assert_eq!(certificate.pem, "PEM");
    assert!(!format!("{certificate:?}").contains("PRIVATE"));
}
/// 各种不像话的应答：都要给出错误，不能当成功，也不能 panic。
#[tokio::test]
async fn broken_replies_never_look_like_success() {
    for (status, body, want) in [
        (200, "", PanelError::Unrecognised(200)),
        (200, "null", PanelError::Unrecognised(200)),
        (200, "[]", PanelError::Unrecognised(200)),
        (200, "{}", PanelError::Unrecognised(200)),
        (
            200,
            r#"{"code": 200, "data": {"#,
            PanelError::Unrecognised(200),
        ),
        (
            200,
            r#"{"code": "200", "data": null}"#,
            PanelError::Unrecognised(200),
        ),
        (
            502,
            "<html>bad gateway</html>",
            PanelError::Unrecognised(502),
        ),
        (
            200,
            r#"{"code": 401, "message": "expired"}"#,
            PanelError::Rejected("expired".to_owned()),
        ),
        (
            500,
            r#"{"code": 500, "message": null}"#,
            PanelError::Rejected("面板返回错误（500）".to_owned()),
        ),
    ] {
        let (client, _panel) = start(move |_, _| {
            (StatusCode::from_u16(status).expect("status"), body).into_response()
        })
        .await;
        assert_eq!(client.delete_site(1).await, Err(want.clone()), "{body}");
        assert_eq!(client.sites("").await, Err(want), "{body}");
    }
}

#[tokio::test]
async fn a_reply_of_the_wrong_shape_is_unrecognised() {
    let (client, _panel) =
        start(|_, _| ok(&json!({"isExist": true, "httpPort": 70000, "id": "x"}))).await;
    assert_eq!(
        client.open_resty().await,
        Err(PanelError::Unrecognised(200))
    );
    assert_eq!(
        client.certificate(1).await,
        Err(PanelError::Unrecognised(200))
    );
}

#[tokio::test]
async fn missing_ports_fall_back_to_the_standard_ones() {
    let (client, _panel) = start(|_, _| ok(&json!({"isExist": true, "status": "Running"}))).await;
    let state = client
        .open_resty()
        .await
        .expect("state")
        .expect("installed");
    assert_eq!((state.http_port, state.https_port), (80, 443));
}

#[tokio::test]
async fn a_list_that_lies_about_its_length_still_ends() {
    // 说有 250 条，却一条都不给。
    let (client, panel) = start(|_, _| ok(&json!({"total": 250, "items": null}))).await;
    assert_eq!(client.sites("").await, Ok(Vec::new()));
    assert_eq!(panel.requests.lock().expect("requests").len(), 1);

    // 永远还有下一页。
    let (endless, _endless_panel) =
        start(|_, _| ok(&json!({"total": 4_000_000_000_u32, "items": [{"id": 1}]}))).await;
    assert!(matches!(
        endless.sites("").await,
        Err(PanelError::Rejected(_))
    ));
}

#[tokio::test]
async fn replies_without_the_needed_number_are_refused() {
    let (client, _panel) = start(|_, _| ok(&json!({}))).await;
    let domain = "a.com".parse().expect("domain");
    assert!(matches!(
        client
            .request_certificate(&domain, 1, CertificateChallenge::Http)
            .await,
        Err(PanelError::Rejected(reason)) if reason.contains("证书编号")
    ));
    assert!(matches!(
        client.rename_site(1, "b.com").await,
        Err(PanelError::Rejected(reason)) if reason.contains("分组")
    ));
}

/// 每个改动面板的请求：发到哪、带什么。字段错一个，面板可能照收不误却做错事。
#[tokio::test]
async fn every_write_sends_exactly_what_the_script_sends() {
    let (client, panel) = start(|_, _| ok(&json!({"id": 42}))).await;
    let domain: DomainName = "a.com".parse().expect("domain");
    assert_eq!(
        client
            .request_certificate(&domain, 3, CertificateChallenge::Http)
            .await,
        Ok(42)
    );
    client.reapply_certificate(42).await.expect("reapply");
    client.delete_certificate(42).await.expect("delete");
    client.delete_site(7).await.expect("delete site");
    client.detach_domain(8).await.expect("detach");
    client
        .create_proxy_site(NewProxySite {
            domain,
            alias: "a.com-2".to_owned(),
            proxy: "127.0.0.1:8868".parse().expect("proxy"),
            certificate_id: 42,
            group_id: 5,
            http_port: 8080,
        })
        .await
        .expect("create");

    let requests = panel.requests.lock().expect("requests");
    let sent: Vec<(&str, &Value)> = requests
        .iter()
        .map(|request| (request.path.as_str(), &request.body))
        .collect();
    assert_eq!(
        sent[0],
        (
            "POST /api/v2/websites/ssl",
            &json!({
                "primaryDomain": "a.com", "otherDomains": "", "provider": "http",
                "acmeAccountId": 3, "dnsAccountId": 0, "autoRenew": true, "keyType": "P256",
                "apply": true, "pushDir": false, "dir": "", "description": "",
                "disableCNAME": false, "skipDNS": false, "nameserver1": "", "nameserver2": "",
                "execShell": false, "shell": ""
            })
        )
    );
    assert_eq!(
        sent[1..5],
        [
            (
                "POST /api/v2/websites/ssl/obtain",
                &json!({"ID": 42, "nameservers": [], "skipDNSCheck": false})
            ),
            ("POST /api/v2/websites/ssl/del", &json!({"ids": [42]})),
            (
                "POST /api/v2/websites/del",
                &json!({
                    "id": 7, "deleteApp": false, "deleteBackup": false, "forceDelete": false,
                    "deleteDB": false
                })
            ),
            ("POST /api/v2/websites/domains/del", &json!({"id": 8})),
        ]
    );
    let (path, body) = sent[5];
    assert_eq!(path, "POST /api/v2/websites");
    let mut body = body.clone();
    let task = body
        .as_object_mut()
        .and_then(|fields| fields.remove("taskID"))
        .expect("a task id");
    assert_eq!(task.as_str().map(str::len), Some(36));
    assert_eq!(
        body,
        json!({
            "type": "proxy", "alias": "a.com-2", "remark": "", "webSiteGroupID": 5,
            "domains": [{"domain": "a.com", "port": 8080, "ssl": false}],
            "proxy": "http://127.0.0.1:8868", "proxyType": "tcp", "IPV6": false,
            "enableSSL": true, "websiteSSLID": 42, "appType": "installed", "appInstallID": 0,
            "appID": 0, "runtimeID": 0, "port": 0, "createDb": false
        })
    );
}

#[tokio::test]
async fn account_group_and_domain_lists_are_read() {
    let (client, panel) = start(|path, _| {
        ok(&match path {
            "POST /api/v2/websites/acme/search" => {
                json!({"total": 1, "items": [{"id": 1, "type": "letsencrypt", "email": "x@y.z"}]})
            }
            "POST /api/v2/groups/search" => json!([{"id": 4, "isDefault": true}, {"id": 5}]),
            _ => json!([{"id": 6, "domain": "a.com"}, {"id": 7, "domain": null}]),
        })
    })
    .await;
    let accounts = client.acme_accounts().await.expect("accounts");
    assert_eq!(
        (accounts[0].kind.as_str(), accounts[0].email.as_str()),
        ("letsencrypt", "x@y.z")
    );
    let groups = client.site_groups().await.expect("groups");
    assert_eq!(
        groups
            .iter()
            .map(|group| (group.id, group.is_default))
            .collect::<Vec<_>>(),
        [(4, true), (5, false)]
    );
    let domains = client.site_domains(9).await.expect("domains");
    assert_eq!(domains[0].domain, "a.com");
    assert_eq!(domains[1].domain, "");
    let requests = panel.requests.lock().expect("requests");
    assert_eq!(requests[1].body, json!({"type": "website"}));
    assert_eq!(requests[2].path, "GET /api/v2/websites/domains/9");
}
#[tokio::test]
async fn certificates_are_listed_with_everything_the_decision_needs() {
    let (client, panel) = start(|_, _| {
        ok(&json!({"total": 2, "items": [
            {
                "id": 5, "primaryDomain": "a.com", "domains": "b.com", "status": "ready",
                "expireDate": "2027-01-01T00:00:00Z", "updatedAt": "u", "pem": "PEM",
                "acmeAccountId": 3, "provider": "http"
            },
            {
                "id": 6, "primaryDomain": "c.com", "status": "applyError", "message": "reason",
                "provider": "dnsAccount", "dnsAccountId": 9
            }
        ]}))
    })
    .await;
    let found = client.certificates("a.com").await.expect("certificates");
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].names(), ["a.com", "b.com"]);
    assert_eq!(found[0].status, CertificateStatus::Ready);
    assert!(found[0].expires_at.is_some());
    assert_eq!(found[0].acme_account_id, 3);
    assert_eq!(
        (found[1].id, found[1].message.as_str(), found[1].expires_at),
        (6, "reason", None)
    );
    assert_eq!(found[1].acme_account_id, 0, "missing means no ACME account");
    assert_eq!(found[0].challenge, CertificateChallenge::Http);
    assert_eq!(
        found[1].challenge,
        CertificateChallenge::Dns { dns_account_id: 9 }
    );
    let requests = panel.requests.lock().expect("requests");
    assert_eq!(requests[0].path, "POST /api/v2/websites/ssl/search");
    assert_eq!(requests[0].body["domain"], "a.com");
}

/// 开着 HTTPS、却没绑证书：面板给的是编号为 0 的空记录，不是 null。
#[tokio::test]
async fn an_empty_certificate_record_means_no_certificate() {
    for reply in [
        json!({"enable": true, "SSL": {"id": 0}}),
        json!({"enable": true, "SSL": null}),
        json!({}),
    ] {
        let shown = reply.to_string();
        let (client, _panel) = start(move |_, _| ok(&reply)).await;
        let https = client.site_https(1).await.expect("https");
        assert_eq!(https.certificate, None, "{shown}");
    }
}

/// 连不上时要说得出为什么，不能只有一句「发送失败」。
#[tokio::test]
async fn an_unreachable_panel_is_reported_with_the_underlying_reason() {
    let client = OnePanelClient::try_new(&PanelConnection {
        address: "127.0.0.1:1".parse().expect("address"),
        trusted_certificate: None,
        api_key: PanelApiKey::new("top-secret".to_owned()),
        https_check_host: "127.0.0.1".to_owned(),
    })
    .expect("client");
    let Err(PanelError::Unreachable(reason)) = client.sites("").await else {
        panic!("nothing listens on port 1");
    };
    assert!(reason.contains("os error"), "{reason}");
    assert!(!reason.contains("top-secret"));
}

/// 走 CDN 时用 DNS 验证:请求体和 HTTP 验证的只差验证方式与 DNS 账户。
#[tokio::test]
async fn a_dns_validated_certificate_names_the_dns_account() {
    let (client, panel) = start(|_, _| ok(&json!({"id": 42}))).await;
    let domain: DomainName = "a.com".parse().expect("domain");
    client
        .request_certificate(&domain, 3, CertificateChallenge::Http)
        .await
        .expect("http");
    client
        .request_certificate(&domain, 3, CertificateChallenge::Dns { dns_account_id: 9 })
        .await
        .expect("dns");
    let requests = panel.requests.lock().expect("requests");
    let mut expected = requests[0].body.clone();
    expected["provider"] = json!("dnsAccount");
    expected["dnsAccountId"] = json!(9);
    assert_eq!(requests[1].path, "POST /api/v2/websites/ssl");
    assert_eq!(requests[1].body, expected);
}

#[tokio::test]
async fn other_challenges_are_never_requested() {
    let (client, panel) = start(|_, _| ok(&json!({"id": 42}))).await;
    let domain: DomainName = "a.com".parse().expect("domain");
    assert!(matches!(
        client
            .request_certificate(&domain, 3, CertificateChallenge::Other)
            .await,
        Err(PanelError::Rejected(_))
    ));
    assert!(panel.requests.lock().expect("requests").is_empty());
}

#[tokio::test]
async fn cloudflare_dns_accounts_are_listed_created_and_updated() {
    let (client, panel) = start(|path, _| {
        ok(&match path {
            "POST /api/v2/websites/dns/search" => json!({"total": 2, "items": [
                {"id": 9, "name": "batch-sites-cloudflare", "type": "CloudFlare",
                 "authorization": {"apiKey": "old"}},
                {"id": 10, "name": "other", "type": "AliYun"}
            ]}),
            _ => Value::Null,
        })
    })
    .await;
    let accounts = client.dns_accounts().await.expect("accounts");
    assert_eq!(
        accounts
            .iter()
            .map(|account| (account.id, account.name.as_str(), account.kind.as_str()))
            .collect::<Vec<_>>(),
        [
            (9, "batch-sites-cloudflare", "CloudFlare"),
            (10, "other", "AliYun")
        ]
    );
    let token = CloudflareToken::new("cf-token".to_owned());
    client
        .create_cloudflare_dns_account("batch-sites-cloudflare", &token)
        .await
        .expect("create");
    client
        .update_cloudflare_dns_account(9, "batch-sites-cloudflare", &token)
        .await
        .expect("update");
    let requests = panel.requests.lock().expect("requests");
    assert_eq!(
        (requests[1].path.as_str(), &requests[1].body),
        (
            "POST /api/v2/websites/dns",
            &json!({
                "name": "batch-sites-cloudflare", "type": "CloudFlare",
                "authorization": {"apiKey": "cf-token"}
            })
        )
    );
    assert_eq!(
        (requests[2].path.as_str(), &requests[2].body),
        (
            "POST /api/v2/websites/dns/update",
            &json!({
                "id": 9, "name": "batch-sites-cloudflare", "type": "CloudFlare",
                "authorization": {"apiKey": "cf-token"}
            })
        )
    );
}

#[tokio::test]
async fn real_ip_is_switched_on_with_one_source_per_line() {
    let (client, panel) = start(|_, _| ok(&Value::Null)).await;
    let real_ip = RealIp::cloudflare(vec![
        "173.245.48.0/20".to_owned(),
        "2400:cb00::/32".to_owned(),
    ]);
    client.enable_real_ip(7, &real_ip).await.expect("real ip");
    let requests = panel.requests.lock().expect("requests");
    assert_eq!(
        (requests[0].path.as_str(), &requests[0].body),
        (
            "POST /api/v2/websites/realip/config",
            &json!({
                "websiteID": 7, "open": true, "ipFrom": "173.245.48.0/20\n2400:cb00::/32",
                "ipHeader": "CF-Connecting-IP", "ipOther": ""
            })
        )
    );
}
