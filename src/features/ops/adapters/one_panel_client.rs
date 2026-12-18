use std::error::Error;
use std::fmt::{Debug, Formatter};
use std::time::Duration;
use std::{fmt, io};

use crate::features::ops::{
    AcmeAccount, Certificate, CertificateChallenge, CloudflareToken, DnsAccount, DomainName,
    HostingPanel, NewProxySite, OpenRestyState, PanelApiKey, PanelConnection, PanelError, PanelSite,
    RealIp, SiteDomain, SiteGroup, SiteHttps,
};
use async_trait::async_trait;
use aws_lc_rs::hmac;
use reqwest::{Client, Method, redirect};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio_rustls::rustls::Error as TlsError;
use uuid::Uuid;

use super::certificate_verifier::{CertificateVerifier, ExpectedCertificate};
use super::one_panel_response::{
    AcmeAccountItem, AppInstallCheck, CertificateItem, CreatedItem, DnsAccountItem, Envelope,
    GroupItem, PageData,
    SiteDetail, SiteDomainItem, SiteHttpsDetail, SiteItem,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 删网站、建网站时面板会等 `OpenResty` 重载完才应答，所以给得宽。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 1000;
const SUCCESS: i64 = 200;
/// 面板里 Cloudflare 这类 DNS 账户的类型名。
const CLOUDFLARE_DNS_TYPE: &str = "CloudFlare";

/// 1Panel v2 的接口客户端（在 v2.5.1 上验证过）。
///
/// 路径与请求体照 rust-tw 仓库的 `scripts/1panel-batch-site/batch_sites.py`；区别是脚本走本机的内部通道，
/// 这里走「API 接口」，每个请求带签名。
pub struct OnePanelClient {
    client: Client,
    base_url: String,
    api_key: PanelApiKey,
    certificate_policy: CertificatePolicy,
}

/// 面板证书被拒时，两种情形该做的事不一样。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertificatePolicy {
    SystemTrust,
    Pinned,
}

impl Debug for OnePanelClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnePanelClient")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl OnePanelClient {
    pub fn try_new(connection: &PanelConnection) -> Result<Self, PanelError> {
        let builder = Client::builder();
        let (builder, certificate_policy) = match connection.trusted_certificate {
            None => (builder, CertificatePolicy::SystemTrust),
            Some(fingerprint) => {
                let config =
                    CertificateVerifier::client_config(ExpectedCertificate::Exactly(fingerprint))
                        .map_err(|error| PanelError::Unreachable(error.to_string()))?;
                (
                    builder.tls_backend_preconfigured(config),
                    CertificatePolicy::Pinned,
                )
            }
        };
        let client = builder
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            // 不跟随跳转：签名头会被一起带到别的主机去。
            .redirect(redirect::Policy::none())
            // 面板在内网或本机，不该绕道代理。
            .no_proxy()
            .build()
            .map_err(|error| PanelError::Unreachable(root_cause(&error)))?;
        Ok(Self {
            client,
            base_url: format!("{}/api/v2", connection.address),
            api_key: connection.api_key.clone(),
            certificate_policy,
        })
    }

    /// 证书的问题要说清楚去哪里处理，其余的给出最里层的原因。
    fn describe(&self, error: &reqwest::Error) -> String {
        if !is_certificate_rejected(error) {
            return root_cause(error);
        }
        match self.certificate_policy {
            CertificatePolicy::SystemTrust => "面板的证书不受系统信任。如果是面板自己签的，\
                                               请到「面板设置」读取并信任这张证书"
                .to_owned(),
            CertificatePolicy::Pinned => "面板出示的不是你信任的那张证书，已拒绝连接。\
                                          面板换过证书的话，请到「面板设置」重新读取并核对"
                .to_owned(),
        }
    }

    /// 签名只证明「持有密钥」，密钥本身不上路。
    fn signature(&self, timestamp: &str) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.api_key.expose().as_bytes());
        let tag = hmac::sign(&key, format!("1panel:{timestamp}").as_bytes());
        hex::encode(tag.as_ref())
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, PanelError> {
        let timestamp = OffsetDateTime::now_utc().unix_timestamp().to_string();
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base_url))
            .header("1Panel-Token", self.signature(&timestamp))
            .header("1Panel-Timestamp", timestamp)
            .header("1Panel-Signature-Version", "hmac-sha256");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| PanelError::Unreachable(self.describe(&error)))?;
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| PanelError::Unreachable(root_cause(&error)))?;
        // 认不出来的内容不放进错误里：可能是任意一个网页。
        let envelope: Envelope =
            serde_json::from_slice(&bytes).map_err(|_error| PanelError::Unrecognised(status))?;
        if envelope.code == SUCCESS {
            Ok(envelope.data)
        } else if envelope.message.is_empty() {
            Err(PanelError::Rejected(format!(
                "面板返回错误（{}）",
                envelope.code
            )))
        } else {
            Err(PanelError::Rejected(envelope.message))
        }
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, PanelError> {
        decode(self.call(Method::GET, path, None).await?)
    }

    async fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T, PanelError> {
        decode(self.call(Method::POST, path, Some(body)).await?)
    }

    /// 不关心返回内容的请求。
    async fn send(&self, path: &str, body: &Value) -> Result<(), PanelError> {
        self.call(Method::POST, path, Some(body)).await.map(drop)
    }

    /// 把一个分页的搜索接口翻到底。
    async fn search_all<T: DeserializeOwned>(
        &self,
        path: &str,
        query: Value,
    ) -> Result<Vec<T>, PanelError> {
        let mut found = Vec::new();
        for page in 1..=MAX_PAGES {
            let mut body = query.clone();
            if let Some(fields) = body.as_object_mut() {
                fields.insert("page".to_owned(), json!(page));
                fields.insert("pageSize".to_owned(), json!(PAGE_SIZE));
            }
            let data: PageData<T> = self.post(path, &body).await?;
            let items = data.items.unwrap_or_default();
            let is_last = items.is_empty();
            found.extend(items);
            if is_last || found.len() >= data.total {
                return Ok(found);
            }
        }
        Err(PanelError::Rejected("面板返回的列表没有尽头".to_owned()))
    }
}

/// 外壳对、里面的形状不对：面板版本和这里写的不一致。
fn decode<T: DeserializeOwned>(data: Value) -> Result<T, PanelError> {
    serde_json::from_value(data).map_err(|error| {
        tracing::error!(%error, "unexpected 1panel response shape");
        PanelError::Unrecognised(200)
    })
}

/// reqwest 的错误只说「发送失败」，真正的原因（拒绝连接、超时、证书不对）在最里层。
fn root_cause(error: &dyn Error) -> String {
    let mut cause = error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    cause.to_string()
}

fn is_certificate_rejected(error: &reqwest::Error) -> bool {
    let mut cause: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(current) = cause {
        if matches!(
            current.downcast_ref(),
            Some(TlsError::InvalidCertificate(_))
        ) {
            return true;
        }
        // `io::Error` 的 `source` 会跳过它直接包着的那一个，要自己取；这里还会包不止一层。
        let wrapped = current
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref);
        cause = wrapped.map_or_else(|| current.source(), |inner| Some(inner));
    }
    false
}

fn into_all<T, U: From<T>>(items: Vec<T>) -> Vec<U> {
    items.into_iter().map(U::from).collect()
}

const fn port_or(port: u16, fallback: u16) -> u16 {
    if port == 0 { fallback } else { port }
}

#[async_trait]
impl HostingPanel for OnePanelClient {
    async fn open_resty(&self) -> Result<Option<OpenRestyState>, PanelError> {
        let check: AppInstallCheck = self
            .post(
                "/apps/installed/check",
                &json!({"key": "openresty", "name": ""}),
            )
            .await?;
        Ok(check.is_exist.then(|| OpenRestyState {
            status: check.status,
            http_port: port_or(check.http_port, 80),
            https_port: port_or(check.https_port, 443),
        }))
    }

    async fn acme_accounts(&self) -> Result<Vec<AcmeAccount>, PanelError> {
        let accounts: Vec<AcmeAccountItem> =
            self.search_all("/websites/acme/search", json!({})).await?;
        Ok(into_all(accounts))
    }

    async fn site_groups(&self) -> Result<Vec<SiteGroup>, PanelError> {
        let groups: Option<Vec<GroupItem>> = self
            .post("/groups/search", &json!({"type": "website"}))
            .await?;
        Ok(into_all(groups.unwrap_or_default()))
    }

    async fn sites(&self, name: &str) -> Result<Vec<PanelSite>, PanelError> {
        let sites: Vec<SiteItem> = self
            .search_all(
                "/websites/search",
                json!({
                    "name": name,
                    "orderBy": "created_at",
                    "order": "null",
                    "websiteGroupId": 0,
                }),
            )
            .await?;
        Ok(into_all(sites))
    }

    async fn site_domains(&self, site_id: i64) -> Result<Vec<SiteDomain>, PanelError> {
        let domains: Option<Vec<SiteDomainItem>> =
            self.get(&format!("/websites/domains/{site_id}")).await?;
        Ok(into_all(domains.unwrap_or_default()))
    }

    async fn create_proxy_site(&self, request: NewProxySite) -> Result<(), PanelError> {
        self.send(
            "/websites",
            &json!({
                "type": "proxy",
                "alias": request.alias,
                "remark": "",
                "webSiteGroupID": request.group_id,
                "domains": [{
                    "domain": request.domain.as_str(),
                    "port": request.http_port,
                    "ssl": false,
                }],
                "proxy": request.proxy.as_str(),
                "proxyType": "tcp",
                "IPV6": false,
                "enableSSL": true,
                "websiteSSLID": request.certificate_id,
                "appType": "installed",
                "appInstallID": 0,
                "appID": 0,
                "runtimeID": 0,
                "port": 0,
                "createDb": false,
                "taskID": Uuid::new_v4().to_string(),
            }),
        )
        .await
    }

    async fn delete_site(&self, site_id: i64) -> Result<(), PanelError> {
        self.send(
            "/websites/del",
            &json!({
                "id": site_id,
                "deleteApp": false,
                "deleteBackup": false,
                "forceDelete": false,
                "deleteDB": false,
            }),
        )
        .await
    }

    async fn detach_domain(&self, site_domain_id: i64) -> Result<(), PanelError> {
        self.send("/websites/domains/del", &json!({"id": site_domain_id}))
            .await
    }

    async fn rename_site(&self, site_id: i64, primary_domain: &str) -> Result<(), PanelError> {
        // 面板对这几项基本信息是整体覆盖的，其余几项要原样带上，否则会被清空。
        let detail: SiteDetail = self.get(&format!("/websites/{site_id}")).await?;
        if detail.web_site_group_id == 0 {
            return Err(PanelError::Rejected(
                "面板没有返回这个网站的分组".to_owned(),
            ));
        }
        self.send(
            "/websites/update",
            &json!({
                "id": site_id,
                "primaryDomain": primary_domain,
                "remark": detail.remark,
                "webSiteGroupID": detail.web_site_group_id,
                "IPV6": detail.ipv6,
                "favorite": detail.favorite,
            }),
        )
        .await
    }

    async fn site_https(&self, site_id: i64) -> Result<SiteHttps, PanelError> {
        let detail: SiteHttpsDetail = self.get(&format!("/websites/{site_id}/https")).await?;
        Ok(SiteHttps {
            certificate: detail
                .certificate
                .filter(|certificate| detail.enable && certificate.exists())
                .map(Certificate::from),
        })
    }

    async fn certificates(&self, domain: &str) -> Result<Vec<Certificate>, PanelError> {
        let certificates: Vec<CertificateItem> = self
            .search_all("/websites/ssl/search", json!({"domain": domain}))
            .await?;
        Ok(into_all(certificates))
    }

    async fn certificate(&self, id: i64) -> Result<Certificate, PanelError> {
        let certificate: CertificateItem = self.get(&format!("/websites/ssl/{id}")).await?;
        Ok(certificate.into())
    }

    async fn request_certificate(
        &self,
        domain: &DomainName,
        acme_account_id: i64,
        challenge: CertificateChallenge,
    ) -> Result<i64, PanelError> {
        let (provider, dns_account_id) = match challenge {
            CertificateChallenge::Http => ("http", 0),
            CertificateChallenge::Dns { dns_account_id } => ("dnsAccount", dns_account_id),
            CertificateChallenge::Other => {
                return Err(PanelError::Rejected(
                    "批量建站只用 HTTP 或 DNS 验证申请证书".to_owned(),
                ));
            }
        };
        let created: CreatedItem = self
            .post(
                "/websites/ssl",
                &json!({
                    "primaryDomain": domain.as_str(),
                    "otherDomains": "",
                    "provider": provider,
                    "acmeAccountId": acme_account_id,
                    "dnsAccountId": dns_account_id,
                    "autoRenew": true,
                    "keyType": "P256",
                    "apply": true,
                    "pushDir": false,
                    "dir": "",
                    "description": "",
                    "disableCNAME": false,
                    "skipDNS": false,
                    "nameserver1": "",
                    "nameserver2": "",
                    "execShell": false,
                    "shell": "",
                }),
            )
            .await?;
        if created.id == 0 {
            return Err(PanelError::Rejected("面板没有返回证书编号".to_owned()));
        }
        Ok(created.id)
    }

    async fn reapply_certificate(&self, id: i64) -> Result<(), PanelError> {
        self.send(
            "/websites/ssl/obtain",
            &json!({"ID": id, "nameservers": [], "skipDNSCheck": false}),
        )
        .await
    }

    async fn delete_certificate(&self, id: i64) -> Result<(), PanelError> {
        self.send("/websites/ssl/del", &json!({"ids": [id]})).await
    }

    async fn dns_accounts(&self) -> Result<Vec<DnsAccount>, PanelError> {
        let accounts: Vec<DnsAccountItem> =
            self.search_all("/websites/dns/search", json!({})).await?;
        Ok(into_all(accounts))
    }

    async fn create_cloudflare_dns_account(
        &self,
        name: &str,
        token: &CloudflareToken,
    ) -> Result<(), PanelError> {
        self.send(
            "/websites/dns",
            &json!({
                "name": name,
                "type": CLOUDFLARE_DNS_TYPE,
                "authorization": {"apiKey": token.expose()},
            }),
        )
        .await
    }

    async fn update_cloudflare_dns_account(
        &self,
        id: i64,
        name: &str,
        token: &CloudflareToken,
    ) -> Result<(), PanelError> {
        self.send(
            "/websites/dns/update",
            &json!({
                "id": id,
                "name": name,
                "type": CLOUDFLARE_DNS_TYPE,
                "authorization": {"apiKey": token.expose()},
            }),
        )
        .await
    }

    async fn enable_real_ip(&self, site_id: i64, real_ip: &RealIp) -> Result<(), PanelError> {
        // 面板按换行拆来源;请求头是它内置可选的那几个之一(CF-Connecting-IP 在内),不用 "other"。
        self.send(
            "/websites/realip/config",
            &json!({
                "websiteID": site_id,
                "open": true,
                "ipFrom": real_ip.trusted_sources.join("\n"),
                "ipHeader": real_ip.header,
                "ipOther": "",
            }),
        )
        .await
    }
}
