use crate::features::ops::{
    AcmeAccount, Certificate, CertificateChallenge, CertificateStatus, DnsAccount, PanelSite,
    SiteDomain, SiteGroup, panel_time,
};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// 面板把空列表和空串都可能写成 `null`，一律当成默认值。
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// 面板所有接口共用的外壳。HTTP 状态几乎总是 200，成败看 `code`。
#[derive(Deserialize)]
pub(crate) struct Envelope {
    pub code: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub message: String,
    #[serde(default)]
    pub data: Value,
}

#[derive(Deserialize)]
#[serde(bound = "T: Deserialize<'de>")]
pub(crate) struct PageData<T> {
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub items: Option<Vec<T>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppInstallCheck {
    #[serde(default)]
    pub is_exist: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(default)]
    pub http_port: u16,
    #[serde(default)]
    pub https_port: u16,
}

#[derive(Deserialize)]
pub(crate) struct AcmeAccountItem {
    id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    r#type: String,
    #[serde(default, deserialize_with = "null_as_default")]
    email: String,
}

impl From<AcmeAccountItem> for AcmeAccount {
    fn from(item: AcmeAccountItem) -> Self {
        Self {
            id: item.id,
            kind: item.r#type,
            email: item.email,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GroupItem {
    id: i64,
    #[serde(default)]
    is_default: bool,
}

impl From<GroupItem> for SiteGroup {
    fn from(item: GroupItem) -> Self {
        Self {
            id: item.id,
            is_default: item.is_default,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SiteItem {
    id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    primary_domain: String,
    #[serde(default, deserialize_with = "null_as_default")]
    alias: String,
}

impl From<SiteItem> for PanelSite {
    fn from(item: SiteItem) -> Self {
        Self {
            id: item.id,
            primary_domain: item.primary_domain,
            alias: item.alias,
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct SiteDomainItem {
    id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    domain: String,
}

impl From<SiteDomainItem> for SiteDomain {
    fn from(item: SiteDomainItem) -> Self {
        Self {
            id: item.id,
            domain: item.domain,
        }
    }
}

/// 网站详情里，改名时要原样带回去的那几项。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SiteDetail {
    #[serde(default)]
    pub web_site_group_id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub remark: String,
    #[serde(default, rename = "IPV6")]
    pub ipv6: bool,
    #[serde(default)]
    pub favorite: bool,
}

#[derive(Deserialize)]
pub(crate) struct SiteHttpsDetail {
    #[serde(default)]
    pub enable: bool,
    #[serde(default, rename = "SSL")]
    pub certificate: Option<CertificateItem>,
}

/// 面板返回的证书里还带着私钥。这里不声明那个字段，它就不会进到我们的任何结构里。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CertificateItem {
    #[serde(default)]
    id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    primary_domain: String,
    #[serde(default, deserialize_with = "null_as_default")]
    domains: String,
    #[serde(default, deserialize_with = "null_as_default")]
    status: String,
    #[serde(default, deserialize_with = "null_as_default")]
    message: String,
    #[serde(default, deserialize_with = "null_as_default")]
    expire_date: String,
    #[serde(default, deserialize_with = "null_as_default")]
    updated_at: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pem: String,
    #[serde(default, deserialize_with = "null_as_default")]
    acme_account_id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    provider: String,
    #[serde(default, deserialize_with = "null_as_default")]
    dns_account_id: i64,
}

impl CertificateItem {
    /// 没绑证书时面板返回的是一条编号为 0 的空记录。
    pub(crate) const fn exists(&self) -> bool {
        self.id != 0
    }
}

impl From<CertificateItem> for Certificate {
    fn from(item: CertificateItem) -> Self {
        Self {
            id: item.id,
            primary_domain: item.primary_domain,
            other_domains: item.domains,
            status: CertificateStatus::from(item.status.as_str()),
            message: item.message,
            expires_at: panel_time::parse(&item.expire_date),
            updated_at: item.updated_at,
            pem: item.pem,
            acme_account_id: item.acme_account_id,
            challenge: match item.provider.as_str() {
                "http" => CertificateChallenge::Http,
                "dnsAccount" => CertificateChallenge::Dns {
                    dns_account_id: item.dns_account_id,
                },
                _ => CertificateChallenge::Other,
            },
        }
    }
}

/// 面板的 DNS 账户。授权信息(Token 等)不声明,不读进来。
#[derive(Deserialize)]
pub(crate) struct DnsAccountItem {
    #[serde(default)]
    id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    name: String,
    #[serde(default, rename = "type", deserialize_with = "null_as_default")]
    kind: String,
}

impl From<DnsAccountItem> for DnsAccount {
    fn from(item: DnsAccountItem) -> Self {
        Self {
            id: item.id,
            name: item.name,
            kind: item.kind,
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct CreatedItem {
    #[serde(default)]
    pub id: i64,
}
