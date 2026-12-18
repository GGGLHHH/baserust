use super::{
    AcmeAccount, Certificate, CertificateChallenge, CloudflareToken, DnsAccount, DomainName,
    PanelSite, ProxyTarget, RealIp, SiteDomain,
};
use async_trait::async_trait;

use super::PanelError;

/// 面板里 `OpenResty` 的状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRestyState {
    pub status: String,
    pub http_port: u16,
    pub https_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteGroup {
    pub id: i64,
    pub is_default: bool,
}

/// 一个网站的 HTTPS 设置。没开 HTTPS 时 `certificate` 为空。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteHttps {
    pub certificate: Option<Certificate>,
}

/// 新建一个绑好证书的反代网站。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProxySite {
    pub domain: DomainName,
    pub alias: String,
    pub proxy: ProxyTarget,
    pub certificate_id: i64,
    pub group_id: i64,
    pub http_port: u16,
}

/// 服务器管理面板：网站、证书都由它管。
#[async_trait]
pub trait HostingPanel: Send + Sync {
    /// 没安装时为空。
    async fn open_resty(&self) -> Result<Option<OpenRestyState>, PanelError>;

    async fn acme_accounts(&self) -> Result<Vec<AcmeAccount>, PanelError>;

    async fn site_groups(&self) -> Result<Vec<SiteGroup>, PanelError>;

    /// 名字或域名里**含有** `name` 的网站，空串是全部。要精确得再比对 [`Self::site_domains`]。
    async fn sites(&self, name: &str) -> Result<Vec<PanelSite>, PanelError>;

    async fn site_domains(&self, site_id: i64) -> Result<Vec<SiteDomain>, PanelError>;

    /// 面板接受请求就返回，网站要过一会儿才出现在列表里。
    async fn create_proxy_site(&self, request: NewProxySite) -> Result<(), PanelError>;

    async fn delete_site(&self, site_id: i64) -> Result<(), PanelError>;

    /// 把一个域名条目从它所在的网站上摘掉。
    async fn detach_domain(&self, site_domain_id: i64) -> Result<(), PanelError>;

    /// 只改列表里显示的主域名，备注、分组等保持不变。
    async fn rename_site(&self, site_id: i64, primary_domain: &str) -> Result<(), PanelError>;

    async fn site_https(&self, site_id: i64) -> Result<SiteHttps, PanelError>;

    /// 域名里**含有** `domain` 的证书，空串是全部。
    async fn certificates(&self, domain: &str) -> Result<Vec<Certificate>, PanelError>;

    async fn certificate(&self, id: i64) -> Result<Certificate, PanelError>;

    /// 新建一张只含这一个域名的证书记录并开始申请，返回它的编号。
    async fn request_certificate(
        &self,
        domain: &DomainName,
        acme_account_id: i64,
        challenge: CertificateChallenge,
    ) -> Result<i64, PanelError>;

    /// 在原记录上重新申请。
    async fn reapply_certificate(&self, id: i64) -> Result<(), PanelError>;

    /// 被网站使用中的证书面板不让删。
    async fn delete_certificate(&self, id: i64) -> Result<(), PanelError>;

    /// 面板里的 DNS 账户(不含授权信息)。
    async fn dns_accounts(&self) -> Result<Vec<DnsAccount>, PanelError>;

    async fn create_cloudflare_dns_account(
        &self,
        name: &str,
        token: &CloudflareToken,
    ) -> Result<(), PanelError>;

    /// 名字照旧,授权换成这个 Token。
    async fn update_cloudflare_dns_account(
        &self,
        id: i64,
        name: &str,
        token: &CloudflareToken,
    ) -> Result<(), PanelError>;

    /// 打开网站的「获取真实 IP」:只信任这些来源给的这个请求头。
    async fn enable_real_ip(&self, site_id: i64, real_ip: &RealIp) -> Result<(), PanelError>;
}
