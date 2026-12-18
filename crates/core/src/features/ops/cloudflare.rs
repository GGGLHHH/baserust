use async_trait::async_trait;

use super::{CloudflareToken, DomainName, ProbeError};

/// 和 Cloudflare 打交道没成功的原因,直接给人看。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CdnError(pub String);

/// Cloudflare:校验 Token、取它公布的节点 IP 段、经它访问一次域名。
#[async_trait]
pub trait Cloudflare: Send + Sync {
    /// Token 还有效(Cloudflare 认它)。
    async fn verify_token(&self, token: &CloudflareToken) -> Result<(), CdnError>;

    /// Cloudflare 节点的 IP 段(IPv4 在前),给源站的「获取真实 IP」用。
    async fn ip_ranges(&self) -> Result<Vec<String>, CdnError>;

    /// 像访客一样经 Cloudflare 访问这个域名,确认能打开(不是 52x)。
    async fn check_edge(&self, domain: &DomainName) -> Result<(), ProbeError>;
}
