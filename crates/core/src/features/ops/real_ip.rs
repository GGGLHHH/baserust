/// Cloudflare 把访客的地址放在这个请求头里。
const CLOUDFLARE_HEADER: &str = "CF-Connecting-IP";

/// 网站的「获取真实 IP」设置:只信任这些来源给的这个请求头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealIp {
    /// IP 或 CIDR。
    pub trusted_sources: Vec<String>,
    pub header: String,
}

impl RealIp {
    /// 只信任 Cloudflare 的节点(`ranges` 是它公布的 IP 段)。
    #[must_use]
    pub fn cloudflare(ranges: Vec<String>) -> Self {
        Self {
            trusted_sources: ranges,
            header: CLOUDFLARE_HEADER.to_owned(),
        }
    }
}
