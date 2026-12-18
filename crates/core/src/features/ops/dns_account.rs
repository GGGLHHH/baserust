/// 批量建站在面板里用的那个 Cloudflare DNS 账户的名字。每次提交都把它的授权更新成当前的 Token。
pub const CLOUDFLARE_DNS_ACCOUNT: &str = "batch-sites-cloudflare";

/// 面板里的一个 DNS 账户(签证书时做 DNS 验证用)。授权信息不读出来。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAccount {
    pub id: i64,
    pub name: String,
    /// 面板的类型名,如 `CloudFlare`。
    pub kind: String,
}
