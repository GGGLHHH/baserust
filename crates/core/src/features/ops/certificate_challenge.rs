/// 申请证书时怎么向 ACME 证明域名归自己管。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateChallenge {
    /// HTTP 验证:验证请求要能到达跑着 `OpenResty` 的服务器。
    Http,
    /// DNS 验证:用面板里的这个 DNS 账户加 TXT 记录,前面有 CDN 也不受影响。
    Dns {
        /// 面板里 DNS 账户的编号。
        dns_account_id: i64,
    },
    /// 上传、自签、手动 DNS 等:批量建站不会重新申请它。
    Other,
}
