use super::{CertificateFingerprint, PanelAddress, ProxyTarget};
use time::OffsetDateTime;
use uuid::Uuid;

/// 谁做的这次操作。账号名一起存：账号以后可能改名或删除，记录要看得懂。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub user_id: Uuid,
    pub account: String,
}

/// 落库的面板设置，整个系统只有一份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelSettings {
    pub address: PanelAddress,
    /// 只认这一张面板证书。`None` 表示照系统信任的机构正常校验。
    pub trusted_certificate: Option<CertificateFingerprint>,
    /// 加密后的密钥。地址可以先存，密钥后填。
    pub encrypted_api_key: Option<Vec<u8>>,
    /// 加密后的 Cloudflare API Token。只有要走 Cloudflare CDN 的批次用得到。
    pub encrypted_cloudflare_token: Option<Vec<u8>>,
    /// 实测 HTTPS 时连哪台机器。
    pub https_check_host: String,
    /// 用面板里的哪个 ACME 账户。空串表示用 Let's Encrypt 账户。
    pub acme_account_email: String,
    pub allowed_proxies: Vec<ProxyTarget>,
    pub updated_by: Actor,
    pub updated_at: OffsetDateTime,
}
