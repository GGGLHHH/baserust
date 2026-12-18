use async_trait::async_trait;
use time::OffsetDateTime;

use super::{Actor, CloudflareToken, OpsError, PanelApiKey, PanelEnvironment};

/// 存着的密钥现在是什么状况。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyState {
    Missing,
    Set,
    /// 有密文但解不开，要重新填。
    Unreadable,
}

/// 给设置页看的内容，永远不含密钥。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelSettingsOutput {
    /// 还没设置过时为空串。
    pub address: String,
    /// 信任的那张面板证书的指纹。空串表示正常校验。
    pub trusted_certificate: String,
    pub api_key_state: ApiKeyState,
    pub cloudflare_token_state: ApiKeyState,
    pub https_check_host: String,
    pub acme_account_email: String,
    pub allowed_proxies: Vec<String>,
    pub updated_by_account: Option<String>,
    pub updated_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePanelSettingsInput {
    pub address: String,
    /// 只信任这个指纹的面板证书。空的表示正常校验；地址不是 https 时不起作用，存成空的。
    pub trusted_certificate: String,
    /// 空的表示不改，沿用存着的那把。
    pub api_key: Option<PanelApiKey>,
    /// 空的表示不改,沿用存着的那个。
    pub cloudflare_token: Option<CloudflareToken>,
    /// 空的表示用面板地址的主机。
    pub https_check_host: String,
    /// 空的表示用 Let's Encrypt 账户。
    pub acme_account_email: String,
    pub allowed_proxies: Vec<String>,
    pub actor: Actor,
}

/// 存着的 Cloudflare Token 校验得怎么样。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudflareCheck {
    NotConfigured,
    /// Cloudflare 认这个 Token。
    Verified,
}

/// 测试连接的结果:面板条件齐了,外加 Cloudflare Token 的情况。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionReport {
    pub environment: PanelEnvironment,
    pub cloudflare: CloudflareCheck,
}

#[async_trait]
pub trait PanelSettingsUseCase: Send + Sync {
    async fn get_settings(&self) -> Result<PanelSettingsOutput, OpsError>;

    async fn update_settings(
        &self,
        input: UpdatePanelSettingsInput,
    ) -> Result<PanelSettingsOutput, OpsError>;

    /// 读出这个地址的面板此刻出示的证书，返回它的指纹，给人核对后再决定信不信任。
    async fn read_certificate(&self, address: &str) -> Result<String, OpsError>;

    /// 用存着的设置真的连一次面板，顺带确认建站需要的条件都在;存了 Cloudflare Token 的话也校验它。
    async fn test_connection(&self) -> Result<ConnectionReport, OpsError>;
}
