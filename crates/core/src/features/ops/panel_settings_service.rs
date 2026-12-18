use std::fmt;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use super::{Clock, PanelAddress, ProxyTarget};
use async_trait::async_trait;

use super::panel_access::from_cipher_error;
use super::{
    ApiKeyState, CloudflareCheck, CloudflareToken, ConnectionReport, OpsError, PanelAccess,
    PanelEnvironment, PanelSettings, PanelSettingsOutput, PanelSettingsUseCase,
    UpdatePanelSettingsInput, cloudflare_dns,
};

pub struct PanelSettingsService {
    access: PanelAccess,
    clock: Arc<dyn Clock>,
}

impl Debug for PanelSettingsService {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PanelSettingsService")
            .finish_non_exhaustive()
    }
}

impl PanelSettingsService {
    #[must_use]
    pub fn new(access: PanelAccess, clock: Arc<dyn Clock>) -> Self {
        Self { access, clock }
    }

    fn secret_state(&self, encrypted: Option<&[u8]>) -> ApiKeyState {
        match encrypted {
            None => ApiKeyState::Missing,
            Some(encrypted) if self.access.cipher().decrypt(encrypted).is_ok() => ApiKeyState::Set,
            Some(_) => ApiKeyState::Unreadable,
        }
    }

    fn output(&self, settings: PanelSettings) -> PanelSettingsOutput {
        let api_key_state = self.secret_state(settings.encrypted_api_key.as_deref());
        let cloudflare_token_state =
            self.secret_state(settings.encrypted_cloudflare_token.as_deref());
        PanelSettingsOutput {
            address: settings.address.as_str().to_owned(),
            trusted_certificate: settings
                .trusted_certificate
                .map(|fingerprint| fingerprint.to_string())
                .unwrap_or_default(),
            api_key_state,
            cloudflare_token_state,
            https_check_host: settings.https_check_host,
            acme_account_email: settings.acme_account_email,
            allowed_proxies: settings
                .allowed_proxies
                .iter()
                .map(|proxy| proxy.as_str().to_owned())
                .collect(),
            updated_by_account: Some(settings.updated_by.account),
            updated_at: Some(settings.updated_at),
        }
    }
}

#[async_trait]
impl PanelSettingsUseCase for PanelSettingsService {
    async fn get_settings(&self) -> Result<PanelSettingsOutput, OpsError> {
        Ok(self.access.repository().load().await?.map_or_else(
            || PanelSettingsOutput {
                address: String::new(),
                trusted_certificate: String::new(),
                api_key_state: ApiKeyState::Missing,
                cloudflare_token_state: ApiKeyState::Missing,
                https_check_host: String::new(),
                acme_account_email: String::new(),
                allowed_proxies: Vec::new(),
                updated_by_account: None,
                updated_at: None,
            },
            |settings| self.output(settings),
        ))
    }

    async fn update_settings(
        &self,
        input: UpdatePanelSettingsInput,
    ) -> Result<PanelSettingsOutput, OpsError> {
        let address: PanelAddress = input
            .address
            .parse()
            .map_err(OpsError::InvalidPanelAddress)?;
        let trusted_certificate = match input.trusted_certificate.trim() {
            "" => None,
            text => Some(
                text.parse()
                    .map_err(|_error| OpsError::InvalidCertificateFingerprint)?,
            ),
        }
        .filter(|_fingerprint| address.uses_https());
        let https_check_host = check_host(&input.https_check_host, &address)?;
        let mut allowed_proxies: Vec<ProxyTarget> = Vec::new();
        for raw in input.allowed_proxies {
            let proxy = raw
                .parse()
                .map_err(|reason| OpsError::InvalidProxy { raw, reason })?;
            if !allowed_proxies.contains(&proxy) {
                allowed_proxies.push(proxy);
            }
        }
        let stored = self.access.repository().load().await?;
        let encrypted_api_key = match input.api_key {
            Some(api_key) => Some(
                self.access
                    .cipher()
                    .encrypt(&api_key)
                    .map_err(from_cipher_error)?,
            ),
            None => stored
                .as_ref()
                .and_then(|stored| stored.encrypted_api_key.clone()),
        };
        let new_cloudflare_token = input.cloudflare_token;
        let encrypted_cloudflare_token = match &new_cloudflare_token {
            Some(token) => Some(self.access.encrypt_cloudflare_token(token)?),
            None => stored.and_then(|stored| stored.encrypted_cloudflare_token),
        };
        let settings = PanelSettings {
            address,
            trusted_certificate,
            encrypted_api_key,
            encrypted_cloudflare_token,
            https_check_host,
            acme_account_email: input.acme_account_email.trim().to_owned(),
            allowed_proxies,
            updated_by: input.actor,
            updated_at: self.clock.now(),
        };
        self.access.repository().save(&settings).await?;
        if let Some(token) = &new_cloudflare_token {
            self.refresh_cloudflare_account(&settings, token).await;
        }
        Ok(self.output(settings))
    }

    async fn read_certificate(&self, address: &str) -> Result<String, OpsError> {
        let address: PanelAddress = address.parse().map_err(OpsError::InvalidPanelAddress)?;
        if !address.uses_https() {
            return Err(OpsError::AddressNotHttps);
        }
        let fingerprint = self.access.presented_certificate(&address).await?;
        Ok(fingerprint.to_string())
    }

    async fn test_connection(&self) -> Result<ConnectionReport, OpsError> {
        let settings = self.access.settings().await?;
        let handles = self.access.connect(&settings)?;
        let environment =
            PanelEnvironment::inspect(handles.panel.as_ref(), &settings.acme_account_email).await?;
        let cloudflare = if settings.encrypted_cloudflare_token.is_some() {
            let token = self.access.cloudflare_token(&settings)?;
            self.access
                .cloudflare()
                .verify_token(&token)
                .await
                .map_err(|error| OpsError::Cloudflare(error.0))?;
            CloudflareCheck::Verified
        } else {
            CloudflareCheck::NotConfigured
        };
        Ok(ConnectionReport {
            environment,
            cloudflare,
        })
    }
}

impl PanelSettingsService {
    /// 面板续期证书用的是 DNS 账户里存的 Token:换了 Token 就顺手把账户也换掉。尽力而为 ——
    /// 面板连不上不影响保存设置,下一次提交走 CDN 的批次时还会再同步一次。
    async fn refresh_cloudflare_account(&self, settings: &PanelSettings, token: &CloudflareToken) {
        let refreshed = async {
            let handles = self.access.connect(settings)?;
            cloudflare_dns::refresh_account(handles.panel.as_ref(), token).await
        }
        .await;
        match refreshed {
            // 还没填面板密钥:没有能更新的地方。
            Ok(()) | Err(OpsError::NotConfigured) => {}
            Err(error) => tracing::warn!(
                %error,
                "saved the cloudflare token but could not update the panel's dns account"
            ),
        }
    }
}

/// 只要主机，不带协议、端口、路径。
fn check_host(raw: &str, address: &PanelAddress) -> Result<String, OpsError> {
    let host = raw.trim();
    if host.is_empty() {
        return Ok(address.host().to_owned());
    }
    let parsed: PanelAddress = host.parse().map_err(|_error| OpsError::InvalidCheckHost)?;
    if parsed.host().eq_ignore_ascii_case(host) {
        Ok(parsed.host().to_owned())
    } else {
        Err(OpsError::InvalidCheckHost)
    }
}
