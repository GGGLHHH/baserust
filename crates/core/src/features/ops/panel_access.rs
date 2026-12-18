use std::fmt;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use super::{CertificateFingerprint, PanelAddress};

use super::{
    CipherError, Cloudflare, HostingPanelFactory, OpsError, PanelConnection, PanelHandles,
    PanelSettings, PanelSettingsRepository, SecretCipher,
};

/// 从「存着的设置」到「能用的面板」这一段，设置与建站两个用例共用。
#[derive(Clone)]
pub struct PanelAccess {
    repository: Arc<dyn PanelSettingsRepository>,
    cipher: Arc<dyn SecretCipher>,
    factory: Arc<dyn HostingPanelFactory>,
    cloudflare: Arc<dyn Cloudflare>,
}

impl Debug for PanelAccess {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PanelAccess").finish_non_exhaustive()
    }
}

impl PanelAccess {
    #[must_use]
    pub fn new(
        repository: Arc<dyn PanelSettingsRepository>,
        cipher: Arc<dyn SecretCipher>,
        factory: Arc<dyn HostingPanelFactory>,
        cloudflare: Arc<dyn Cloudflare>,
    ) -> Self {
        Self {
            repository,
            cipher,
            factory,
            cloudflare,
        }
    }

    pub(crate) fn cloudflare(&self) -> Arc<dyn Cloudflare> {
        Arc::clone(&self.cloudflare)
    }

    pub(crate) fn repository(&self) -> &dyn PanelSettingsRepository {
        self.repository.as_ref()
    }

    pub(crate) fn cipher(&self) -> &dyn SecretCipher {
        self.cipher.as_ref()
    }

    pub(crate) async fn settings(&self) -> Result<PanelSettings, OpsError> {
        self.repository.load().await?.ok_or(OpsError::NotConfigured)
    }

    pub(crate) async fn presented_certificate(
        &self,
        address: &PanelAddress,
    ) -> Result<CertificateFingerprint, OpsError> {
        Ok(self.factory.presented_certificate(address).await?)
    }

    pub(crate) fn connect(&self, settings: &PanelSettings) -> Result<PanelHandles, OpsError> {
        let encrypted = settings
            .encrypted_api_key
            .as_deref()
            .ok_or(OpsError::NotConfigured)?;
        let api_key = self.cipher.decrypt(encrypted).map_err(from_cipher_error)?;
        let connection = PanelConnection {
            address: settings.address.clone(),
            trusted_certificate: settings.trusted_certificate,
            api_key,
            https_check_host: settings.https_check_host.clone(),
        };
        Ok(self.factory.connect(&connection)?)
    }
}

pub(crate) fn from_cipher_error(error: CipherError) -> OpsError {
    match error {
        CipherError::MasterKeyMissing => OpsError::MasterKeyMissing,
        CipherError::Unreadable => OpsError::KeyUnreadable,
        CipherError::EncryptionFailed => OpsError::Unavailable(error.to_string()),
    }
}
