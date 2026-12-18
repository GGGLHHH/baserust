use async_trait::async_trait;

use super::{OpsError, PanelSettings};

/// 面板设置的存取。只有一份：`save` 是整份覆盖。
#[async_trait]
pub trait PanelSettingsRepository: Send + Sync {
    async fn load(&self) -> Result<Option<PanelSettings>, OpsError>;

    async fn save(&self, settings: &PanelSettings) -> Result<(), OpsError>;
}
