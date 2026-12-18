use std::sync::{Mutex, MutexGuard};

use super::ops_clock as core_time;
use async_trait::async_trait;

use super::{OpsError, PanelSettings, PanelSettingsRepository};

/// 面板设置的内存版。
#[derive(Debug, Default)]
pub struct InMemoryPanelSettingsRepository {
    settings: Mutex<Option<PanelSettings>>,
}

impl InMemoryPanelSettingsRepository {
    fn lock(&self) -> Result<MutexGuard<'_, Option<PanelSettings>>, OpsError> {
        self.settings
            .lock()
            .map_err(|error| OpsError::Unavailable(error.to_string()))
    }
}

#[async_trait]
impl PanelSettingsRepository for InMemoryPanelSettingsRepository {
    async fn load(&self) -> Result<Option<PanelSettings>, OpsError> {
        Ok(self.lock()?.clone())
    }

    async fn save(&self, settings: &PanelSettings) -> Result<(), OpsError> {
        *self.lock()? = Some(PanelSettings {
            updated_at: core_time::truncate_to_postgres_precision(settings.updated_at),
            ..settings.clone()
        });
        Ok(())
    }
}
