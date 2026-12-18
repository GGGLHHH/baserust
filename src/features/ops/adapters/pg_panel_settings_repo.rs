use crate::features::ops::{Actor, OpsError, PanelSettings, PanelSettingsRepository, ProxyTarget};
use async_trait::async_trait;
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::repository_error;

#[derive(Debug, Clone)]
pub struct PgPanelSettingsRepo {
    pool: PgPool,
}

impl PgPanelSettingsRepo {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(FromRow)]
struct PanelSettingsRow {
    address: String,
    trusted_certificate: Option<String>,
    encrypted_api_key: Option<Vec<u8>>,
    encrypted_cloudflare_token: Option<Vec<u8>>,
    https_check_host: String,
    acme_account_email: String,
    allowed_proxies: Vec<String>,
    updated_by: Uuid,
    updated_by_account: String,
    updated_at: OffsetDateTime,
}

impl TryFrom<PanelSettingsRow> for PanelSettings {
    type Error = sqlx::Error;

    fn try_from(row: PanelSettingsRow) -> Result<Self, Self::Error> {
        Ok(Self {
            address: row
                .address
                .parse()
                .map_err(|error| repository_error::decode("address", error))?,
            trusted_certificate: row
                .trusted_certificate
                .map(|fingerprint| fingerprint.parse())
                .transpose()
                .map_err(|error| repository_error::decode("trusted_certificate", error))?,
            encrypted_api_key: row.encrypted_api_key,
            encrypted_cloudflare_token: row.encrypted_cloudflare_token,
            https_check_host: row.https_check_host,
            acme_account_email: row.acme_account_email,
            allowed_proxies: row
                .allowed_proxies
                .iter()
                .map(|proxy| proxy.parse())
                .collect::<Result<_, _>>()
                .map_err(|error| repository_error::decode("allowed_proxies", error))?,
            updated_by: Actor {
                user_id: row.updated_by,
                account: row.updated_by_account,
            },
            updated_at: row.updated_at,
        })
    }
}

#[async_trait]
impl PanelSettingsRepository for PgPanelSettingsRepo {
    #[tracing::instrument(name = "pg.panel_settings.load", skip_all)]
    async fn load(&self) -> Result<Option<PanelSettings>, OpsError> {
        let row: Option<PanelSettingsRow> = sqlx::query_as(
            "
            SELECT address, encrypted_api_key, encrypted_cloudflare_token, https_check_host,
                   acme_account_email,
                   allowed_proxies, trusted_certificate, updated_by, updated_by_account,
                   updated_at
            FROM panel_settings
            WHERE id = 1
            ",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| repository_error::from_sqlx(&error))?;
        row.map(PanelSettings::try_from)
            .transpose()
            .map_err(|error| repository_error::from_sqlx(&error))
    }

    #[tracing::instrument(name = "pg.panel_settings.save", skip_all)]
    async fn save(&self, settings: &PanelSettings) -> Result<(), OpsError> {
        let allowed_proxies: Vec<&str> = settings
            .allowed_proxies
            .iter()
            .map(ProxyTarget::as_str)
            .collect();
        sqlx::query(
            "
            INSERT INTO panel_settings (
                id, address, encrypted_api_key, https_check_host, acme_account_email,
                allowed_proxies, trusted_certificate, updated_by, updated_by_account, updated_at,
                encrypted_cloudflare_token
            ) VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT (id) DO UPDATE SET
                address = EXCLUDED.address,
                encrypted_api_key = EXCLUDED.encrypted_api_key,
                encrypted_cloudflare_token = EXCLUDED.encrypted_cloudflare_token,
                https_check_host = EXCLUDED.https_check_host,
                acme_account_email = EXCLUDED.acme_account_email,
                allowed_proxies = EXCLUDED.allowed_proxies,
                trusted_certificate = EXCLUDED.trusted_certificate,
                updated_by = EXCLUDED.updated_by,
                updated_by_account = EXCLUDED.updated_by_account,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(settings.address.as_str())
        .bind(settings.encrypted_api_key.as_deref())
        .bind(&settings.https_check_host)
        .bind(&settings.acme_account_email)
        .bind(allowed_proxies)
        .bind(
            settings
                .trusted_certificate
                .map(|fingerprint| fingerprint.to_string()),
        )
        .bind(settings.updated_by.user_id)
        .bind(&settings.updated_by.account)
        .bind(settings.updated_at)
        .bind(settings.encrypted_cloudflare_token.as_deref())
        .execute(&self.pool)
        .await
        .map_err(|error| repository_error::from_sqlx(&error))?;
        Ok(())
    }
}
