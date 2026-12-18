//! 运维:1Panel 面板设置与批量建站(系统所有者独占,权限 `ops:manage`)。
//!
//! **核心**(领域类型、用例、端口、内存实现)在核心 crate `crates/core/src/features/ops/`,这里按名重新导出;
//! **适配器**(`adapters/`):1Panel v2 接口客户端、TLS 握手(证书指纹校验、HTTPS 实测)、面板密钥加密、
//! PG 仓储(`ops` schema)、后台执行器的时钟 / 队列、HTTP 接口。装配在组合根 `app/ops.rs`。

pub use baserust_core::features::ops::{
    AcmeAccount, Actor, ApiKeyState, BatchLimits, BatchOwnership, BatchPacer, BatchPlan,
    BatchProgress, BatchStatus, BatchStep, CLOUDFLARE_DNS_ACCOUNT, Cdn, CdnError, CdnOutcome,
    CdnPlan, Certificate, CertificateChallenge, CertificateChange, CertificateFingerprint,
    CertificateFingerprintError, CertificateOutcome, CertificateState, CertificateStatus,
    CipherError, Clock, Cloudflare, CloudflareCheck, CloudflareToken, ConnectionReport, DnsAccount,
    DomainName, DomainNameError, DomainOutcome, DomainPreview, DomainStatus, ExistingCertificate,
    HostingPanel, HostingPanelFactory, HttpsOutcome, HttpsProbe, IdGenerator,
    InMemoryPanelSettingsRepository, InMemorySiteBatchRepository, InvalidInput,
    ListSiteBatchesInput, NewProxySite, OpenRestyState, OpsError, PanelAccess, PanelAddress,
    PanelApiKey, PanelConnection, PanelEnvironment, PanelError, PanelHandles, PanelSettings,
    PanelSettingsOutput, PanelSettingsRepository, PanelSettingsService, PanelSettingsUseCase,
    PanelSite, Pause, PreviewOutput, PreviewSiteBatchInput, ProbeError, ProxyTarget,
    ProxyTargetError, RealIp, SecretCipher, SharedCertificatePreview, SiteBatch, SiteBatchJob,
    SiteBatchLauncher, SiteBatchRepository, SiteBatchRunner, SiteBatchService, SiteBatchSummary,
    SiteBatchUseCase, SiteChange, SiteDomain, SiteGroup, SiteHttps, SiteOutcome, SitePreview,
    SubmitSiteBatchInput, SystemClock, UnknownText, UpdatePanelSettingsInput, UuidGenerator,
    acme_account, domain_list, panel_time,
};

pub mod adapters;

pub use adapters::aes_gcm_secret_cipher::AesGcmSecretCipher;
pub use adapters::channel_site_batch_launcher::ChannelSiteBatchLauncher;
pub use adapters::cloudflare_client::CloudflareClient;
pub use adapters::http::admin_router;
pub use adapters::one_panel_client::OnePanelClient;
pub use adapters::one_panel_factory::OnePanelFactory;
pub use adapters::pg_panel_settings_repo::PgPanelSettingsRepo;
pub use adapters::pg_site_batch_repo::PgSiteBatchRepo;
pub use adapters::tls_https_probe::TlsHttpsProbe;
pub use adapters::tokio_batch_pacer::TokioBatchPacer;
