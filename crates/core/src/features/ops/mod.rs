//! 运维：1Panel 面板设置与批量建站(系统所有者独占,权限 `ops:manage`)。
//!
//! 照搬 rust-tw 已在 1Panel v2.5.1 上验证过的实现:领域类型、用例、端口与内存实现在这里;
//! 1Panel 客户端、TLS 握手、密钥加密、PG 仓储在主 crate 的 `features::ops::adapters`。
//! 设计见 stack 仓库 `docs/superpowers/specs/2026-12-18-ops-1panel-design.md`。

pub mod acme_account;
mod batch_lease;
mod batch_pacer;
mod batch_plan;
mod batch_preview;
mod batch_progress;
mod batch_step;
mod cdn;
mod cdn_outcome;
mod certificate;
mod certificate_challenge;
mod certificate_fingerprint;
mod certificate_outcome;
mod certificate_status;
mod cloudflare;
mod cloudflare_dns;
mod cloudflare_token;
mod dns_account;
pub mod domain_list;
mod domain_name;
mod domain_outcome;
mod domain_status;
mod hosting_panel;
mod hosting_panel_factory;
mod https_outcome;
mod https_probe;
mod in_memory_panel_settings_repository;
mod in_memory_site_batch_repository;
mod ops_clock;
mod ops_error;
mod panel_access;
mod panel_address;
mod panel_api_key;
mod panel_environment;
mod panel_error;
mod panel_queries;
mod panel_settings;
mod panel_settings_repository;
mod panel_settings_service;
mod panel_settings_use_case;
pub mod panel_time;
mod proxy_target;
mod real_ip;
mod secret_cipher;
mod site;
mod site_batch;
mod site_batch_launcher;
mod site_batch_repository;
mod site_batch_runner;
mod site_batch_service;
mod site_batch_use_case;
mod site_outcome;
mod unknown_text;

pub use acme_account::AcmeAccount;
pub use batch_lease::BatchOwnership;
pub use batch_pacer::{BatchPacer, Pause};
pub use batch_plan::{BatchLimits, BatchPlan, CdnPlan, ExistingCertificate};
pub use batch_preview::{
    CertificateChange, DomainPreview, InvalidInput, PreviewOutput, SharedCertificatePreview,
    SiteChange, SitePreview,
};
pub use batch_progress::BatchProgress;
pub use batch_step::BatchStep;
pub use cdn::Cdn;
pub use cdn_outcome::CdnOutcome;
pub use certificate::{Certificate, CertificateState};
pub use certificate_challenge::CertificateChallenge;
pub use certificate_fingerprint::{CertificateFingerprint, CertificateFingerprintError};
pub use certificate_outcome::CertificateOutcome;
pub use certificate_status::CertificateStatus;
pub use cloudflare::{CdnError, Cloudflare};
pub use cloudflare_token::CloudflareToken;
pub use dns_account::{CLOUDFLARE_DNS_ACCOUNT, DnsAccount};
pub use domain_name::{DomainName, DomainNameError};
pub use domain_outcome::DomainOutcome;
pub use domain_status::DomainStatus;
pub use hosting_panel::{HostingPanel, NewProxySite, OpenRestyState, SiteGroup, SiteHttps};
pub use hosting_panel_factory::{HostingPanelFactory, PanelConnection, PanelHandles};
pub use https_outcome::HttpsOutcome;
pub use https_probe::{HttpsProbe, ProbeError};
pub use in_memory_panel_settings_repository::InMemoryPanelSettingsRepository;
pub use in_memory_site_batch_repository::InMemorySiteBatchRepository;
pub use ops_clock::{Clock, IdGenerator, SystemClock, UuidGenerator};
pub use ops_error::OpsError;
pub use panel_access::PanelAccess;
pub use panel_address::PanelAddress;
pub use panel_api_key::PanelApiKey;
pub use panel_environment::PanelEnvironment;
pub use panel_error::PanelError;
pub use panel_settings::{Actor, PanelSettings};
pub use panel_settings_repository::PanelSettingsRepository;
pub use panel_settings_service::PanelSettingsService;
pub use panel_settings_use_case::{
    ApiKeyState, CloudflareCheck, ConnectionReport, PanelSettingsOutput, PanelSettingsUseCase,
    UpdatePanelSettingsInput,
};
pub use proxy_target::{ProxyTarget, ProxyTargetError};
pub use real_ip::RealIp;
pub use secret_cipher::{CipherError, SecretCipher};
pub use site::{PanelSite, SiteDomain};
pub use site_batch::{BatchStatus, SiteBatch, SiteBatchSummary};
pub use site_batch_launcher::SiteBatchLauncher;
pub use site_batch_repository::SiteBatchRepository;
pub use site_batch_runner::SiteBatchRunner;
pub use site_batch_service::{SiteBatchJob, SiteBatchService};
pub use site_batch_use_case::{
    ListSiteBatchesInput, PreviewSiteBatchInput, SiteBatchUseCase, SubmitSiteBatchInput,
};
pub use site_outcome::SiteOutcome;
pub use unknown_text::UnknownText;
