//! ops 的线格式 DTO(与领域类型分开,领域类型不带 serde)。闭集字段都是 Rust 枚举,前端生成的是封闭的 union。

use std::fmt;
use std::fmt::{Debug, Formatter};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::features::ops::{
    ApiKeyState, BatchStatus, BatchStep, Cdn, CdnOutcome, CertificateChange, CertificateOutcome,
    CloudflareCheck, ConnectionReport, DomainOutcome, DomainPreview, DomainStatus,
    ExistingCertificate, HttpsOutcome, InvalidInput, PanelSettingsOutput, PreviewOutput,
    PreviewSiteBatchInput, SharedCertificatePreview, SiteBatch, SiteBatchSummary, SiteChange,
    SiteOutcome, SitePreview,
};

/// 存着的面板密钥现在是什么状况。密钥本身永远不出现在响应里。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PanelApiKeyState {
    Missing,
    Set,
    /// 有密文但解不开(主密钥换过了),要重新填。
    Unreadable,
}

impl From<ApiKeyState> for PanelApiKeyState {
    fn from(state: ApiKeyState) -> Self {
        match state {
            ApiKeyState::Missing => Self::Missing,
            ApiKeyState::Set => Self::Set,
            ApiKeyState::Unreadable => Self::Unreadable,
        }
    }
}

/// 一批域名前面有没有 CDN。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteBatchCdn {
    /// 域名直接解析到跑 OpenResty 的服务器:HTTP 验证签证书。
    None,
    /// 域名在 Cloudflare 开了代理:DNS 验证签证书、新网站开真实 IP(只信任 Cloudflare 节点)、再经 Cloudflare 实测。
    Cloudflare,
}

impl From<Cdn> for SiteBatchCdn {
    fn from(value: Cdn) -> Self {
        match value {
            Cdn::None => Self::None,
            Cdn::Cloudflare => Self::Cloudflare,
        }
    }
}

impl From<SiteBatchCdn> for Cdn {
    fn from(value: SiteBatchCdn) -> Self {
        match value {
            SiteBatchCdn::None => Self::None,
            SiteBatchCdn::Cloudflare => Self::Cloudflare,
        }
    }
}

/// 经 CDN 实测的结果。没通过不算这个域名失败(域名可能还没开代理),原因在说明里。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteBatchCdnOutcome {
    Active,
    Unverified,
}

impl From<CdnOutcome> for SiteBatchCdnOutcome {
    fn from(value: CdnOutcome) -> Self {
        match value {
            CdnOutcome::Active => Self::Active,
            CdnOutcome::Unverified => Self::Unverified,
        }
    }
}

/// 测试连接时 Cloudflare API Token 的情况(校验没通过直接 409 带原因)。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CloudflareTokenCheck {
    NotConfigured,
    Verified,
}

impl From<CloudflareCheck> for CloudflareTokenCheck {
    fn from(value: CloudflareCheck) -> Self {
        match value {
            CloudflareCheck::NotConfigured => Self::NotConfigured,
            CloudflareCheck::Verified => Self::Verified,
        }
    }
}

/// 1Panel 连接设置(全系统一份)。
#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct PanelSettingsResponse {
    /// 服务端配了主密钥 `OPS_SECRET_KEY` 没有。没配时面板密钥存不了,批量建站用不了。
    pub master_key_configured: bool,
    /// 还没保存过时为空串。
    pub address: String,
    /// 只信任这张面板证书(SHA-256 指纹)。空串 = 按系统信任的机构正常校验。
    pub trusted_certificate: String,
    pub api_key_state: PanelApiKeyState,
    /// 存着的 Cloudflare API Token 的状况(Token 本身永远不出现在响应里)。
    pub cloudflare_token_state: PanelApiKeyState,
    pub https_check_host: String,
    /// 空串 = 用 Let's Encrypt 账户。
    pub acme_account_email: String,
    pub allowed_proxies: Vec<String>,
    pub updated_by: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

impl PanelSettingsResponse {
    #[must_use]
    pub fn from_output(output: PanelSettingsOutput, master_key_configured: bool) -> Self {
        Self {
            master_key_configured,
            address: output.address,
            trusted_certificate: output.trusted_certificate,
            api_key_state: output.api_key_state.into(),
            cloudflare_token_state: output.cloudflare_token_state.into(),
            https_check_host: output.https_check_host,
            acme_account_email: output.acme_account_email,
            allowed_proxies: output.allowed_proxies,
            updated_by: output.updated_by_account,
            updated_at: output.updated_at,
        }
    }
}

/// 保存 1Panel 连接设置(全量替换)。不 derive `Debug`:里面有明文密钥。
#[derive(Deserialize, ToSchema)]
pub struct UpdatePanelSettingsRequest {
    /// 面板地址,可以整段粘贴浏览器地址栏(安全入口那段路径会去掉)。
    pub address: String,
    /// 只信任这个指纹的面板证书。留空 = 正常校验;地址不是 https 时不起作用。
    #[serde(default)]
    pub trusted_certificate: String,
    /// 不传或留空 = 沿用存着的那把。
    #[serde(default)]
    pub api_key: Option<String>,
    /// Cloudflare API Token(要 Zone 读取、DNS 编辑权限),走 Cloudflare CDN 的批次用。不传或留空 = 沿用。
    #[serde(default)]
    pub cloudflare_token: Option<String>,
    /// 留空 = 用面板地址的主机。
    #[serde(default)]
    pub https_check_host: String,
    /// 用面板里哪个 ACME 账户签证书(按邮箱认)。留空 = Let's Encrypt 账户。
    #[serde(default)]
    pub acme_account_email: String,
    /// 批量建站允许的反代地址。
    pub allowed_proxies: Vec<String>,
}

impl Debug for UpdatePanelSettingsRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdatePanelSettingsRequest")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// 用存着的设置连一次面板的结果。
#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct PanelConnectionResponse {
    pub connected: bool,
    /// 用不了的原因;只在 `connected` 为 false 时有。
    pub reason: Option<String>,
    pub acme_account_email: Option<String>,
    pub http_port: Option<u16>,
    pub https_port: Option<u16>,
    /// 存着的 Cloudflare API Token 的情况;连不上面板时为空。
    pub cloudflare: Option<CloudflareTokenCheck>,
}

impl PanelConnectionResponse {
    #[must_use]
    pub fn connected(report: ConnectionReport) -> Self {
        Self {
            connected: true,
            reason: None,
            acme_account_email: Some(report.environment.acme_account_email),
            http_port: Some(report.environment.http_port),
            https_port: Some(report.environment.https_port),
            cloudflare: Some(report.cloudflare.into()),
        }
    }

    #[must_use]
    pub fn unreachable(reason: String) -> Self {
        Self {
            connected: false,
            reason: Some(reason),
            acme_account_email: None,
            http_port: None,
            https_port: None,
            cloudflare: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ReadPanelCertificateRequest {
    pub address: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct PanelCertificateResponse {
    /// SHA-256,64 位小写十六进制。
    pub fingerprint: String,
}

/// 预览一批:什么都不改,只查清面板现状。
#[derive(Debug, Deserialize, ToSchema)]
pub struct PreviewSiteBatchRequest {
    /// 原样粘贴的文字:空白、逗号、分号、顿号分隔;单独的 IP 会被跳过。
    pub domains: String,
    pub proxy: String,
    /// 已有可用证书时沿用,不重新申请(只建网站)。
    #[serde(default)]
    pub keep_certificate: bool,
    /// 这批域名前面有没有 CDN(必填)。
    pub cdn: SiteBatchCdn,
}

impl From<PreviewSiteBatchRequest> for PreviewSiteBatchInput {
    fn from(request: PreviewSiteBatchRequest) -> Self {
        batch_input(
            request.domains,
            request.proxy,
            request.keep_certificate,
            request.cdn,
        )
    }
}

/// 提交一批。内容必须和确认过的那次预览一致,面板现状变了会被拒绝(409)。
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateSiteBatchRequest {
    pub domains: String,
    pub proxy: String,
    #[serde(default)]
    pub keep_certificate: bool,
    pub cdn: SiteBatchCdn,
    /// 确认过的那次预览返回的 `fingerprint`。
    pub fingerprint: String,
}

impl CreateSiteBatchRequest {
    /// 拆成用例的输入和预览指纹。
    #[must_use]
    pub fn into_parts(self) -> (PreviewSiteBatchInput, String) {
        (
            batch_input(self.domains, self.proxy, self.keep_certificate, self.cdn),
            self.fingerprint,
        )
    }
}

fn batch_input(
    domains: String,
    proxy: String,
    keep_certificate: bool,
    cdn: SiteBatchCdn,
) -> PreviewSiteBatchInput {
    PreviewSiteBatchInput {
        domains,
        proxy,
        existing_certificate: if keep_certificate {
            ExistingCertificate::Reuse
        } else {
            ExistingCertificate::Replace
        },
        cdn: cdn.into(),
    }
}

/// 历史列表的分页(只有 offset 模式):缺省第 1 页、每页 10 条,每页最多 100 条。
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SiteBatchListQuery {
    /// 1-based。
    pub page: Option<u64>,
    pub size: Option<u64>,
}

/// 已有的网站会怎么变。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SitePreviewChange {
    /// 只挂这一个域名:整个删掉重建,目录里的文件也没了。
    Delete,
    /// 还挂着别的域名:只摘出这一个。
    Split,
}

impl From<SiteChange> for SitePreviewChange {
    fn from(value: SiteChange) -> Self {
        match value {
            SiteChange::Delete => Self::Delete,
            SiteChange::Split => Self::Split,
        }
    }
}

/// 证书会怎么变。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificatePreviewChange {
    /// 没有,新申请。
    Request,
    /// 已有可用的,重新申请一张替换。
    Replace,
    /// 已有可用的,沿用。
    Reuse,
    /// 有没签下来或已过期的记录,重新申请。
    Retry,
    /// 面板正在申请,等它的结果。
    Wait,
}

impl From<CertificateChange> for CertificatePreviewChange {
    fn from(value: CertificateChange) -> Self {
        match value {
            CertificateChange::Request => Self::Request,
            CertificateChange::Replace => Self::Replace,
            CertificateChange::Reuse => Self::Reuse,
            CertificateChange::Retry => Self::Retry,
            CertificateChange::Wait => Self::Wait,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteBatchStatus {
    Running,
    /// 每个域名都有了结果,不代表都成功。
    Completed,
    /// 没跑完就停了:服务重启,或者执行它的进程没了。
    Interrupted,
}

impl From<BatchStatus> for SiteBatchStatus {
    fn from(value: BatchStatus) -> Self {
        match value {
            BatchStatus::Running => Self::Running,
            BatchStatus::Completed => Self::Completed,
            BatchStatus::Interrupted => Self::Interrupted,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteBatchDomainStatus {
    Waiting,
    Running,
    Succeeded,
    Failed,
}

impl From<DomainStatus> for SiteBatchDomainStatus {
    fn from(value: DomainStatus) -> Self {
        match value {
            DomainStatus::Waiting => Self::Waiting,
            DomainStatus::Running => Self::Running,
            DomainStatus::Succeeded => Self::Succeeded,
            DomainStatus::Failed => Self::Failed,
        }
    }
}

/// 一个域名的三步:证书 → 网站 → HTTPS 实测。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteBatchStep {
    Certificate,
    Site,
    Https,
}

impl From<BatchStep> for SiteBatchStep {
    fn from(value: BatchStep) -> Self {
        match value {
            BatchStep::Certificate => Self::Certificate,
            BatchStep::Site => Self::Site,
            BatchStep::Https => Self::Https,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteBatchCertificateOutcome {
    Issued,
    Replaced,
    Reused,
    Failed,
}

impl From<CertificateOutcome> for SiteBatchCertificateOutcome {
    fn from(value: CertificateOutcome) -> Self {
        match value {
            CertificateOutcome::Issued => Self::Issued,
            CertificateOutcome::Replaced => Self::Replaced,
            CertificateOutcome::Reused => Self::Reused,
            CertificateOutcome::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteBatchSiteOutcome {
    Created,
    Replaced,
    Split,
    Failed,
}

impl From<SiteOutcome> for SiteBatchSiteOutcome {
    fn from(value: SiteOutcome) -> Self {
        match value {
            SiteOutcome::Created => Self::Created,
            SiteOutcome::Replaced => Self::Replaced,
            SiteOutcome::Split => Self::Split,
            SiteOutcome::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteBatchHttpsOutcome {
    Active,
    Failed,
}

impl From<HttpsOutcome> for SiteBatchHttpsOutcome {
    fn from(value: HttpsOutcome) -> Self {
        match value {
            HttpsOutcome::Active => Self::Active,
            HttpsOutcome::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct SitePreviewItem {
    pub name: String,
    pub change: SitePreviewChange,
    pub other_domains: Vec<String>,
}

impl From<SitePreview> for SitePreviewItem {
    fn from(site: SitePreview) -> Self {
        Self {
            name: site.name,
            change: site.change.into(),
            other_domains: site.other_domains,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct DomainPreviewItem {
    pub domain: String,
    /// 现在挂着这个域名的网站。
    pub sites: Vec<SitePreviewItem>,
    pub certificate: CertificatePreviewChange,
    /// 现在和哪些域名共用一张证书。
    pub shares_certificate_with: Vec<String>,
}

impl From<DomainPreview> for DomainPreviewItem {
    fn from(preview: DomainPreview) -> Self {
        Self {
            domain: preview.domain.to_string(),
            sites: preview.sites.into_iter().map(Into::into).collect(),
            certificate: preview.certificate.into(),
            shares_certificate_with: preview.shares_certificate_with,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct SharedCertificatePreviewItem {
    pub domains: Vec<String>,
    /// 还离不开它的域名。为空表示这批都成功后会删掉它。
    pub still_needed_by: Vec<String>,
}

impl From<SharedCertificatePreview> for SharedCertificatePreviewItem {
    fn from(preview: SharedCertificatePreview) -> Self {
        Self {
            domains: preview.domains,
            still_needed_by: preview.still_needed_by,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct InvalidDomainItem {
    pub raw: String,
    pub reason: String,
}

impl From<InvalidInput> for InvalidDomainItem {
    fn from(input: InvalidInput) -> Self {
        Self {
            raw: input.raw,
            reason: input.reason,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct SiteBatchPreviewResponse {
    pub proxy: String,
    pub cdn: SiteBatchCdn,
    pub domains: Vec<DomainPreviewItem>,
    pub invalid: Vec<InvalidDomainItem>,
    pub shared_certificates: Vec<SharedCertificatePreviewItem>,
    pub acme_account_email: String,
    /// 这次的输入加面板现状的摘要,提交时原样带回。
    pub fingerprint: String,
}

impl From<PreviewOutput> for SiteBatchPreviewResponse {
    fn from(output: PreviewOutput) -> Self {
        Self {
            proxy: output.proxy.to_string(),
            cdn: output.cdn.into(),
            domains: output.domains.into_iter().map(Into::into).collect(),
            invalid: output.invalid.into_iter().map(Into::into).collect(),
            shared_certificates: output
                .shared_certificates
                .into_iter()
                .map(Into::into)
                .collect(),
            acme_account_email: output.acme_account_email,
            fingerprint: output.fingerprint,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct SiteBatchDomain {
    pub domain: String,
    pub status: SiteBatchDomainStatus,
    /// 正在做的、或失败时停在的那一步。
    pub step: Option<SiteBatchStep>,
    pub certificate: Option<SiteBatchCertificateOutcome>,
    pub site: Option<SiteBatchSiteOutcome>,
    pub https: Option<SiteBatchHttpsOutcome>,
    /// 经 CDN 实测的结果;这批没走 CDN、或还没测到时为空。
    pub cdn: Option<SiteBatchCdnOutcome>,
    /// 处理中是当前动作,结束后是给人看的说明或失败原因。
    pub note: String,
}

impl From<DomainOutcome> for SiteBatchDomain {
    fn from(outcome: DomainOutcome) -> Self {
        Self {
            domain: outcome.domain.to_string(),
            status: outcome.status.into(),
            step: outcome.step.map(Into::into),
            certificate: outcome.certificate.map(Into::into),
            site: outcome.site.map(Into::into),
            https: outcome.https.map(Into::into),
            cdn: outcome.cdn.map(Into::into),
            note: outcome.note,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct SiteBatchResponse {
    pub id: Uuid,
    pub submitted_by: String,
    pub proxy: String,
    pub keep_certificate: bool,
    pub cdn: SiteBatchCdn,
    pub status: SiteBatchStatus,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// 按提交时的顺序。
    pub domains: Vec<SiteBatchDomain>,
}

impl From<SiteBatch> for SiteBatchResponse {
    fn from(batch: SiteBatch) -> Self {
        Self {
            id: batch.id,
            submitted_by: batch.submitted_by.account,
            proxy: batch.proxy.to_string(),
            keep_certificate: batch.existing_certificate == ExistingCertificate::Reuse,
            cdn: batch.cdn.into(),
            status: batch.status.into(),
            created_at: batch.created_at,
            finished_at: batch.finished_at,
            domains: batch.outcomes.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, ToSchema)]
pub struct SiteBatchSummaryItem {
    pub id: Uuid,
    pub submitted_by: String,
    pub proxy: String,
    pub cdn: SiteBatchCdn,
    pub status: SiteBatchStatus,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    pub total: i64,
    pub succeeded: i64,
    pub failed: i64,
}

impl From<SiteBatchSummary> for SiteBatchSummaryItem {
    fn from(summary: SiteBatchSummary) -> Self {
        Self {
            id: summary.id,
            submitted_by: summary.submitted_by_account,
            proxy: summary.proxy.to_string(),
            cdn: summary.cdn.into(),
            status: summary.status.into(),
            created_at: summary.created_at,
            finished_at: summary.finished_at,
            total: summary.total,
            succeeded: summary.succeeded,
            failed: summary.failed,
        }
    }
}
