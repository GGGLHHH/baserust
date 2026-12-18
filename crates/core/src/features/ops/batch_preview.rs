use std::collections::HashSet;
use std::fmt::{Arguments, Write as _};

use super::{
    Cdn, Certificate, CertificateChallenge, CertificateState, DomainName, PanelAddress,
    ProxyTarget, domain_list,
};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;

use super::panel_queries::{self, Holder};
use super::{ExistingCertificate, HostingPanel, PanelEnvironment, PanelError};

/// 已有的网站会怎么变。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteChange {
    /// 只挂这一个域名：整个删掉重建，目录里的文件也没了。
    Delete,
    /// 还挂着别的域名：只摘出这一个。
    Split,
}

/// 证书会怎么变。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateChange {
    /// 没有（或只有别的 ACME 账户下没签下来的），用现在的账户新申请。
    Request,
    /// 已有可用的，重新申请一张替换。
    Replace,
    /// 已有可用的，沿用。
    Reuse,
    /// 现在这个 ACME 账户下有没签下来或已过期的记录，重新申请它。
    Retry,
    /// 面板正在申请，等它的结果。
    Wait,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SitePreview {
    pub name: String,
    pub change: SiteChange,
    pub other_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainPreview {
    pub domain: DomainName,
    pub sites: Vec<SitePreview>,
    pub certificate: CertificateChange,
    /// 现在和哪些域名共用一张证书。
    pub shares_certificate_with: Vec<String>,
}

/// 一张旧的合并证书的去留。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedCertificatePreview {
    pub domains: Vec<String>,
    /// 还离不开它的域名。为空表示这批都成功后会删掉它。
    pub still_needed_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidInput {
    pub raw: String,
    pub reason: String,
}

/// 开始之前给人确认的内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewOutput {
    pub proxy: ProxyTarget,
    /// 这批走不走 CDN(照输入回显)。
    pub cdn: Cdn,
    pub domains: Vec<DomainPreview>,
    pub invalid: Vec<InvalidInput>,
    pub shared_certificates: Vec<SharedCertificatePreview>,
    pub acme_account_email: String,
    /// 这次的输入加面板现状的摘要。提交时带回来，对不上就说明情况变了。
    pub fingerprint: String,
}

/// 已经校验过的输入。
pub(crate) struct BatchRequest<'a> {
    pub panel_address: &'a PanelAddress,
    pub domains: &'a [DomainName],
    pub proxy: &'a ProxyTarget,
    pub existing_certificate: ExistingCertificate,
    pub environment: &'a PanelEnvironment,
    pub now: OffsetDateTime,
    pub cdn: Cdn,
    /// 这批申请证书的验证方式。`None`:要用的 DNS 账户还没建,哪条旧记录都不能重试。
    pub challenge: Option<CertificateChallenge>,
    /// 走 CDN 时额外记进指纹的内容。没走 CDN 为空:指纹和以前一模一样,已经打开的预览照样能提交。
    pub cdn_snapshot: String,
}

/// 只读：查清面板现状，不改任何东西。
pub(crate) async fn build(
    panel: &dyn HostingPanel,
    request: &BatchRequest<'_>,
    invalid: Vec<domain_list::InvalidDomain>,
) -> Result<PreviewOutput, PanelError> {
    let batch: HashSet<&str> = request.domains.iter().map(DomainName::as_str).collect();
    let mut snapshot = format!(
        "panel={}\nproxy={}\nreuse={}\nacme={}\ngroup={}\nports={},{}\n",
        request.panel_address,
        request.proxy,
        request.existing_certificate == ExistingCertificate::Reuse,
        request.environment.acme_account_id,
        request.environment.site_group_id,
        request.environment.http_port,
        request.environment.https_port,
    );
    if request.cdn != Cdn::None {
        note(
            &mut snapshot,
            format_args!("cdn={}\n{}", request.cdn.as_str(), request.cdn_snapshot),
        );
    }

    let shared = panel_queries::shared_certificates(panel, &batch).await?;
    let mut shared_certificates = Vec::with_capacity(shared.len());
    for certificate in &shared {
        let still_needed_by = panel_queries::unsettled(panel, certificate, &batch).await?;
        note(
            &mut snapshot,
            format_args!("shared={}:{}", certificate.id, still_needed_by.join(",")),
        );
        shared_certificates.push(SharedCertificatePreview {
            domains: certificate.names(),
            still_needed_by,
        });
    }

    let mut domains = Vec::with_capacity(request.domains.len());
    for domain in request.domains {
        let holders = panel_queries::holders(panel, domain.as_str()).await?;
        let certificates = panel_queries::exact_certificates(panel, domain).await?;
        note(&mut snapshot, format_args!("domain={domain}"));
        for holder in &holders {
            note(
                &mut snapshot,
                format_args!("site={}:{}", holder.site.id, holder.others.join(",")),
            );
        }
        for certificate in &certificates {
            note(
                &mut snapshot,
                format_args!(
                    "certificate={}:{}",
                    certificate.id,
                    certificate.status.as_str()
                ),
            );
        }
        domains.push(DomainPreview {
            domain: domain.clone(),
            sites: holders.into_iter().map(SitePreview::from).collect(),
            certificate: certificate_change(
                &certificates,
                request.existing_certificate,
                request.now,
                request.environment.acme_account_id,
                request.challenge,
            ),
            shares_certificate_with: partners(&shared, domain),
        });
    }

    Ok(PreviewOutput {
        proxy: request.proxy.clone(),
        cdn: request.cdn,
        domains,
        invalid: invalid
            .into_iter()
            .map(|entry| InvalidInput {
                raw: entry.raw,
                reason: entry.reason.to_string(),
            })
            .collect(),
        shared_certificates,
        acme_account_email: request.environment.acme_account_email.clone(),
        fingerprint: format!("{:x}", Sha256::digest(snapshot.as_bytes())),
    })
}

impl From<Holder> for SitePreview {
    fn from(holder: Holder) -> Self {
        Self {
            name: holder.site.label().to_owned(),
            change: if holder.others.is_empty() {
                SiteChange::Delete
            } else {
                SiteChange::Split
            },
            other_domains: holder.others,
        }
    }
}

fn note(snapshot: &mut String, line: Arguments<'_>) {
    // 往 String 里写不会失败。
    if writeln!(snapshot, "{line}").is_err() {
        tracing::error!("failed to append to an in-memory string");
    }
}

/// 与执行时的优先级一致：正在申请的 > 可用的 > 现在这个 ACME 账户、这种验证方式下没签下来的。
fn certificate_change(
    certificates: &[Certificate],
    existing: ExistingCertificate,
    now: OffsetDateTime,
    acme_account_id: i64,
    challenge: Option<CertificateChallenge>,
) -> CertificateChange {
    let has = |state| {
        certificates
            .iter()
            .any(|certificate| certificate.state(now) == state)
    };
    if has(CertificateState::Pending) {
        CertificateChange::Wait
    } else if has(CertificateState::Ready) {
        match existing {
            ExistingCertificate::Replace => CertificateChange::Replace,
            ExistingCertificate::Reuse => CertificateChange::Reuse,
        }
    } else if certificates.iter().any(|certificate| {
        certificate.state(now) == CertificateState::Broken
            && certificate.acme_account_id == acme_account_id
            && Some(certificate.challenge) == challenge
    }) {
        CertificateChange::Retry
    } else {
        CertificateChange::Request
    }
}

fn partners(shared: &[Certificate], domain: &DomainName) -> Vec<String> {
    let mut partners: Vec<String> = Vec::new();
    for names in shared.iter().map(Certificate::names) {
        if names.iter().any(|name| name == domain.as_str()) {
            for name in names {
                if name != domain.as_str() && !partners.contains(&name) {
                    partners.push(name);
                }
            }
        }
    }
    partners
}
