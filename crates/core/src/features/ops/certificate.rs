use std::iter;

use time::OffsetDateTime;

use super::{CertificateChallenge, CertificateStatus, DomainName};

/// 面板里的一条证书记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub id: i64,
    pub primary_domain: String,
    /// 主域名之外的域名，逗号或换行分隔，面板原样返回。
    pub other_domains: String,
    pub status: CertificateStatus,
    /// 申请失败时面板给的原因。
    pub message: String,
    pub expires_at: Option<OffsetDateTime>,
    /// 面板返回的更新时间原文，只用来判断「这还是不是重新申请之前的那条结果」。
    pub updated_at: String,
    pub pem: String,
    /// 申请它用的 ACME 账户编号；上传 / 自签的证书没有（面板给 0）。
    pub acme_account_id: i64,
    /// 申请它用的验证方式。重新申请沿用它,所以重试旧记录要看它和这批的一致不一致。
    pub challenge: CertificateChallenge,
}

/// 一张证书现在能不能用。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateState {
    /// 可直接用。
    Ready,
    /// 面板正在申请。
    Pending,
    /// 需要（重新）申请：没签下来，或者过期了。
    Broken,
}

impl Certificate {
    #[must_use]
    pub fn state(&self, now: OffsetDateTime) -> CertificateState {
        match self.status {
            CertificateStatus::Applying => CertificateState::Pending,
            CertificateStatus::Ready if self.expires_at.is_none_or(|expiry| expiry > now) => {
                CertificateState::Ready
            }
            CertificateStatus::Ready
            | CertificateStatus::NotStarted
            | CertificateStatus::Failed => CertificateState::Broken,
        }
    }

    /// 这张证书包含的全部域名：主域名在前，小写、去重。
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        let others = self
            .other_domains
            .split(|char: char| char.is_whitespace() || char == ',');
        for raw in iter::once(self.primary_domain.as_str()).chain(others) {
            let name = raw.trim().to_lowercase();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// 是不是只含这一个域名的证书。
    #[must_use]
    pub fn covers_only(&self, domain: &DomainName) -> bool {
        self.names() == [domain.as_str()]
    }
}
