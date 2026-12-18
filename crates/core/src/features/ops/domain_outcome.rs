use super::{
    BatchStep, CdnOutcome, CertificateOutcome, DomainName, DomainStatus, HttpsOutcome, SiteOutcome,
};

/// 一个域名的进展与结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainOutcome {
    pub domain: DomainName,
    pub status: DomainStatus,
    /// 正在做的、或失败时停在的那一步。没开始或已成功时为空。
    pub step: Option<BatchStep>,
    pub certificate: Option<CertificateOutcome>,
    pub site: Option<SiteOutcome>,
    pub https: Option<HttpsOutcome>,
    /// 经 CDN 实测的结果。这批没走 CDN、或还没测到时为空。
    pub cdn: Option<CdnOutcome>,
    /// 处理中是当前动作，结束后是给人看的说明或失败原因。
    pub note: String,
}

impl DomainOutcome {
    #[must_use]
    pub const fn waiting(domain: DomainName) -> Self {
        Self {
            domain,
            status: DomainStatus::Waiting,
            step: None,
            certificate: None,
            site: None,
            https: None,
            cdn: None,
            note: String::new(),
        }
    }

    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.status == DomainStatus::Succeeded
    }

    /// 在说明后面补一句。
    pub fn append_note(&mut self, remark: &str) {
        if !self.note.is_empty() {
            self.note.push('；');
        }
        self.note.push_str(remark);
    }

    /// 没跑完就停了：成功与失败的保持原样，其余标成失败，并写明停在哪一步。
    pub fn interrupt(&mut self) {
        let stopped_at = match (self.status, self.step) {
            (DomainStatus::Succeeded | DomainStatus::Failed, _) => return,
            (DomainStatus::Waiting, _) | (_, None) => "还没开始处理",
            (DomainStatus::Running, Some(BatchStep::Certificate)) => {
                "停在证书这一步，原有网站没有改动"
            }
            (DomainStatus::Running, Some(BatchStep::Site)) => {
                "停在切换网站这一步，请到面板确认这个域名的网站是否还在"
            }
            (DomainStatus::Running, Some(BatchStep::Https)) => "网站已建好，停在实测 HTTPS 这一步",
        };
        self.status = DomainStatus::Failed;
        self.note = format!("已中断：{stopped_at}");
    }
}
