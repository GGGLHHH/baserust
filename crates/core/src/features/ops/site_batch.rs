use std::str::FromStr;

use super::{Cdn, DomainOutcome, ProxyTarget, UnknownText};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Actor, ExistingCertificate};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchStatus {
    Running,
    /// 每个域名都有了结果，不代表都成功。
    Completed,
    /// 没跑完就停了：服务重启，或者执行它的进程没了。
    Interrupted,
}

impl BatchStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Interrupted => "interrupted",
        }
    }
}

impl FromStr for BatchStatus {
    type Err = UnknownText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "interrupted" => Ok(Self::Interrupted),
            other => Err(UnknownText::new(other)),
        }
    }
}

/// 一批建站任务。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteBatch {
    pub id: Uuid,
    pub submitted_by: Actor,
    pub proxy: ProxyTarget,
    pub existing_certificate: ExistingCertificate,
    pub cdn: Cdn,
    pub status: BatchStatus,
    pub created_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    /// 按提交时的顺序。
    pub outcomes: Vec<DomainOutcome>,
}

/// 历史列表里的一行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteBatchSummary {
    pub id: Uuid,
    pub submitted_by_account: String,
    pub proxy: ProxyTarget,
    pub cdn: Cdn,
    pub status: BatchStatus,
    pub created_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    pub total: i64,
    pub succeeded: i64,
    pub failed: i64,
}
