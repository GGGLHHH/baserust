use std::str::FromStr;

use super::unknown_text::UnknownText;

/// 一个域名在这批任务里的状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStatus {
    /// 还没轮到。
    Waiting,
    /// 正在处理。
    Running,
    /// 全部完成。
    Succeeded,
    /// 停在某一步，原因见说明。
    Failed,
}

impl DomainStatus {
    /// 存库与对外返回用的文本。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for DomainStatus {
    type Err = UnknownText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "waiting" => Ok(Self::Waiting),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            other => Err(UnknownText::new(other)),
        }
    }
}
