use std::str::FromStr;

use super::unknown_text::UnknownText;

/// 证书这一步的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateOutcome {
    /// 新签发。
    Issued,
    /// 签了新的，替换已有的。
    Replaced,
    /// 沿用已有的。
    Reused,
    /// 没拿到。
    Failed,
}

impl CertificateOutcome {
    /// 存库与对外返回用的文本。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Replaced => "replaced",
            Self::Reused => "reused",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for CertificateOutcome {
    type Err = UnknownText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "issued" => Ok(Self::Issued),
            "replaced" => Ok(Self::Replaced),
            "reused" => Ok(Self::Reused),
            "failed" => Ok(Self::Failed),
            other => Err(UnknownText::new(other)),
        }
    }
}
