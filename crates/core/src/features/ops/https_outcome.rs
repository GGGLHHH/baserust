use std::str::FromStr;

use super::unknown_text::UnknownText;

/// 实测 HTTPS 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpsOutcome {
    /// 对外出示的就是这次绑定的证书。
    Active,
    /// 没通过。
    Failed,
}

impl HttpsOutcome {
    /// 存库与对外返回用的文本。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for HttpsOutcome {
    type Err = UnknownText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "active" => Ok(Self::Active),
            "failed" => Ok(Self::Failed),
            other => Err(UnknownText::new(other)),
        }
    }
}
