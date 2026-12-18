use std::str::FromStr;

use super::unknown_text::UnknownText;

/// 经 CDN 实测的结果。没通过不算这个域名失败:域名可能还没在 CDN 上开代理。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdnOutcome {
    /// 经 CDN 访问得到。
    Active,
    /// 经 CDN 没访问通,原因写在说明里。
    Unverified,
}

impl CdnOutcome {
    /// 存库与对外返回用的文本。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Unverified => "unverified",
        }
    }
}

impl FromStr for CdnOutcome {
    type Err = UnknownText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "active" => Ok(Self::Active),
            "unverified" => Ok(Self::Unverified),
            other => Err(UnknownText::new(other)),
        }
    }
}
