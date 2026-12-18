use std::str::FromStr;

use super::unknown_text::UnknownText;

/// 网站这一步的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteOutcome {
    /// 原来没有网站，新建了一个。
    Created,
    /// 原来有一个只挂这个域名的网站，删掉后重建。
    Replaced,
    /// 原来和别的域名挂在同一个网站上，摘出来单独建了站。
    Split,
    /// 没建成。
    Failed,
}

impl SiteOutcome {
    /// 存库与对外返回用的文本。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Replaced => "replaced",
            Self::Split => "split",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for SiteOutcome {
    type Err = UnknownText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "created" => Ok(Self::Created),
            "replaced" => Ok(Self::Replaced),
            "split" => Ok(Self::Split),
            "failed" => Ok(Self::Failed),
            other => Err(UnknownText::new(other)),
        }
    }
}
