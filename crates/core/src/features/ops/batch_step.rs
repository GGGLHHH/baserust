use std::str::FromStr;

use super::unknown_text::UnknownText;

/// 一个域名正在做、或者停在哪一步。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchStep {
    /// 拿证书。这一步不动面板上现有的网站。
    Certificate,
    /// 切换网站：撤下旧的，建新的。
    Site,
    /// 确认新网站出示的就是这张证书。
    Https,
}

impl BatchStep {
    /// 存库与对外返回用的文本。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::Site => "site",
            Self::Https => "https",
        }
    }
}

impl FromStr for BatchStep {
    type Err = UnknownText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "certificate" => Ok(Self::Certificate),
            "site" => Ok(Self::Site),
            "https" => Ok(Self::Https),
            other => Err(UnknownText::new(other)),
        }
    }
}
