use std::str::FromStr;

use super::unknown_text::UnknownText;

/// 这批域名前面有没有 CDN。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cdn {
    /// 域名直接解析到跑 `OpenResty` 的服务器。
    None,
    /// 域名在 Cloudflare 开了代理。
    Cloudflare,
}

impl Cdn {
    /// 存库与对外返回用的文本。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Cloudflare => "cloudflare",
        }
    }
}

impl FromStr for Cdn {
    type Err = UnknownText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "none" => Ok(Self::None),
            "cloudflare" => Ok(Self::Cloudflare),
            other => Err(UnknownText::new(other)),
        }
    }
}
