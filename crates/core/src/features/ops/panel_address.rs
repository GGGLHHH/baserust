use std::fmt;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

use super::{ProxyTarget, ProxyTargetError};

/// 面板的地址：协议、主机、端口。
///
/// 人多半是从浏览器地址栏整段复制的，后面带着安全入口那一段路径；接口不在那下面，所以去掉。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelAddress(String);

impl PanelAddress {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn uses_https(&self) -> bool {
        self.0.starts_with("https://")
    }

    /// 没写端口时是协议的默认端口。
    #[must_use]
    pub fn port(&self) -> u16 {
        let explicit = self
            .0
            .rsplit_once(':')
            .and_then(|(_, digits)| digits.parse().ok());
        explicit.unwrap_or_else(|| if self.uses_https() { 443 } else { 80 })
    }

    /// 不带协议、端口的主机。IPv6 去掉方括号。
    #[must_use]
    pub fn host(&self) -> &str {
        let authority = self
            .0
            .split_once("://")
            .map_or(self.0.as_str(), |(_, authority)| authority);
        if let Some(bracketed) = authority.strip_prefix('[') {
            return bracketed
                .split_once(']')
                .map_or(bracketed, |(address, _)| address);
        }
        authority
            .split_once(':')
            .map_or(authority, |(host, _)| host)
    }
}

impl Display for PanelAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PanelAddress {
    type Err = ProxyTargetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        let (scheme, rest) = trimmed.split_once("://").unwrap_or(("http", trimmed));
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let target: ProxyTarget = format!("{scheme}://{authority}").parse()?;
        Ok(Self(target.as_str().to_owned()))
    }
}
