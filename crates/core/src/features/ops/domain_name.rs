use std::fmt;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

const MAX_NAME_LENGTH: usize = 253;
const MAX_LABEL_LENGTH: usize = 63;

/// 一个可以用 HTTP 验证签证书的完整域名：小写、ASCII（中文已转成 punycode）、不带端口。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DomainName(String);

/// 一段输入为什么不能当域名用。文字直接给人看。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DomainNameError {
    #[error("是空的")]
    Empty,
    #[error("HTTP 验证不支持泛域名")]
    Wildcard,
    #[error("不要带端口")]
    HasPort,
    #[error("无法转成 punycode")]
    NotEncodable,
    #[error("域名太长")]
    TooLong,
    #[error("不是完整域名")]
    NotFullyQualified,
    #[error("格式不对")]
    Malformed,
    #[error("是 IP 地址，不是域名")]
    IpAddress,
}

impl DomainName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for DomainName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DomainName {
    type Err = DomainNameError;

    /// 接受人会粘贴的写法：大写、带协议、带路径、结尾带点。
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let lowered = text.trim().to_lowercase();
        let without_scheme = lowered
            .split_once("://")
            .filter(|(scheme, _)| is_scheme(scheme))
            .map_or(lowered.as_str(), |(_, rest)| rest);
        let host = without_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        let name = host.strip_suffix('.').unwrap_or(host);

        if name.is_empty() {
            return Err(DomainNameError::Empty);
        }
        if name.contains('*') {
            return Err(DomainNameError::Wildcard);
        }
        if name.contains(':') {
            return Err(DomainNameError::HasPort);
        }
        let name = if name.is_ascii() {
            name.to_owned()
        } else {
            idna::domain_to_ascii(name).map_err(|_error| DomainNameError::NotEncodable)?
        };
        if name.len() > MAX_NAME_LENGTH {
            return Err(DomainNameError::TooLong);
        }
        let Some((_, last_label)) = name.rsplit_once('.') else {
            return Err(DomainNameError::NotFullyQualified);
        };
        if !name.split('.').all(is_label) {
            return Err(DomainNameError::Malformed);
        }
        if last_label.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(DomainNameError::IpAddress);
        }
        Ok(Self(name))
    }
}

fn is_scheme(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_lowercase())
        && text
            .chars()
            .all(|char| char.is_ascii_alphanumeric() || matches!(char, '+' | '.' | '-'))
}

fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_LENGTH
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}
