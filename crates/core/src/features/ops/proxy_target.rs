use std::fmt;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

/// 规整过的反代地址，例如 `127.0.0.1:3000` → `http://127.0.0.1:3000`。
///
/// 两个写法指向同一个地址时规整后相等，「是不是在允许的清单里」按它比较。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProxyTarget(String);

/// 反代地址为什么不能用。文字直接给人看。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProxyTargetError {
    #[error("反代地址不能为空")]
    Empty,
    #[error("反代地址只支持 http:// 或 https://")]
    UnsupportedScheme,
    #[error("反代地址缺少主机名")]
    MissingHost,
    #[error("反代地址的端口必须是 1~65535 的数字")]
    InvalidPort,
    #[error("反代地址里有不支持的字符")]
    UnsupportedCharacter,
}

impl ProxyTarget {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for ProxyTarget {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ProxyTarget {
    type Err = ProxyTargetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(ProxyTargetError::Empty);
        }
        let (scheme, rest) = trimmed.split_once("://").unwrap_or(("http", trimmed));
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") {
            return Err(ProxyTargetError::UnsupportedScheme);
        }
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let mut target = format!("{scheme}://{}", normalize_authority(authority)?);
        if !path.is_empty() {
            // 面板把它原样写进 nginx 配置:分号、花括号、引号、$ 都能改变配置的含义。
            if !path.chars().all(is_path_character) {
                return Err(ProxyTargetError::UnsupportedCharacter);
            }
            target = format!("{target}/{path}");
        }
        Ok(Self(target))
    }
}

/// 校验 `主机[:端口]`，主机转成小写。
fn normalize_authority(authority: &str) -> Result<String, ProxyTargetError> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (address, rest) = bracketed
            .split_once(']')
            .ok_or(ProxyTargetError::MissingHost)?;
        let is_address = !address.is_empty()
            && address
                .chars()
                .all(|char| char.is_ascii_hexdigit() || matches!(char, ':' | '.'));
        if !is_address {
            return Err(ProxyTargetError::MissingHost);
        }
        let host = format!("[{}]", address.to_ascii_lowercase());
        if rest.is_empty() {
            return Ok(host);
        }
        return match rest.strip_prefix(':') {
            Some(digits) => Ok(format!("{host}:{}", parse_port(digits)?)),
            None => Err(ProxyTargetError::UnsupportedCharacter),
        };
    }

    let (host, digits) = authority
        .split_once(':')
        .map_or((authority, None), |(host, digits)| (host, Some(digits)));
    if host.is_empty() {
        return Err(ProxyTargetError::MissingHost);
    }
    if !host
        .chars()
        .all(|char| char.is_ascii_alphanumeric() || matches!(char, '.' | '-' | '_'))
    {
        return Err(ProxyTargetError::UnsupportedCharacter);
    }
    let host = host.to_ascii_lowercase();
    match digits {
        Some(digits) => Ok(format!("{host}:{}", parse_port(digits)?)),
        None => Ok(host),
    }
}

fn parse_port(digits: &str) -> Result<u16, ProxyTargetError> {
    // 数字解析会接受 `+80`，先卡住。
    Some(digits)
        .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
        .filter(|port| *port != 0)
        .ok_or(ProxyTargetError::InvalidPort)
}

const fn is_path_character(char: char) -> bool {
    char.is_ascii_alphanumeric() || matches!(char, '/' | '.' | '-' | '_' | '~' | '%')
}
