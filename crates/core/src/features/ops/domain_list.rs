//! 把一段粘贴进来的文字拆成域名。

use std::collections::HashSet;
use std::net::IpAddr;

use super::{DomainName, DomainNameError};

/// 拆分结果：能用的去重、保持输入顺序；不能用的带上原文和原因。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedDomains {
    pub valid: Vec<DomainName>,
    pub invalid: Vec<InvalidDomain>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidDomain {
    pub raw: String,
    pub reason: DomainNameError,
}

/// 空白、逗号、分号、顿号（含全角）都算分隔符。
///
/// 单独的 IP 直接跳过，不算错：常见的是从表格里连「域名 + IP」一起复制过来。
#[must_use]
pub fn parse(text: &str) -> ParsedDomains {
    let mut parsed = ParsedDomains::default();
    let mut seen = HashSet::new();
    let mut seen_invalid = HashSet::new();
    let entries = text
        .split(|char: char| char.is_whitespace() || matches!(char, ',' | ';' | '，' | '；' | '、'))
        .filter(|entry| !entry.is_empty() && entry.parse::<IpAddr>().is_err());
    for raw in entries {
        match raw.parse::<DomainName>() {
            Ok(name) => {
                if seen.insert(name.clone()) {
                    parsed.valid.push(name);
                }
            }
            Err(reason) => {
                if seen_invalid.insert(raw) {
                    parsed.invalid.push(InvalidDomain {
                        raw: raw.to_owned(),
                        reason,
                    });
                }
            }
        }
    }
    parsed
}
