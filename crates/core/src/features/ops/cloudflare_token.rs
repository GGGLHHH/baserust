use std::fmt;
use std::fmt::{Debug, Formatter};

/// Cloudflare 的 API Token(要 Zone 读取、DNS 编辑权限)。`Debug` 不带内容,也没有 `Display`:
/// 要用明文只能显式调 [`Self::expose`]。
#[derive(Clone, PartialEq, Eq)]
pub struct CloudflareToken(String);

impl CloudflareToken {
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Debug for CloudflareToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("CloudflareToken(<redacted>)")
    }
}
