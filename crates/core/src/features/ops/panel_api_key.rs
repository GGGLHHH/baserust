use std::fmt;
use std::fmt::{Debug, Formatter};

/// 面板的接口密钥，等于那台服务器的控制权。`Debug` 不带内容，也没有 `Display`：
/// 要用明文只能显式调 [`Self::expose`]。
#[derive(Clone, PartialEq, Eq)]
pub struct PanelApiKey(String);

impl PanelApiKey {
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Debug for PanelApiKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("PanelApiKey(<redacted>)")
    }
}
