//! [`HiddenAccountDirectory`] 的固定列表实现(测试替身)。

use async_trait::async_trait;

use super::hidden_account_directory::{HiddenAccount, HiddenAccountDirectory};
use crate::kernel::app_error::AppError;

/// 固定返回构造时给的隐藏账号(`new_empty` = 没有)。
#[derive(Debug, Clone, Default)]
pub struct StaticHiddenAccountDirectory {
    accounts: Vec<HiddenAccount>,
}

impl StaticHiddenAccountDirectory {
    /// 固定这组隐藏账号。
    #[must_use]
    pub fn new(accounts: Vec<HiddenAccount>) -> Self {
        Self { accounts }
    }

    /// 没有隐藏账号。
    #[must_use]
    pub fn new_empty() -> Self {
        Self::default()
    }
}

#[async_trait]
impl HiddenAccountDirectory for StaticHiddenAccountDirectory {
    async fn hidden_accounts(&self) -> Result<Vec<HiddenAccount>, AppError> {
        Ok(self.accounts.clone())
    }
}
