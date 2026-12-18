//! [`HiddenAccounts`] 的固定列表实现:测试替身,以及「这个进程没有任何隐藏账号来源」时的空实现。

use async_trait::async_trait;
use uuid::Uuid;

use crate::kernel::app_error::AppError;
use crate::kernel::hidden_accounts::HiddenAccounts;

/// 固定返回构造时给的 id 列表。
#[derive(Debug, Clone, Default)]
pub struct StaticHiddenAccounts {
    ids: Vec<Uuid>,
}

impl StaticHiddenAccounts {
    /// 固定这组隐藏账号 id。
    #[must_use]
    pub fn new(ids: Vec<Uuid>) -> Self {
        Self { ids }
    }

    /// 没有隐藏账号(空列表)。
    #[must_use]
    pub fn new_empty() -> Self {
        Self::default()
    }
}

#[async_trait]
impl HiddenAccounts for StaticHiddenAccounts {
    async fn hidden_account_ids(&self) -> Result<Vec<Uuid>, AppError> {
        Ok(self.ids.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_the_fixed_ids() {
        let id = Uuid::now_v7();
        let fixed = StaticHiddenAccounts::new(vec![id]);
        assert_eq!(fixed.hidden_account_ids().await.unwrap(), vec![id]);
        assert!(
            StaticHiddenAccounts::new_empty()
                .hidden_account_ids()
                .await
                .unwrap()
                .is_empty()
        );
    }
}
