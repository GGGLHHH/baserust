//! tenants 端口的**内存适配器**:平台角色的静态替身(单测 / 不关心平台角色的装配)。

use std::collections::HashMap;

use async_trait::async_trait;
use uuid::Uuid;

use super::ports::MemberPlatformRoles;
use crate::kernel::app_error::AppError;

/// 静态实现:预置 map 回答。
#[derive(Default)]
pub struct StaticMemberPlatformRoles(pub HashMap<Uuid, Vec<String>>);

impl StaticMemberPlatformRoles {
    /// 谁都不持有平台角色。
    #[must_use]
    pub fn new() -> Self {
        Self(HashMap::new())
    }
}

#[async_trait]
impl MemberPlatformRoles for StaticMemberPlatformRoles {
    async fn batch(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, Vec<String>>, AppError> {
        Ok(user_ids
            .iter()
            .filter_map(|id| self.0.get(id).map(|names| (*id, names.clone())))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_seeded_and_skips_missing() {
        let id = Uuid::now_v7();
        let roles = StaticMemberPlatformRoles(HashMap::from([(id, vec!["superadmin".into()])]));
        let got = roles.batch(&[id, Uuid::now_v7()]).await.unwrap();
        assert_eq!(got, HashMap::from([(id, vec!["superadmin".to_owned()])]));
        assert!(
            StaticMemberPlatformRoles::new()
                .batch(&[id])
                .await
                .unwrap()
                .is_empty()
        );
    }
}
