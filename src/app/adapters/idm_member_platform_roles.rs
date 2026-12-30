//! `tenants::MemberPlatformRoles` 的 **idm 实现**:一批账号各自持有的平台角色,现读 idm,一条查询。
//!
//! 行为由 `tests/member_platform_roles_conformance.rs` 守着(内存和 PG 各跑一遍)。

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use idm::RoleRepo;
use uuid::Uuid;

use crate::features::tenants::MemberPlatformRoles;
use crate::kernel::app_error::AppError;

/// 读本进程 idm 的平台角色授予。
pub struct IdmMemberPlatformRoles {
    roles: Arc<dyn RoleRepo>,
}

impl IdmMemberPlatformRoles {
    #[must_use]
    pub fn new(roles: Arc<dyn RoleRepo>) -> Self {
        Self { roles }
    }
}

#[async_trait]
impl MemberPlatformRoles for IdmMemberPlatformRoles {
    async fn batch(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, Vec<String>>, AppError> {
        if user_ids.is_empty() {
            return Ok(HashMap::new());
        }
        Ok(self.roles.roles_for_users(user_ids).await?)
    }
}
