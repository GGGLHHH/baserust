//! `tenants::MemberPlatformRoles` 的 **idm 实现**:一批账号各自持有的平台角色,现读 idm。
//!
//! # 替换点
//!
//! idm 现在没有「按一批账号 id 取平台角色名」的方法,只能反过来取:先从角色目录里挑出平台角色,再把持有其中任何一个的账号
//! 一次列出来(平台角色的持有者只有寥寥几个),留下要的那几个 id。固定两次串行查询,和要查的人数、平台角色有几种都无关。
//!
//! idm 有了那个方法之后,[`IdmMemberPlatformRoles::batch`] 整个换成对它的一次调用,`users` 字段和这里的翻页一起删掉;
//! 端口、用例、装配都不用动,行为由 `tests/member_platform_roles_conformance.rs` 守着(内存和 PG 各跑一遍)。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use idm::{ListPage, RoleRepo, RoleScope, SortDirection, UserListFilter, UserRepo, UserSortBy};
use uuid::Uuid;

use crate::features::tenants::MemberPlatformRoles;
use crate::kernel::app_error::AppError;

/// 持有者一次取这么多,没取完再取下一页。
const HOLDERS_PER_PAGE: u64 = 200;

/// 读本进程 idm 的平台角色授予。
pub struct IdmMemberPlatformRoles {
    users: Arc<dyn UserRepo>,
    roles: Arc<dyn RoleRepo>,
}

impl IdmMemberPlatformRoles {
    #[must_use]
    pub fn new(users: Arc<dyn UserRepo>, roles: Arc<dyn RoleRepo>) -> Self {
        Self { users, roles }
    }
}

#[async_trait]
impl MemberPlatformRoles for IdmMemberPlatformRoles {
    async fn batch(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, Vec<String>>, AppError> {
        let mut found = HashMap::new();
        if user_ids.is_empty() {
            return Ok(found);
        }
        let platform_roles: Vec<String> = self
            .roles
            .list()
            .await?
            .into_iter()
            .filter(|role| role.scope == RoleScope::Platform)
            .map(|role| role.name)
            .collect();
        // `roles_any` 空着的意思是「不按角色筛」,会把全部账号列出来。
        if platform_roles.is_empty() {
            return Ok(found);
        }
        let filter = UserListFilter {
            roles_any: platform_roles,
            ..Default::default()
        };
        let wanted: HashSet<Uuid> = user_ids.iter().copied().collect();
        let mut offset = 0;
        loop {
            let page = self
                .users
                .list(
                    &filter,
                    UserSortBy::CreatedAt,
                    SortDirection::Ascending,
                    &ListPage::Offset {
                        offset,
                        limit: HOLDERS_PER_PAGE,
                        with_total: false,
                    },
                )
                .await?;
            let fetched = page.rows.len() as u64;
            for holder in page.rows {
                if wanted.contains(&holder.id) {
                    found.insert(holder.id, holder.roles);
                }
            }
            if fetched < HOLDERS_PER_PAGE {
                return Ok(found);
            }
            offset += HOLDERS_PER_PAGE;
        }
    }
}
