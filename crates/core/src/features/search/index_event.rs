//! 投影器解好的一条**索引事件**:[`SearchIndexRepo::apply`](super::search_index_repo::SearchIndexRepo::apply) /
//! [`apply_batch`](super::search_index_repo::SearchIndexRepo::apply_batch) 的入参。变体和端口的 `apply_*` 方法一一对应。

use time::OffsetDateTime;
use uuid::Uuid;

use crate::kernel::tenant_id::TenantId;

/// 一条要应用到读模型的领域事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexEvent {
    /// idm `user.created`。
    UserCreated {
        user_id: Uuid,
        username: String,
        email: Option<String>,
        email_verified: bool,
        /// 平台角色。
        roles: Vec<String>,
        created_at: OffsetDateTime,
    },
    /// idm `user.updated`。
    UserUpdated {
        user_id: Uuid,
        username: String,
        email: Option<String>,
        email_verified: bool,
        updated_at: OffsetDateTime,
    },
    /// idm `user.roles_set`(平台角色)。
    RolesSet { user_id: Uuid, roles: Vec<String> },
    /// idm `user.deleted`。
    UserDeleted { user_id: Uuid },
    /// profile `profile.updated`。
    ProfileUpdated {
        user_id: Uuid,
        display_name: Option<String>,
    },
    /// idm `tenant.member_added`。
    MemberAdded {
        tenant: TenantId,
        user_id: Uuid,
        status: String,
        /// 租户角色。
        roles: Vec<String>,
        added_at: OffsetDateTime,
    },
    /// idm `tenant.member_updated`。
    MemberUpdated {
        tenant: TenantId,
        user_id: Uuid,
        status: String,
    },
    /// idm `tenant.member_roles_set`(租户角色)。
    MemberRolesSet {
        tenant: TenantId,
        user_id: Uuid,
        roles: Vec<String>,
    },
    /// idm `tenant.member_removed`。
    MemberRemoved { tenant: TenantId, user_id: Uuid },
    /// idm `tenant.deleted`。
    TenantDeleted { tenant: TenantId },
}

impl IndexEvent {
    /// 事件落在哪个账号;改整个租户的(`tenant.deleted`)→ `None`。
    #[must_use]
    pub fn user_id(&self) -> Option<Uuid> {
        match self {
            IndexEvent::UserCreated { user_id, .. }
            | IndexEvent::UserUpdated { user_id, .. }
            | IndexEvent::RolesSet { user_id, .. }
            | IndexEvent::UserDeleted { user_id }
            | IndexEvent::ProfileUpdated { user_id, .. }
            | IndexEvent::MemberAdded { user_id, .. }
            | IndexEvent::MemberUpdated { user_id, .. }
            | IndexEvent::MemberRolesSet { user_id, .. }
            | IndexEvent::MemberRemoved { user_id, .. } => Some(*user_id),
            IndexEvent::TenantDeleted { .. } => None,
        }
    }
}

/// 事件 + 它在来源发件箱里的编号(水位守卫比的就是它)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedIndexEvent {
    pub sequence: i64,
    pub event: IndexEvent,
}
