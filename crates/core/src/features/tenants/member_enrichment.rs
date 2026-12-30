//! 成员列表要从别处补的数据的来源 [`MemberEnrichment`]。

use std::sync::Arc;

use super::ports::{MemberPlatformRoles, MemberProfiles};
use super::static_member_platform_roles::StaticMemberPlatformRoles;
use super::static_member_profiles::StaticMemberProfiles;

/// 成员的账号和成员关系之外、要按账号 id 批量补的两样:资料(显示名 / 头像)和平台角色。
#[derive(Clone)]
pub struct MemberEnrichment {
    pub profiles: Arc<dyn MemberProfiles>,
    pub platform_roles: Arc<dyn MemberPlatformRoles>,
}

impl MemberEnrichment {
    /// 什么都补不到的来源(静态替身):测试里不关心这两样时用。
    #[must_use]
    pub fn new_empty() -> Self {
        Self {
            profiles: Arc::new(StaticMemberProfiles::new()),
            platform_roles: Arc::new(StaticMemberPlatformRoles::new()),
        }
    }
}
