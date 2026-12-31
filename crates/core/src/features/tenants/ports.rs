//! tenants 的**端口**(端口归消费方;实现在组合根 `app/adapters/`):
//! - [`MemberSearchIndex`] 只读检索:成员列表走 search 模块的**租户成员索引**投影(tenants 不 import search)
//! - [`MemberProfiles`] 跨模块富化:按 user_id 批量取资料瘦快照(tenants 不 import profile)
//! - [`MemberPlatformRoles`] 按 user_id 批量取平台角色名(判「管这个成员要什么权限」)
//!
//! 租户 / 成员 / 会话 / 账号的写侧端口是 idm 领域库自己的 trait(`idm::TenantRepo` / `MemberRepo` /
//! `SessionRepo` / `UserRepo` / `RoleRepo`)。测试替身在 `static_member_profiles` / `static_member_platform_roles`。

use std::collections::HashMap;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::kernel::app_error::AppError;
use crate::kernel::pagination::{CursorAnchor, PageParams};
use crate::kernel::sort_order::SortOrder;
use crate::kernel::tenant_id::TenantId;

/// 资料瘦快照(成员列表要展示的两个富化字段)。
#[derive(Clone, Debug, Default)]
pub struct MemberProfile {
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
}

/// 资料富化端口。查不到的 id **不在** map(调用方降级 null)。批量防 N+1。
#[async_trait]
pub trait MemberProfiles: Send + Sync {
    async fn batch(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, MemberProfile>, AppError>;
}

/// 一批账号各自持有的**平台角色**。成员列表据此标出「管他另外要什么权限」,所以每次现读账号库、不走检索投影:
/// 刚任命的平台角色要立刻看得见。
#[async_trait]
pub trait MemberPlatformRoles: Send + Sync {
    /// 角色名是**未过滤的原始名**(闭集外的脏数据也在,由调用方按 fail-closed 判);不持有平台角色、不存在或已删的账号
    /// **不在** map 里。组织角色不算。批量防 N+1:查询次数不许随 `user_ids` 的个数涨。
    async fn batch(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, Vec<String>>, AppError>;
}

/// 成员索引的一行(只含成员列表要的列)。`roles` = 该租户里的租户角色名;`status` = 成员状态的线上串。
#[derive(Debug, Clone)]
pub struct MemberSearchRow {
    pub user_id: Uuid,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub roles: Vec<String>,
    pub status: Option<String>,
    /// 加入该租户的时刻;投影的老行在 `rebuild_search` 回填前为 `None`。
    pub added_at: Option<OffsetDateTime>,
}

/// 成员列表的排序键(白名单,一一对应 search 投影的 `IndexSort`,类型不共享)。
/// `AddedAt` 的 cursor 分页是「加入时间 + id」keyset,和 offset 同序。
#[derive(Debug, Clone, Copy)]
pub enum MemberSearchSort {
    /// 账号创建时间。
    CreatedAt,
    /// 加入该租户的时刻。
    AddedAt,
}

/// `MemberSearchIndex::query` 结果。`total` / `next_after` 语义同分页范式(互斥,见 `kernel::pagination`)。
#[derive(Debug)]
pub struct MemberSearchPage {
    pub rows: Vec<MemberSearchRow>,
    pub total: Option<u64>,
    pub next_after: Option<CursorAnchor>,
}

/// 成员列表的**只读检索端口**:读 search 的租户成员索引(按租户 RLS;已移出 / 已删账号不出现),
/// 按 `sort` / `order` 排(默认账号创建时间倒序)。实现在请求路径上走运行时池 + 租户事务。
/// `exclude_platform_roles`:持有其中任一**平台角色**的账号不出现(total 同口径;空 = 不排除)——
/// 用来排除隐藏账号(service 传 `HIDDEN_PLATFORM_ROLES`)。
#[async_trait]
pub trait MemberSearchIndex: Send + Sync {
    async fn query(
        &self,
        tenant: TenantId,
        query: Option<&str>,
        exclude_platform_roles: &[String],
        sort: MemberSearchSort,
        order: SortOrder,
        page: &PageParams,
    ) -> Result<MemberSearchPage, AppError>;
}
