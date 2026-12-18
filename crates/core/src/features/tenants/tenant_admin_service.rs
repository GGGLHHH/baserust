//! `TenantAdminService`:租户与成员管理编排(spec §4.5 / §4.6)。壳套 idm 原语(身份权威在 idm),
//! 成员列表读 search 的租户成员索引投影(没接 search 后端时回退 idm 直查),再批量富化资料。
//!
//! - 原子写靠 idm 侧本地事务(`MemberRepo::add` / `set_roles` 一个方法一个事务);状态变更 + 吊销会话
//!   跨 repo,不组一个 tx(transactions skill):先写,再吊销;吊销失败向上报错(fail-closed,调用方重试幂等)。
//! - 租户从哪来是调用方(HTTP 边界)的事:租户管理员的接口只用 token 的当前租户(`CurrentTenant`),
//!   平台接口用路径里的租户 id(先经 [`TenantAdminService::tenant_scope`] 确认存在)。这里只收 `TenantId`。
//! - 只授**租户角色**:成员关系上授平台角色(superadmin)不生效 → 422(平台角色经账号管理授予)。
//! - **隐藏账号**(持 `HIDDEN_PLATFORM_ROLES` 的,即系统所有者)对这里的用例都不存在:成员列表两条路都排除它
//!   (total 跟着对);按成员 user_id 的接口 → 404;按用户名加成员找到它 → 和查不到一样 `AccountNotFound`。
//!   都在任何写之前判定,对任何调用者(包括它自己)都一样。

use std::collections::{HashMap, HashSet};
use std::slice;
use std::sync::Arc;

use garde::Validate;
use idm::{
    IdmError, ListPage, MemberKey, MemberRepo, NewTenant, RoleRepo, RoleScope, SessionRepo,
    SortDirection, TenantRepo, User, UserListFilter, UserRepo, UserSortBy,
};
use uuid::Uuid;

use super::model::{
    AddMember, CreateTenant, ListMembers, MemberStatus, MemberView, ResolvedMember, TenantStatus,
    TenantView, UpdateTenant,
};
use super::ports::{MemberProfiles, MemberSearchIndex};
use crate::kernel::app_error::AppError;
use crate::kernel::authorization::{
    Permission, RoleName, hidden_role_names, holds_platform_role, is_hidden_account,
    platform_authority_required,
};
use crate::kernel::pagination::{CursorAnchor, OffsetPosition, Page, PageParams};
use crate::kernel::tenant_id::TenantId;

/// 核心分页参数 → idm 列表分页。
fn list_page(page: &PageParams) -> ListPage {
    match page {
        PageParams::Offset {
            page,
            size,
            with_total,
        } => ListPage::Offset {
            offset: (page - 1) * size,
            limit: *size,
            with_total: *with_total,
        },
        // idm 列表的 cursor 恒按 id keyset,锚点只用 id(按时间排序的 keyset 只在投影路)。
        PageParams::Cursor { after, limit } => ListPage::Cursor {
            after: after.map(|anchor| anchor.id),
            limit: *limit,
        },
    }
}

/// 结果行 + 分页元信息 → 核心 `Page`(两种分页模式互斥)。
fn into_page<T>(
    items: Vec<T>,
    page: PageParams,
    total: Option<u64>,
    next_after: Option<CursorAnchor>,
) -> Page<T> {
    match page {
        PageParams::Offset { page, size, .. } => {
            Page::new_with_offset(items, OffsetPosition { page, size }, total)
        }
        PageParams::Cursor { limit, .. } => Page::new_with_cursor(items, limit, next_after),
    }
}

/// 租户与成员管理用例(平台管理员管租户 + 任意租户的成员,租户管理员管本租户的成员)。
/// `Clone` 廉价(只 clone `Arc`)。
#[derive(Clone)]
pub struct TenantAdminService {
    tenants: Arc<dyn TenantRepo>,
    members: Arc<dyn MemberRepo>,
    users: Arc<dyn UserRepo>,
    roles: Arc<dyn RoleRepo>,
    sessions: Arc<dyn SessionRepo>,
    profiles: Arc<dyn MemberProfiles>,
    /// 租户成员索引(search 投影);None = 未接 search 后端 → 成员列表回退 idm 直查(`q` → 422)。
    search: Option<Arc<dyn MemberSearchIndex>>,
}

impl TenantAdminService {
    pub fn new(
        tenants: Arc<dyn TenantRepo>,
        members: Arc<dyn MemberRepo>,
        users: Arc<dyn UserRepo>,
        roles: Arc<dyn RoleRepo>,
        sessions: Arc<dyn SessionRepo>,
        profiles: Arc<dyn MemberProfiles>,
        search: Option<Arc<dyn MemberSearchIndex>>,
    ) -> Self {
        Self {
            tenants,
            members,
            users,
            roles,
            sessions,
            profiles,
            search,
        }
    }

    // ───────────────────────────── 租户(平台级) ─────────────────────────────

    /// 存活租户列表,按 id(v7 = 创建序)升序。
    pub async fn list_tenants(&self, page: PageParams) -> Result<Page<TenantView>, AppError> {
        let listing = self.tenants.list(&list_page(&page)).await?;
        let items = listing.rows.into_iter().map(TenantView::from).collect();
        let next_after = listing.next_after.map(CursorAnchor::new);
        Ok(into_page(items, page, listing.total, next_after))
    }

    /// 建租户(status = active)。slug 被占(含已软删的)→ 409。
    pub async fn create_tenant(
        &self,
        request: CreateTenant,
        by: Option<&str>,
    ) -> Result<TenantView, AppError> {
        request.validate()?;
        let fields = NewTenant {
            slug: &request.slug,
            name: &request.name,
        };
        Ok(self.tenants.create(fields, by).await?.into())
    }

    /// 租户详情。不存在 / 已软删 → 404。
    pub async fn get_tenant(&self, id: Uuid) -> Result<TenantView, AppError> {
        Ok(self.tenants.get(id).await?.into())
    }

    /// 改租户(PUT 全量:名称 + 状态)。只写真变了的字段(省一条 outbox 事件)。
    /// 目标状态是停用时**每次都**吊销该租户的全部会话(幂等;上次吊销失败后重试同一个 PUT 也能补上),
    /// refresh 立即失败;已发出的 access token 到期前仍有效(spec §4.6)。
    pub async fn update_tenant(
        &self,
        id: Uuid,
        request: UpdateTenant,
        by: Option<&str>,
    ) -> Result<TenantView, AppError> {
        request.validate()?;
        let mut tenant = self.tenants.get(id).await?;
        if tenant.name != request.name {
            tenant = self.tenants.update_name(id, &request.name, by).await?;
        }
        if TenantStatus::from(tenant.status) != request.status {
            tenant = self
                .tenants
                .set_status(id, idm::TenantStatus::from(request.status), by)
                .await?;
        }
        if request.status == TenantStatus::Suspended {
            self.sessions.revoke_for_tenant(id).await?;
        }
        Ok(tenant.into())
    }

    /// 平台接口用:路径里的租户 id → 存活租户的 `TenantId`(不存在 / 已软删 / nil → 404)。
    pub async fn tenant_scope(&self, id: Uuid) -> Result<TenantId, AppError> {
        let tenant = self.tenants.get(id).await?;
        TenantId::try_new(tenant.id).map_err(|_| AppError::NotFound)
    }

    // ───────────────────────────── 成员 ─────────────────────────────

    /// 某租户的成员列表(已移出的不在;投影路还滤掉已删账号)。有 search 后端 → 读租户成员索引(支持 `q`、
    /// `sort_by` = 账号创建时间 / 加入时间、两个方向);没有 → 回退 idm 直查(按 user_id 升序;`q` / 非默认排序 → 422,
    /// 回退路没有搜索、排序能力;已删账号的成员行跳过)。cursor 分页只配默认排序或按加入时间(`ListMembers::supports_cursor`),
    /// 其余 → 422。
    pub async fn list_members(
        &self,
        tenant: TenantId,
        filter: &ListMembers,
        page: PageParams,
    ) -> Result<Page<MemberView>, AppError> {
        let query = filter.query.as_deref().filter(|s| !s.trim().is_empty());
        if matches!(page, PageParams::Cursor { .. }) && !filter.supports_cursor() {
            return Err(AppError::Validation(
                "sort_by requires offset/page pagination".into(),
            ));
        }
        match &self.search {
            Some(search) => {
                // 隐藏账号在投影查询里排除(账号目录的平台角色 not exists),total 同口径。
                let listing = search
                    .query(
                        tenant,
                        query,
                        &hidden_role_names(),
                        filter.sort_by.to_search(),
                        filter.order,
                        &page,
                    )
                    .await?;
                let ids: Vec<Uuid> = listing.rows.iter().map(|row| row.user_id).collect();
                let profiles = self.profiles.batch(&ids).await?;
                let platform = self.platform_roles_of(&ids).await?;
                let items: Vec<MemberView> = listing
                    .rows
                    .into_iter()
                    .map(|row| {
                        Ok(MemberView {
                            id: row.user_id,
                            username: row.username,
                            email: row.email,
                            display_name: row.display_name, // 投影(可搜键)
                            avatar_url: profiles
                                .get(&row.user_id)
                                .and_then(|p| p.avatar_url.clone()),
                            roles: RoleName::parse_lossy(row.roles),
                            status: parse_member_status(row.status.as_deref())?,
                            added_at: row.added_at,
                            holds_platform_role: platform.contains_key(&row.user_id),
                            manage_permission: manage_permission(&platform, row.user_id),
                        })
                    })
                    .collect::<Result<_, AppError>>()?;
                Ok(into_page(items, page, listing.total, listing.next_after))
            }
            None => {
                if query.is_some() {
                    return Err(AppError::Validation(
                        "search requires projection backend".into(),
                    ));
                }
                // idm 直查的成员列表没有排序参数:只给默认顺序。
                if !filter.is_default_sort() {
                    return Err(AppError::Validation(
                        "sort_by / order require projection backend".into(),
                    ));
                }
                let listing = self
                    .members
                    .list_by_tenant(tenant.as_uuid(), &list_page(&page))
                    .await?;
                // 隐藏账号:idm 直查没有按平台角色排除的参数,先按角色名查出它们的 id(寥寥几个),本页滤掉;
                // total 减去其中是本租户成员的个数(本页里那一行少了,和下面「已删账号跳过」同样少一行)。
                let hidden = self.hidden_account_ids().await?;
                let mut total = listing.total;
                if total.is_some() {
                    let mut hidden_members = 0u64;
                    for hidden_id in &hidden {
                        if self
                            .members
                            .get(member_key(tenant, *hidden_id))
                            .await?
                            .is_some()
                        {
                            hidden_members += 1;
                        }
                    }
                    total = total.map(|count| count.saturating_sub(hidden_members));
                }
                let rows: Vec<_> = listing
                    .rows
                    .into_iter()
                    .filter(|member| !hidden.contains(&member.user_id))
                    .collect();
                let ids: Vec<Uuid> = rows.iter().map(|m| m.user_id).collect();
                let users: HashMap<Uuid, User> = self
                    .users
                    .find_by_ids(&ids)
                    .await?
                    .into_iter()
                    .map(|u| (u.id, u))
                    .collect();
                let profiles = self.profiles.batch(&ids).await?;
                let platform = self.platform_roles_of(&ids).await?;
                let items = rows
                    .into_iter()
                    .filter_map(|member| {
                        // 账号已删(成员行还在)→ 跳过,同投影路的基线过滤
                        let user = users.get(&member.user_id)?;
                        let profile = profiles.get(&member.user_id);
                        Some(MemberView {
                            id: member.user_id,
                            username: user.username.clone(),
                            email: user.email.clone(),
                            display_name: profile.and_then(|p| p.display_name.clone()),
                            avatar_url: profile.and_then(|p| p.avatar_url.clone()),
                            roles: RoleName::parse_lossy(member.roles),
                            status: member.status.into(),
                            added_at: Some(member.added_at),
                            holds_platform_role: platform.contains_key(&member.user_id),
                            manage_permission: manage_permission(&platform, member.user_id),
                        })
                    })
                    .collect();
                let next_after = listing.next_after.map(CursorAnchor::new);
                Ok(into_page(items, page, total, next_after))
            }
        }
    }

    /// 目标是隐藏账号(持 `HIDDEN_PLATFORM_ROLES`)→ 404(`NotFound`,和不是成员一样);其余放行。
    /// 按成员 user_id 的接口在任何写之前调(HTTP 边界在别的闸之前也先调一次)。
    pub async fn reject_hidden(&self, user_id: Uuid) -> Result<(), AppError> {
        if is_hidden_account(&self.roles.roles_for_user(user_id).await?) {
            Err(AppError::NotFound)
        } else {
            Ok(())
        }
    }

    /// 全部存活隐藏账号的 id(按隐藏角色名列 idm 账号;系统所有者最多一个)。
    async fn hidden_account_ids(&self) -> Result<Vec<Uuid>, AppError> {
        const BATCH: u64 = 200;
        let filter = UserListFilter {
            roles_any: hidden_role_names(),
            ..Default::default()
        };
        let mut ids = Vec::new();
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
                        limit: BATCH,
                        with_total: false,
                    },
                )
                .await?;
            let fetched = page.rows.len() as u64;
            ids.extend(page.rows.into_iter().map(|user| user.id));
            if fetched < BATCH {
                return Ok(ids);
            }
            offset += BATCH;
        }
    }

    /// 按**完整用户名**把已有账号加进租户(租户管理员用,spec §4.5)。精确匹配:去掉首尾空白后必须与账号的
    /// username 完全相等(邮箱、大小写不同都不算);查不到 → `AccountNotFound`(404 `account_not_found`)。
    /// 不建账号。已是成员 → 409;授平台角色 / 未知角色 → 422。
    pub async fn add_member(
        &self,
        tenant: TenantId,
        request: AddMember,
        by: Option<&str>,
    ) -> Result<MemberView, AppError> {
        let ResolvedMember { user_id, role_ids } = self.resolve_add_member(&request).await?;
        self.members
            .add(member_key(tenant, user_id), &role_ids, by)
            .await?;
        self.member_view(tenant, user_id).await
    }

    /// [`Self::add_member`] 的前半段(不写):校验(422)→ 租户角色 id(平台角色 / 未知 → 422)→ 按完整用户名找账号
    /// (查不到 → 404 `account_not_found`)。HTTP 边界先用它拿到目标账号 id 做防接管闸,再调 `add_member`。
    pub async fn resolve_add_member(
        &self,
        request: &AddMember,
    ) -> Result<ResolvedMember, AppError> {
        request.validate()?;
        let role_ids = self.tenant_role_ids(&request.roles).await?;
        let username = request.username.trim();
        // ponytail: find_by_identifier 也按邮箱匹配,所以再比一次 username。极端情况下(某人的 username 恰好等于
        // 另一人的邮箱)它可能先命中邮箱那个人 → 这里判 404;要根治需 idm 加「按用户名精确查」的原语。
        let user = self
            .users
            .find_by_identifier(username)
            .await?
            .map(|u| u.user)
            .filter(|u| u.username == username)
            .ok_or(AppError::AccountNotFound)?;
        // 隐藏账号(系统所有者)和查不到一样:不让租户管理员借「加成员」确认它的用户名、也不让它被加进来。
        if is_hidden_account(&self.roles.roles_for_user(user.id).await?) {
            return Err(AppError::AccountNotFound);
        }
        Ok(ResolvedMember {
            user_id: user.id,
            role_ids,
        })
    }

    /// 平台管理员设某租户的成员(PUT:不是成员则加入,是成员则全量替换租户角色)。账号不存在 → 404。
    pub async fn put_member(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        roles: &[RoleName],
        by: Option<&str>,
    ) -> Result<MemberView, AppError> {
        // 先确认账号存活(不存在 / 已删 → 404),再写成员关系 —— 否则会给不存在的账号落一行成员关系,
        // 最后取视图时才 404,而写已经生效了。
        self.users.find_by_id(user_id).await?;
        self.reject_hidden(user_id).await?;
        let role_ids = self.tenant_role_ids(roles).await?;
        let key = member_key(tenant, user_id);
        let joined = match self.members.get(key).await? {
            Some(_) => false,
            // 查完到加入之间被并发加进来了(add → Conflict):照样落成「全量换角色」,PUT 保持幂等。
            None => match self.members.add(key, &role_ids, by).await {
                Ok(_) => true,
                Err(IdmError::Conflict(_)) => false,
                Err(other) => return Err(other.into()),
            },
        };
        if !joined {
            self.members.set_roles(key, &role_ids, by).await?;
        }
        self.member_view(tenant, user_id).await
    }

    /// 全量替换成员在该租户的租户角色(原子)。不是该租户的成员 → 404。
    pub async fn set_member_roles(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        roles: &[RoleName],
        by: Option<&str>,
    ) -> Result<MemberView, AppError> {
        self.reject_hidden(user_id).await?;
        let role_ids = self.tenant_role_ids(roles).await?;
        self.members
            .set_roles(member_key(tenant, user_id), &role_ids, by)
            .await?;
        self.member_view(tenant, user_id).await
    }

    /// 移出成员(连带他在该租户的租户角色)并**立即吊销**他在该租户的会话(spec §4.6;别的租户的会话不动)。
    /// 不是该租户的成员 → 404,但**照样先吊销**他在该租户的会话再报 404:上一次移出成功、吊销失败(500)时,
    /// 重试同一个 DELETE 会走到这里(成员行已没了),靠这一次把漏掉的会话补吊销。吊销幂等,对从没进过
    /// 该租户的人是空操作。其他错误(库故障)不吊销,原样上抛。
    pub async fn remove_member(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        by: Option<&str>,
    ) -> Result<(), AppError> {
        // 隐藏账号 → 404,不移出、也不吊销(在任何写之前)。
        self.reject_hidden(user_id).await?;
        let key = member_key(tenant, user_id);
        let removed = match self.members.remove(key, by).await {
            Ok(()) => Ok(()),
            Err(IdmError::NotFound) => Err(AppError::NotFound),
            Err(other) => return Err(other.into()),
        };
        self.sessions.revoke_for_member(key).await?;
        removed
    }

    /// 成员在该租户**现有**的租户角色名(未过滤闭集,提权闸用)。不是该租户的成员 → 404。
    pub async fn member_role_names(
        &self,
        tenant: TenantId,
        user_id: Uuid,
    ) -> Result<Vec<String>, AppError> {
        self.reject_hidden(user_id).await?;
        Ok(self
            .members
            .get(member_key(tenant, user_id))
            .await?
            .ok_or(AppError::NotFound)?
            .roles)
    }

    /// 单个成员的视图(写操作的响应)。
    async fn member_view(&self, tenant: TenantId, user_id: Uuid) -> Result<MemberView, AppError> {
        let membership = self
            .members
            .get(member_key(tenant, user_id))
            .await?
            .ok_or(AppError::NotFound)?;
        let user = self.users.find_by_id(user_id).await?;
        let profiles = self.profiles.batch(&[user_id]).await?;
        let profile = profiles.get(&user_id);
        let platform_roles = self.roles.roles_for_user(user_id).await?;
        Ok(MemberView {
            id: user.id,
            username: user.username,
            email: user.email,
            display_name: profile.and_then(|p| p.display_name.clone()),
            avatar_url: profile.and_then(|p| p.avatar_url.clone()),
            roles: RoleName::parse_lossy(membership.roles),
            status: membership.status.into(),
            added_at: Some(membership.added_at),
            holds_platform_role: holds_platform_role(&platform_roles),
            manage_permission: platform_authority_required(&platform_roles),
        })
    }

    /// 这批账号各自持有的**平台角色名**(只列持有的;口径同 [`holds_platform_role`]:看原始角色名,闭集外的名字算 ——
    /// fail-closed)。不逐个账号查(防 N+1):先从角色目录挑出「算平台角色」的名字,再**按名**列出持有者(通常只有几个
    /// 所有者 / 超管 / 平台管理员),与本页 id 求交 —— 查询次数只随平台角色名的个数增长,与本页人数无关。
    /// `roles_any` 只匹配平台角色授予(`user_roles`),组织角色不算。
    async fn platform_roles_of(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<String>>, AppError> {
        let mut found: HashMap<Uuid, Vec<String>> = HashMap::new();
        if ids.is_empty() {
            return Ok(found);
        }
        let names: Vec<String> = self
            .roles
            .list()
            .await?
            .into_iter()
            .map(|r| r.name)
            .filter(|n| holds_platform_role(slice::from_ref(n)))
            .collect();
        let wanted: HashSet<Uuid> = ids.iter().copied().collect();
        const BATCH: u64 = 200;
        for name in names {
            let filter = UserListFilter {
                roles_any: vec![name.clone()],
                ..Default::default()
            };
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
                            limit: BATCH,
                            with_total: false,
                        },
                    )
                    .await?;
                let fetched = page.rows.len() as u64;
                for user in page.rows {
                    if wanted.contains(&user.id) {
                        found.entry(user.id).or_default().push(name.clone());
                    }
                }
                if fetched < BATCH {
                    break;
                }
                offset += BATCH;
            }
        }
        Ok(found)
    }

    /// 租户角色名 → 角色 id(去重保序)。平台角色 → 422(成员关系上授平台角色不生效);
    /// 角色目录里没有(或目录里它不是租户角色)→ 422。
    async fn tenant_role_ids(&self, names: &[RoleName]) -> Result<Vec<Uuid>, AppError> {
        let mut seen = HashSet::new();
        let names: Vec<RoleName> = names.iter().copied().filter(|n| seen.insert(*n)).collect();
        if let Some(platform_role) = names.iter().find(|n| n.scope() != RoleScope::Tenant) {
            return Err(AppError::Validation(format!(
                "role {} is a platform role: grant it through account management, tenant membership only grants tenant roles",
                platform_role.as_str()
            )));
        }
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let catalog: HashMap<String, Uuid> = self
            .roles
            .list()
            .await?
            .into_iter()
            .filter(|r| r.scope == RoleScope::Tenant)
            .map(|r| (r.name, r.id))
            .collect();
        names
            .iter()
            .map(|name| {
                catalog.get(name.as_str()).copied().ok_or_else(|| {
                    AppError::Validation(format!("unknown tenant role: {}", name.as_str()))
                })
            })
            .collect()
    }
}

/// 租户 + 账号 → idm 的成员复合主键。
fn member_key(tenant: TenantId, user_id: Uuid) -> MemberKey {
    MemberKey {
        tenant_id: tenant.as_uuid(),
        user_id,
    }
}

/// 投影里的成员状态串 → 闭集。缺(成员列还没落地,理论上不出现:成员行由成员事件建)→ active;
/// 闭集外 → 500(单写者:只有我们的投影器写它,出现即数据异常,不静默)。
fn parse_member_status(status: Option<&str>) -> Result<MemberStatus, AppError> {
    match status {
        None => Ok(MemberStatus::Active),
        Some(status) => status
            .parse()
            .map_err(|e: String| AppError::Internal(anyhow::anyhow!(e))),
    }
}

// 单元测试在同目录的 `tenant_admin_service_tests.rs`(比产品代码还长)。用 `#[path]` 挂进来而不是建
// `tenant_admin_service/` 目录:本文件保持叶子模块。
/// 管这个成员(改组织角色 / 移出)**额外**要的权限:按他持有的平台角色分级(见 [`platform_authority_required`]);
/// 不持平台角色 → `None`。
fn manage_permission(platform: &HashMap<Uuid, Vec<String>>, user_id: Uuid) -> Option<Permission> {
    platform
        .get(&user_id)
        .and_then(|roles| platform_authority_required(roles))
}

#[cfg(test)]
#[path = "tenant_admin_service_tests.rs"]
mod tests;
