//! `UserAdminService`:后台用户 CRUD 编排。壳套 idm 原语(身份权威在 idm),读侧富化 app.profiles。
//! 原子写靠 idm 侧本地事务(`create_with_roles`/`set_roles`);跨 repo(软删 + 撤会话)不组一个 tx。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::Context;
use garde::Validate;
use idm::{
    ListPage, NewUser, PasswordHasher, RoleRepo, RoleScope, SessionRepo, SortDirection, User,
    UserListFilter, UserListRow, UserRepo, UserSortBy,
};
use tokio::task;
use uuid::Uuid;

use super::model::{
    AdminUserView, CreateUser, ListUsers, ResetPassword, Role, SetRoles, UpdateUser, UserSortField,
};
use super::ports::{ProfileBrief, ProfileDirectory, UserSearchFilter, UserSearchIndex};
use crate::kernel::app_error::AppError;
use crate::kernel::authorization::{
    HIDDEN_PLATFORM_ROLES, RoleName, hidden_role_names, is_hidden_account,
};
use crate::kernel::pagination::{CursorAnchor, OffsetPosition, Page, PageParams};
use crate::kernel::sort_order::SortOrder;

/// `SortOrder`(共享内核)→ idm 侧排序方向。SortOrder 是本 crate 类型,orphan 规则允许。
impl From<SortOrder> for SortDirection {
    fn from(order: SortOrder) -> Self {
        match order {
            SortOrder::Asc => SortDirection::Ascending,
            SortOrder::Desc => SortDirection::Descending,
        }
    }
}

/// 读模型的角色列:只显示**平台角色**(闭集内、`scope() == Platform`)。列表的角色列来自 `user_roles` 原样
/// (idm 列表 / 检索投影都不按作用域过滤),多租户之前遗留在 `user_roles` 里的租户角色行不生效,不显示。
fn platform_roles(names: Vec<String>) -> Vec<RoleName> {
    RoleName::parse_lossy(names)
        .into_iter()
        .filter(|r| r.scope() == RoleScope::Platform)
        .collect()
}

/// 隐藏账号([`HIDDEN_PLATFORM_ROLES`],系统所有者)不进账号列表:正选角色里的隐藏角色去掉,反选里恒加上。
/// 正选原本不空、去掉隐藏角色后空了(只按 owner 筛)→ `None`:结果必为空页,不用查。
fn visible_filter(filter: &ListUsers) -> Option<ListUsers> {
    let mut visible = filter.clone();
    visible
        .role
        .retain(|role| !HIDDEN_PLATFORM_ROLES.contains(role));
    if visible.role.is_empty() && !filter.role.is_empty() {
        return None;
    }
    for hidden in HIDDEN_PLATFORM_ROLES {
        if !visible.role_not.contains(&hidden) {
            visible.role_not.push(hidden);
        }
    }
    Some(visible)
}

/// 一定为空的一页(形状跟着分页模式走:offset 要总数时 total = 0)。
fn empty_page<T>(page: PageParams) -> Page<T> {
    match page {
        PageParams::Offset {
            page,
            size,
            with_total,
        } => Page::new_with_offset(
            Vec::new(),
            OffsetPosition { page, size },
            with_total.then_some(0),
        ),
        PageParams::Cursor { limit, .. } => Page::new_with_cursor(Vec::new(), limit, None),
    }
}

/// 单个账号的读模型:账号 + 角色名 + 资料(`briefs` 里没有他的 → 显示名、头像为空)。
fn account_view(
    user: User,
    roles: Vec<String>,
    briefs: &HashMap<Uuid, ProfileBrief>,
) -> AdminUserView {
    let brief = briefs.get(&user.id);
    AdminUserView {
        id: user.id,
        username: user.username,
        email: user.email,
        email_verified: user.email_verified,
        created_at: user.created_at,
        updated_at: Some(user.updated_at),
        roles: RoleName::parse_lossy(roles),
        display_name: brief.and_then(|b| b.display_name.clone()),
        avatar_url: brief.and_then(|b| b.avatar_url.clone()),
    }
}

/// 后台账号管理用例(平台级:列表 / 建号 / 改信息 / 删号 / 授平台角色 / 重置密码)。`Clone` 廉价(只 clone `Arc`)。
///
/// **隐藏账号**(持 [`HIDDEN_PLATFORM_ROLES`] 的,即系统所有者)对这里的每个用例都不存在:列表里没有它,按 id 的
/// 详情 / 改 / 删 / 设角色 / 重置密码 → 404(在任何写之前判定),对任何调用者(包括它自己)都一样。它改自己走 `/me`。
#[derive(Clone)]
pub struct UserAdminService {
    users: Arc<dyn UserRepo>,
    roles: Arc<dyn RoleRepo>,
    sessions: Arc<dyn SessionRepo>,
    hasher: Arc<dyn PasswordHasher>,
    profiles: Arc<dyn ProfileDirectory>,
    /// 只读检索投影(search 模块的**账号目录** `account_index`,全局);None = 未接 search 后端 → list() 回退 idm 直查
    /// (q/DisplayName 排序 422)。
    search: Option<Arc<dyn UserSearchIndex>>,
}

impl UserAdminService {
    pub fn new(
        users: Arc<dyn UserRepo>,
        roles: Arc<dyn RoleRepo>,
        sessions: Arc<dyn SessionRepo>,
        hasher: Arc<dyn PasswordHasher>,
        profiles: Arc<dyn ProfileDirectory>,
        search: Option<Arc<dyn UserSearchIndex>>,
    ) -> Self {
        Self {
            users,
            roles,
            sessions,
            hasher,
            profiles,
            search,
        }
    }

    /// **平台账号列表**(全部账号,不分租户;角色列 / `roles_any` / `roles_none` 都是**平台角色**)。
    /// 租户成员列表另有接口(读租户成员索引),不在这里。
    /// 有 search 投影后端 → 走账号目录(支持 `q`/`display_name` 排序);无 → 回退 idm 直查
    /// (此时 `q`/`sort_by=display_name` → 422,因为回退路无法提供搜索能力;cursor + `sort_by=updated_at`
    /// 也 422:idm 的 cursor 恒按 id keyset,和更新时间不同序)。
    /// `page` 的 cursor + 不支持 cursor 的排序([`ListUsers::supports_cursor`])的 422 校验在边界(此处只翻译参数)。
    pub async fn list(
        &self,
        filter: &ListUsers,
        page: PageParams,
    ) -> Result<Page<AdminUserView>, AppError> {
        // 隐藏账号永不出现(两条路都在查询里排除,total 跟着对)。
        let Some(visible) = visible_filter(filter) else {
            return Ok(empty_page(page));
        };
        let filter = &visible;
        match &self.search {
            Some(search) => {
                self.list_via_projection(search.as_ref(), filter, page)
                    .await
            }
            None => {
                let wants_search = filter
                    .query
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || matches!(filter.sort_by, UserSortField::DisplayName);
                if wants_search {
                    return Err(AppError::Validation(
                        "search requires projection backend".into(),
                    ));
                }
                if matches!(page, PageParams::Cursor { .. })
                    && matches!(filter.sort_by, UserSortField::UpdatedAt)
                {
                    return Err(AppError::Validation(
                        "cursor pagination with sort_by=updated_at requires projection backend"
                            .into(),
                    ));
                }
                self.list_via_idm(filter, page).await
            }
        }
    }

    /// 投影路:走账号目录(`q`/角色/时间过滤 + 4 键排序)→ 批量富化 avatar(投影不存 avatar)。
    async fn list_via_projection(
        &self,
        search: &dyn UserSearchIndex,
        filter: &ListUsers,
        page: PageParams,
    ) -> Result<Page<AdminUserView>, AppError> {
        let search_filter = UserSearchFilter {
            username: filter.username.clone(),
            query: filter.query.clone(),
            roles_any: filter.roles_any(),
            roles_none: filter.roles_none(),
            created_from: filter.created_from,
            created_to: filter.created_to,
        };
        let result = search
            .query(
                &search_filter,
                filter.sort_by.to_search(),
                filter.order,
                &page,
            )
            .await?;

        // avatar 富化(投影不存 avatar;display_name 取自投影):批量防 N+1,缺 → null。
        let ids: Vec<Uuid> = result.rows.iter().map(|r| r.id).collect();
        let briefs = self.profiles.batch(&ids).await?;
        let items: Vec<AdminUserView> = result
            .rows
            .into_iter()
            .map(|row| AdminUserView {
                id: row.id,
                username: row.username,
                email: row.email,
                email_verified: row.email_verified,
                created_at: row.created_at,
                updated_at: row.updated_at,
                roles: platform_roles(row.roles), // 账号目录:平台角色
                display_name: row.display_name,   // 投影(可搜键)
                avatar_url: briefs.get(&row.id).and_then(|b| b.avatar_url.clone()), // 富化(display-only)
            })
            .collect();

        Ok(match page {
            PageParams::Offset { page, size, .. } => {
                Page::new_with_offset(items, OffsetPosition { page, size }, result.total)
            }
            PageParams::Cursor { limit, .. } => {
                Page::new_with_cursor(items, limit, result.next_after)
            }
        })
    }

    /// 回退路:idm 单 schema 主查询(过滤 + 排序 + 分页)→ 批量富化 profile → `Page<AdminUserView>`。
    /// 现有(pre-search)逻辑原样保留,不支持 `q`/`display_name` 排序(由 `list()` 提前 422)。
    async fn list_via_idm(
        &self,
        filter: &ListUsers,
        page: PageParams,
    ) -> Result<Page<AdminUserView>, AppError> {
        let idm_filter = UserListFilter {
            username: filter.username.clone(),
            roles_any: filter.roles_any(),
            roles_none: filter.roles_none(),
            created_from: filter.created_from,
            created_to: filter.created_to,
        };
        let idm_page = match &page {
            PageParams::Offset {
                page,
                size,
                with_total,
            } => ListPage::Offset {
                offset: (page - 1) * size,
                limit: *size,
                with_total: *with_total,
            },
            // 回退路只放行按 id keyset 的排序(见 `list()`),锚点只用 id。
            PageParams::Cursor { after, limit } => ListPage::Cursor {
                after: after.map(|anchor| anchor.id),
                limit: *limit,
            },
        };
        let result = self
            .users
            .list(
                &idm_filter,
                filter.sort_by.to_idm(),
                SortDirection::from(filter.order),
                &idm_page,
            )
            .await?;

        // 富化:本页 user_id 一次 batch(防 N+1);缺 → display_name/avatar 降级 null。
        let ids: Vec<Uuid> = result.rows.iter().map(|r| r.id).collect();
        let briefs = self.profiles.batch(&ids).await?;
        let items: Vec<AdminUserView> = result
            .rows
            .into_iter()
            .map(|row| {
                let brief = briefs.get(&row.id);
                AdminUserView {
                    id: row.id,
                    username: row.username,
                    email: row.email,
                    email_verified: row.email_verified,
                    created_at: row.created_at,
                    updated_at: Some(row.updated_at),
                    roles: platform_roles(row.roles),
                    display_name: brief.and_then(|b| b.display_name.clone()),
                    avatar_url: brief.and_then(|b| b.avatar_url.clone()),
                }
            })
            .collect();

        Ok(match page {
            PageParams::Offset { page, size, .. } => {
                Page::new_with_offset(items, OffsetPosition { page, size }, result.total)
            }
            PageParams::Cursor { limit, .. } => {
                Page::new_with_cursor(items, limit, result.next_after.map(CursorAnchor::new))
            }
        })
    }

    /// 建号(原子含角色)。名→id 解析(未知 → 422)→ hash → idm 事务建。
    pub async fn create(
        &self,
        request: CreateUser,
        by: Option<&str>,
    ) -> Result<AdminUserView, AppError> {
        request.validate()?;
        // 去重角色 id(保序):create_with_roles 靠 ON CONFLICT 去重,响应须与落库一致
        // (否则传 [admin, admin] 会让 201 回显两个 admin)。
        let mut seen = HashSet::new();
        let role_ids: Vec<Uuid> = request
            .roles
            .iter()
            .copied()
            .filter(|id| seen.insert(*id))
            .collect();
        // 传入的是角色 id:校验都存在(未知 → 422),并取其名字组装视图。
        let role_names = self.role_names_by_ids(&role_ids).await?;
        let hash = self.hash_password(request.password.clone()).await?;
        let user = self
            .users
            .create_with_roles(
                NewUser {
                    username: &request.username,
                    email: request.email.as_deref(),
                    password_hash: &hash,
                    quick_signup: false,
                },
                &role_ids,
                by,
            )
            .await?;
        // 新号 display_name 通常 null。
        self.enrich_view(user, role_names).await
    }

    /// 详情。不存在/软删/隐藏账号 → 404。
    pub async fn get(&self, id: Uuid) -> Result<AdminUserView, AppError> {
        // 账号和角色在 idm,一条查询;资料在 app。两个连接池,所以同时查。同一个池的**不要**这样并行:一个请求同时向一个池要两条
        // 连接,池满时排队的就多一倍,原来排得到的请求也会等过 5 秒回 503(`tests/http_pool_usage.rs` 守着 idm 的池)。
        let ids = [id];
        let (account, briefs) = tokio::join!(
            self.users.find_with_roles(id, self.roles.as_ref()),
            self.profiles.batch(&ids)
        );
        let account = account?;
        if is_hidden_account(&account.roles) {
            return Err(AppError::NotFound);
        }
        Ok(account_view(account.user, account.roles, &briefs?))
    }

    /// 目标是隐藏账号(持 [`HIDDEN_PLATFORM_ROLES`])→ 404(`NotFound`,和不存在一样);其余(含不存在的 id)放行。
    /// 后台按 id 动账号的接口(账号、资料、成员、防接管闸)在任何写之前调它。
    pub async fn reject_hidden(&self, id: Uuid) -> Result<(), AppError> {
        if is_hidden_account(&self.roles.roles_for_user(id).await?) {
            Err(AppError::NotFound)
        } else {
            Ok(())
        }
    }

    /// 全部存活的隐藏账号(按隐藏角色名列 idm 账号;系统所有者最多一个,所以通常 0 或 1 个)。
    /// 给别的模块排除它们用(登录日志按 id / 用户名排除,经组合根的适配器取)。
    pub async fn hidden_accounts(&self) -> Result<Vec<UserListRow>, AppError> {
        const BATCH: u64 = 200;
        let filter = UserListFilter {
            roles_any: hidden_role_names(),
            ..Default::default()
        };
        let mut accounts = Vec::new();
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
            accounts.extend(page.rows);
            if fetched < BATCH {
                return Ok(accounts);
            }
            offset += BATCH;
        }
    }

    /// 改身份(PUT 全量)。
    pub async fn update(
        &self,
        id: Uuid,
        request: UpdateUser,
        by: Option<&str>,
    ) -> Result<AdminUserView, AppError> {
        request.validate()?;
        self.reject_hidden(id).await?;
        let user = self
            .users
            .update(id, &request.username, request.email.as_deref(), by)
            .await?;
        let roles = self.roles.roles_for_user(id).await?;
        self.enrich_view(user, roles).await
    }

    /// 软删 + best-effort 撤会话(失败仅 warn,不阻断:用户已删,refresh 下次必失败)。
    pub async fn delete(&self, id: Uuid, by: Option<&str>) -> Result<(), AppError> {
        self.reject_hidden(id).await?;
        self.users.soft_delete(id, by).await?;
        if let Err(error) = self.sessions.revoke_all(id, None).await {
            tracing::warn!(error = %error, user_id = %id, "软删后撤销会话失败(best-effort,不阻断)");
        }
        Ok(())
    }

    /// 全量设角色(原子替换)。传角色 id;未知 id → 422。
    pub async fn set_roles(
        &self,
        id: Uuid,
        request: SetRoles,
        by: Option<&str>,
    ) -> Result<AdminUserView, AppError> {
        use std::str::FromStr;

        // 先确认用户存在(不存在/软删 → 404):否则空 roles 会对幽灵/软删用户做空替换 +
        // 发 outbox 事件,却仍在末尾 get() 才报 404(幽灵事件 + 清掉软删用户的角色行)。
        self.users.find_by_id(id).await?;
        self.reject_hidden(id).await?;
        // 校验 id 都存在(未知 → 422),再原子替换。get() 会重取名字组装视图。
        let new_names = self.role_names_by_ids(&request.roles).await?;
        // 读改写防丢:闭集外存量角色在读模型/目录里都不可见(parse_lossy 跳过),按所见全量
        // 替换会把它静默剥除且无从补选 —— fail-closed 409,提示先清数据(或显式带上该角色 id)。
        let stripped: Vec<String> = self
            .roles
            .roles_for_user(id)
            .await?
            .into_iter()
            .filter(|n| RoleName::from_str(n).is_err() && !new_names.contains(n))
            .collect();
        if !stripped.is_empty() {
            return Err(AppError::Conflict(format!(
                "user holds roles outside the closed set: {} — resolve the data anomaly (or include them explicitly) before replacing roles",
                stripped.join(", ")
            )));
        }
        self.roles.set_roles(id, &request.roles, by).await?;
        self.get(id).await
    }

    /// 角色目录(admin 分配候选)。账号管理只授**平台角色**(租户角色经租户成员关系授予),
    /// 故只列 `scope = platform` 的存活角色,包成单页游标(角色小而有界,不真分页)。
    pub async fn list_roles(&self) -> Result<Page<Role>, AppError> {
        // 不在闭集的角色行(存量脏数据)跳出目录 + warn,不打挂端点。
        let items: Vec<Role> = self
            .roles
            .list()
            .await?
            .into_iter()
            .filter(|r| r.scope == RoleScope::Platform)
            .filter_map(|role| match Role::try_from(role) {
                Ok(parsed) => Some(parsed),
                Err(name) => {
                    RoleName::warn_unknown(&name); // 与 parse_lossy 同口径(每进程每名一次)
                    None
                }
            })
            .collect();
        let limit = items.len().max(1) as u64;
        Ok(Page::new_with_cursor(items, limit, None))
    }

    /// 管理员重置密码 + best-effort 撤会话(强制重新登录;撤失败仅 warn)。
    pub async fn reset_password(&self, id: Uuid, request: ResetPassword) -> Result<(), AppError> {
        request.validate()?;
        // 存在性守卫(镜像 set_roles):缺失/软删用户 → 404,且不白算 hash / 撤会话。pinned idm 的 PG
        // update_password 不自校验存在(不查 rows_affected / deleted_at),不守则内存↔PG 分叉:PG 会对
        // 幽灵/软删用户返 204 并改写其 password_hash,违背文档的 404 契约。
        self.users.find_by_id(id).await?;
        self.reject_hidden(id).await?;
        let hash = self.hash_password(request.new_password).await?;
        self.users.update_password(id, &hash).await?;
        // 撤会话 fail-closed(区别于 delete 的 best-effort):refresh 路径不验密码,撤失败=旧 refresh
        // 会话仍可续签 → 改密到 refresh TTL 才真生效。对齐 idm 自助 change_password(那边也 `?`)。
        self.sessions.revoke_all(id, None).await?;
        Ok(())
    }

    /// 密码哈希是 CPU 密集的(十几毫秒,还可能排队),放到阻塞线程池:直接算会占住一条 async 工作线程,别的请求跟着等。
    async fn hash_password(&self, password: String) -> Result<String, AppError> {
        let hasher = Arc::clone(&self.hasher);
        let hash = task::spawn_blocking(move || hasher.hash(&password))
            .await
            .context("密码哈希任务异常")?;
        Ok(hash?)
    }

    /// 目标用户**现有**的**原始**角色名(未过滤闭集;不存在/软删 → 404)。
    ///
    /// 守卫专用,**刻意不走** `get()` 的 `AdminUserView.roles` —— 那是 `RoleName::parse_lossy`
    /// 的读模型,闭集外的角色名被静默丢掉。而 `Policy` 是从 `role_permissions` 表原样载入的
    /// `HashMap<String, _>`,**不按闭集过滤**:存量/手工 INSERT 的角色(如带 content:delete 的
    /// `editor`)确实持有真权限。拿 lossy 名喂提权闸 = 目标只持闭集外高权角色时闸空过,
    /// 中间管理员照样能改它密码再登入 —— 正是 `role_names_by_ids` 上面那段注释说的
    /// "守卫与落库看不同目录 → 提权闸失明",只不过换到了目标侧。
    ///
    /// **不**隐藏系统所有者:这是给闸用的原始事实(防接管闸、`DELETE /me` 的「所有者不能注销自己」都靠它看出 owner)。
    /// 后台按 id 的接口要对隐藏账号 404,在调它之前先 [`Self::reject_hidden`]。
    pub async fn raw_role_names(&self, id: Uuid) -> Result<Vec<String>, AppError> {
        Ok(self
            .users
            .find_with_roles(id, self.roles.as_ref())
            .await?
            .roles)
    }

    /// 角色 id → **原始**角色名(未过滤目录;未知 id → 422;**租户角色 → 422**:账号管理写的是
    /// `user_roles` = 平台角色,租户角色写进去不生效,要经租户成员关系授予)。handler 守卫(提权/自锁)与
    /// service 落库校验共用**这一个**实现 —— 守卫与落库看不同目录曾造成提权闸失明,单一实现
    /// 从结构上封死该分裂面;未知 id 在守卫处就 422,也不会让自锁闸抢先误报 409。
    /// ponytail: 守卫与落库各调一次 = 每个管理写操作拉两次全量目录;目录极小,合并需把名字穿透 service 签名。
    pub async fn role_names_by_ids(&self, ids: &[Uuid]) -> Result<Vec<String>, AppError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let by_id: HashMap<Uuid, (String, RoleScope)> = self
            .roles
            .list()
            .await?
            .into_iter()
            .map(|r| (r.id, (r.name, r.scope)))
            .collect();
        ids.iter()
            .map(|id| match by_id.get(id) {
                None => Err(AppError::Validation(format!("unknown role: {id}"))),
                Some((name, RoleScope::Tenant)) => Err(AppError::Validation(format!(
                    "role {name} is a tenant role: grant it through tenant membership, account management only grants platform roles"
                ))),
                Some((name, RoleScope::Platform)) => Ok(name.clone()),
            })
            .collect()
    }

    /// 组 `AdminUserView`(单用户 + 一次 profile 富化)。
    async fn enrich_view(&self, user: User, roles: Vec<String>) -> Result<AdminUserView, AppError> {
        let briefs = self.profiles.batch(&[user.id]).await?;
        Ok(account_view(user, roles, &briefs))
    }
}

// 单元测试在同目录的 `user_admin_service_tests.rs`(比产品代码还长)。用 `#[path]` 挂进来而不是建
// `user_admin_service/` 目录:本文件保持叶子模块。
#[cfg(test)]
#[path = "user_admin_service_tests.rs"]
mod tests;
