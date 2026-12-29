//! idm 默认数据 seed —— **进程内启动时**(`AppState::try_new`,见 [`crate::app::app_state`])或**显式 CLI**
//! (`src/bin/seed.rs`)两条路共用此核心。幂等:role / 租户 upsert、账号 find-or-create、平台角色与成员关系取并集补齐,
//! 可重复跑、可并发。
//!
//! 分工:**角色集 / 权限集 / role→权限默认**是代码闭集(`kernel::authorization::{RoleName, Permission}`,不做动态 CRUD);
//! **租户与账号**(实例数据 + 密码)归 `seed.toml`(编译期 `include_str!` 嵌入,`SEED_FILE` 可覆盖)。
//!
//! 格式(spec §4.7):
//! ```toml
//! [[tenants]]                      # slug = "default" 时 id 固定为默认租户
//! slug = "default"
//! name = "默认组织"
//!
//! [[users]]                        # 旧名 [[accounts]] 仍认
//! username = "owner"
//! password = "pwd"
//! platform_roles = ["owner"]       # 平台角色(经 user_roles,进 JWT roles):owner / superadmin / platform_admin
//! tenants = [{ slug = "default", roles = ["admin"] }]  # 成员关系 + 租户角色
//! ```
//! 旧格式的 `roles = [...]` 仍认:按 `RoleName::scope()` 拆,平台角色进 `platform_roles`,
//! 租户角色进默认租户的成员关系。

use std::collections::{BTreeSet, HashMap};
use std::fs;

use anyhow::Context;
use serde::Deserialize;
use uuid::Uuid;

use crate::features::profile::{ProfileFields, ProfileRepo};
use crate::kernel::authorization::{Permission, Policy, RoleName};
use crate::kernel::tenant_id::DEFAULT_TENANT_ID;
use idm::{
    IdmError, ListPage, MemberKey, MemberRepo, NewRole, NewTenant, NewUser, PasswordHasher,
    RoleRepo, RoleScope, SortDirection, TenantRepo, UserListFilter, UserRepo, UserSortBy,
    UserWithHash,
};

/// 编译期嵌入的默认 seed(仓库根 `seed.toml`)。`SEED_FILE` 设了则读外部文件覆盖。
/// 注:Docker 构建需把 `seed.toml` 拷进 builder 上下文(见 Dockerfile),否则 `include_str!` 编译失败。
const EMBEDDED_SEED: &str = include_str!("../../seed.toml");

/// 默认租户的 slug(固定 id = [`DEFAULT_TENANT_ID`])。
pub const DEFAULT_TENANT_SLUG: &str = "default";

/// 外置 seed:**租户 + 账号**(实例数据 + 密码,`SEED_FILE` 可覆盖)。角色集 / 权限集 / role→权限
/// 默认全收进代码枚举(`RoleName` / `Permission`)—— 封闭集、不做动态 CRUD(角色**有哪些权限**才可
/// 运行时改,落 `role_permissions` 表)。
#[derive(Deserialize, Default)]
pub struct SeedData {
    #[serde(default)]
    tenants: Vec<TenantSeed>,
    #[serde(default, alias = "accounts")]
    users: Vec<UserSeed>,
}

/// 一个租户。`slug = "default"` → id 固定为默认租户(写了别的 id 报错);其余不写 id 按 slug 找或建。
#[derive(Deserialize, Clone)]
pub(crate) struct TenantSeed {
    #[serde(default)]
    id: Option<Uuid>,
    slug: String,
    name: String,
}

/// 一个账号(`[[users]]`,旧名 `[[accounts]]`):用户名 / 密码 + 平台角色 + 成员关系。
#[derive(Deserialize, Clone)]
pub(crate) struct UserSeed {
    username: String,
    #[serde(default)]
    email: Option<String>,
    password: String,
    /// 平台角色(`RoleName::scope() == Platform`)。
    #[serde(default)]
    platform_roles: Vec<String>,
    /// 成员关系:在哪些租户(按 slug)、是什么租户角色。
    #[serde(default)]
    tenants: Vec<MembershipSeed>,
    /// **旧格式**(多租户之前的 `[[accounts]].roles`):按角色作用域拆 —— 平台角色并进 `platform_roles`,
    /// 租户角色并进默认租户的成员关系。新文件别用。
    #[serde(default)]
    roles: Vec<String>,
    /// 初始 profile 的显示名(可选)。落 **app schema** 的 profiles 表,只在 app/idm 同进程
    /// (`Mount::Both`)时写 —— 见 [`apply_profiles`]。不设 = 建一行各段为 null 的空资料。
    #[serde(default)]
    display_name: Option<String>,
}

/// 一条成员关系:租户 slug + 该租户里的角色。
#[derive(Deserialize, Clone)]
pub(crate) struct MembershipSeed {
    pub(crate) slug: String,
    #[serde(default)]
    pub(crate) roles: Vec<String>,
}

impl UserSeed {
    /// 生效的平台角色:`platform_roles` ∪ 旧格式 `roles` 里的平台角色(去重保序)。
    fn effective_platform_roles(&self) -> Vec<String> {
        let legacy = self
            .roles
            .iter()
            .filter(|r| role_scope(r) == Some(RoleScope::Platform));
        dedup(self.platform_roles.iter().chain(legacy))
    }

    /// 是否声明了某个平台角色(新旧格式都算)。
    pub(crate) fn declares(&self, role: RoleName) -> bool {
        self.effective_platform_roles()
            .iter()
            .any(|r| r == role.as_str())
    }

    /// 生效的成员关系:`tenants` + 旧格式 `roles` 里的租户角色(并进默认租户)。同 slug 合并、角色去重。
    fn effective_memberships(&self) -> Vec<MembershipSeed> {
        let mut out: Vec<MembershipSeed> = Vec::new();
        let legacy: Vec<String> = self
            .roles
            .iter()
            .filter(|r| role_scope(r) != Some(RoleScope::Platform))
            .cloned()
            .collect();
        let legacy = (!legacy.is_empty()).then(|| MembershipSeed {
            slug: DEFAULT_TENANT_SLUG.to_owned(),
            roles: legacy,
        });
        for membership in self.tenants.iter().cloned().chain(legacy) {
            match out.iter_mut().find(|o| o.slug == membership.slug) {
                Some(existing) => {
                    existing.roles = dedup(existing.roles.iter().chain(membership.roles.iter()))
                }
                None => out.push(MembershipSeed {
                    roles: dedup(membership.roles.iter()),
                    ..membership
                }),
            }
        }
        out
    }
}

fn dedup<'name>(names: impl Iterator<Item = &'name String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        if !out.contains(name) {
            out.push(name.clone());
        }
    }
    out
}

/// 闭集内角色的作用域;闭集外 → `None`。
fn role_scope(name: &str) -> Option<RoleScope> {
    let parsed: Result<RoleName, _> = name.parse();
    parsed.ok().map(|r| r.scope())
}

/// 校验 seed 引用的角色:必须是闭集内角色,且作用域对得上(平台角色只能进 `platform_roles`、租户角色只能进成员关系)。
fn check_role(username: &str, role: &str, expect: RoleScope) -> anyhow::Result<()> {
    match role_scope(role) {
        None => anyhow::bail!("账号 {username} 引用了未声明的角色 {role}"),
        Some(scope) if scope != expect => anyhow::bail!(
            "账号 {username} 把角色 {role}({scope:?} 角色)写在了 {expect:?} 的位置:平台角色写 platform_roles,租户角色写 tenants.roles"
        ),
        Some(_) => Ok(()),
    }
}

impl SeedData {
    /// 只有账号(没有租户声明)的 seed —— mock 的演示账号复用 [`apply`] 用(引用的租户须已存在)。
    pub(crate) fn new_with_users(users: Vec<UserSeed>) -> Self {
        Self {
            tenants: Vec::new(),
            users,
        }
    }

    /// 载入:`path`(来自 `Config.seed_file`,即 `SEED_FILE`)指定的外部文件优先,否则用编译期嵌入的默认。
    /// 角色引用 / 作用域 / 默认租户 id 在这里就校验,写错启动即挂。
    pub fn try_new(path: Option<&str>) -> anyhow::Result<Self> {
        let content = match path {
            Some(path) => {
                fs::read_to_string(path).with_context(|| format!("读 SEED_FILE {path} 失败"))?
            }
            None => EMBEDDED_SEED.to_owned(),
        };
        let data: Self = toml::from_str(&content).context("解析 seed 数据失败")?;
        data.validate()?;
        Ok(data)
    }

    /// 校验租户 id、系统所有者唯一、角色引用与作用域(见 [`check_role`])。
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        for tenant in &self.tenants {
            tenant_seed_id(tenant)?;
        }
        // 系统所有者最多一个(2026-12-17):只能由 seed 声明,且只能声明给一个账号。superadmin 不限个数。
        let owners: Vec<&str> = self
            .users
            .iter()
            .filter(|u| u.declares(RoleName::Owner))
            .map(|u| u.username.as_str())
            .collect();
        anyhow::ensure!(
            owners.len() <= 1,
            "owner(系统所有者)只能有一个,seed 却声明给了 {} 个账号:{}(超管用 superadmin,可以有多个)",
            owners.len(),
            owners.join(", ")
        );
        for user in &self.users {
            for role in user.effective_platform_roles() {
                check_role(&user.username, &role, RoleScope::Platform)?;
            }
            for membership in user.effective_memberships() {
                for role in &membership.roles {
                    check_role(&user.username, role, RoleScope::Tenant)?;
                }
            }
        }
        Ok(())
    }

    /// role→权限**默认**映射 → app 内存授权 `Policy`(无 `APP_DB_HOST` 时用)。默认来自 `RoleName` 代码;
    /// `implies` 展开在 `Policy::new`。**permissions 不写进 idm 库**。
    #[must_use]
    pub fn policy(&self) -> Policy {
        Policy::new(
            RoleName::ALL
                .iter()
                .map(|r| (r.as_str().to_owned(), r.default_permissions())),
        )
    }

    /// 账号引用到的角色名(平台 + 租户;供 `Policy::assert_roles_covered` 启动期校验:每个被授予的 role 都得有策略条目)。
    #[must_use]
    pub fn granted_roles(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for user in &self.users {
            set.extend(user.effective_platform_roles());
            for membership in user.effective_memberships() {
                set.extend(membership.roles);
            }
        }
        set.into_iter().collect()
    }

    /// 权限词表(权限 + 说明)—— 供 `policy_repo::seed_authorization` upsert 进 `permissions` 表。源自 `Permission` 代码闭集。
    pub fn permission_catalog(&self) -> impl Iterator<Item = PermissionCatalogEntry> + use<> {
        Permission::ALL
            .into_iter()
            .map(|permission| PermissionCatalogEntry {
                permission,
                description: permission.description(),
            })
    }

    /// role→权限**默认**映射(implies 未展开,展开在 `Policy::new`)——
    /// 供 `policy_repo::seed_authorization` bootstrap `role_permissions` 表(`ON CONFLICT DO NOTHING`,不覆盖运行期改动)。
    pub fn role_permission_mappings(&self) -> impl Iterator<Item = RolePermissionMapping> + use<> {
        RoleName::ALL.into_iter().map(|role| RolePermissionMapping {
            role_name: role.as_str(),
            permissions: role.default_permissions(),
        })
    }
}

/// [`SeedData::permission_catalog`] 的一项:权限与它的说明。
#[derive(Clone, Copy, Debug)]
pub struct PermissionCatalogEntry {
    pub permission: Permission,
    pub description: &'static str,
}

/// [`SeedData::role_permission_mappings`] 的一项:角色名与它的默认权限(implies 未展开)。
#[derive(Clone, Debug)]
pub struct RolePermissionMapping {
    pub role_name: &'static str,
    pub permissions: Vec<Permission>,
}

/// seed / mock 写 idm 要用的仓储(内存模式须 `new_shared_with` 同一份存储,PG 模式同一个 idm 池)。
#[derive(Clone, Copy)]
pub struct IdmSeedRepos<'repos> {
    pub users: &'repos dyn UserRepo,
    pub roles: &'repos dyn RoleRepo,
    pub tenants: &'repos dyn TenantRepo,
    pub members: &'repos dyn MemberRepo,
}

/// 租户声明的固定 id:`default` 恒为默认租户(写了别的 id → 错);其余用声明的(可无)。
fn tenant_seed_id(tenant: &TenantSeed) -> anyhow::Result<Option<Uuid>> {
    if tenant.slug == DEFAULT_TENANT_SLUG {
        let default = DEFAULT_TENANT_ID.as_uuid();
        anyhow::ensure!(
            tenant.id.is_none_or(|id| id == default),
            "slug = \"default\" 的租户 id 固定为 {default},不能改"
        );
        return Ok(Some(default));
    }
    if let Some(id) = tenant.id {
        anyhow::ensure!(!id.is_nil(), "租户 {} 的 id 不能是 nil UUID", tenant.slug);
    }
    Ok(tenant.id)
}

/// 幂等确保一个租户存在,返回其 id。固定 id → `upsert_fixed`(已存在原样返回,不改名);
/// 否则按 slug 找,找不到再建(并发另一实例抢先建 → 退回按 slug 取)。
pub(crate) async fn ensure_tenant(
    tenants: &dyn TenantRepo,
    tenant: &TenantSeed,
    by: Option<&str>,
) -> anyhow::Result<Uuid> {
    if let Some(id) = tenant_seed_id(tenant)? {
        let got = tenants
            .upsert_fixed(id, tenant_fields(tenant), by)
            .await
            .with_context(|| format!("seed 租户 {} 失败", tenant.slug))?;
        return Ok(got.id);
    }
    match tenants.get_by_slug(&tenant.slug).await {
        Ok(found) => return Ok(found.id),
        Err(IdmError::NotFound) => {}
        Err(error) => return Err(anyhow::anyhow!("查租户 {} 失败: {error:?}", tenant.slug)),
    }
    match tenants.create(tenant_fields(tenant), by).await {
        Ok(created) => Ok(created.id),
        // 并发 seed 抢先建了 → 取它;slug 被**已删除**租户占着(不复用)→ get_by_slug 也 NotFound → 报错
        Err(IdmError::Conflict(_)) => Ok(tenants
            .get_by_slug(&tenant.slug)
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "租户 slug {} 已被占用(可能是已删除的租户,slug 不复用): {error:?}",
                    tenant.slug
                )
            })?
            .id),
        Err(error) => Err(anyhow::anyhow!("seed 租户 {} 失败: {error:?}", tenant.slug)),
    }
}

/// seed 里的租户 → idm 建租户的字段。
fn tenant_fields(tenant: &TenantSeed) -> NewTenant<'_> {
    NewTenant {
        slug: &tenant.slug,
        name: &tenant.name,
    }
}

/// 已存在账号的平台角色**幂等补授**。写**并集**(现有平台角色 ∪ seed 声明),经 `set_roles` 落。
///
/// 为什么不是 `grant`:`grant` 只往 `user_roles` 插一行、**不发任何事件** —— idm 库里角色对了,
/// 但 CQRS 投影(账号目录 `account_index.roles`)收不到通知,会永久停在旧值(后台列表角色显示错、
/// `roles_any`/`roles_none` 过滤漏人),只能手工跑 rebuild_search 自愈。这与首建路径当初从
/// `create` + `grant` 改成 `create_with_roles` 是**同一个 bug**,当时只修了兄弟分支。
/// `set_roles` 在事务内 emit `user.roles_set`,投影据此收敛。
///
/// 为什么是并集而非直接写声明集:`set_roles` 是**原子全量替换** —— 直接写声明集会把运行期
/// 授予的平台角色清掉(重启即掉权,另一个 bug)。`grant` 的加性语义是刻意的,这里保住它。
/// 并集与现有相同 → 不写不发事件(幂等重跑无副作用)。
///
/// `current` 来自 `roles_for_user`(**只回平台角色**):`user_roles` 里多租户之前遗留的租户角色行
/// (迁移已复制进默认租户的 `member_roles`,读取时也被过滤)在补授时会被清掉 —— 它们本来就不生效。
async fn ensure_roles_with_event(
    roles: &dyn RoleRepo,
    user_id: Uuid,
    declared: &[String],
    by: Option<&str>,
) -> anyhow::Result<()> {
    let current = roles.roles_for_user(user_id).await?;
    if !declared.iter().any(|d| !current.contains(d)) {
        return Ok(()); // 声明的角色都已在身 → 幂等:无写、无事件
    }
    let union = role_ids_by_name(roles, current.iter().chain(declared.iter())).await?;
    roles.set_roles(user_id, &union, by).await?;
    Ok(())
}

/// 已存在的账号、库里又不是全新部署时(见 [`apply`]):当前不持 superadmin 就从这次要补授的平台角色里去掉它并警告
/// —— 超管的任免归系统所有者,运行期撤掉的超管不能因为写在 seed 里(密码还对得上)就在重启时被加回去。
/// 其余声明照常(平台管理员沿用「只补不删」)。
async fn without_superadmin_regrant(
    roles: &dyn RoleRepo,
    user_id: Uuid,
    username: &str,
    declared: &[String],
) -> anyhow::Result<Vec<String>> {
    let superadmin = RoleName::Superadmin.as_str();
    if !declared.iter().any(|r| r == superadmin) {
        return Ok(declared.to_vec());
    }
    if roles
        .roles_for_user(user_id)
        .await?
        .iter()
        .any(|r| r == superadmin)
    {
        return Ok(declared.to_vec());
    }
    tracing::warn!(
        username = %username,
        "seed 给已存在的账号 {username} 声明了 superadmin,但它现在不是超管:不补授(超管只在 seed 首次建号时授出,\
         之后由系统所有者在后台任免;可能是被撤销了)。要让它当超管,由系统所有者在后台任命;否则从 seed 去掉这个角色即可消掉这条警告"
    );
    Ok(declared
        .iter()
        .filter(|r| *r != superadmin)
        .cloned()
        .collect())
}

/// 角色名 → id(去重保序)。走 `list()`(**不是**闭集):现有授予可能含闭集外的历史 / 手工角色,
/// 映射不到就会被并集漏掉 —— 那等于把它清掉。存活角色恒在 `list()` 里;真映射不到说明目录与授予
/// 不一致,宁可报错也不静默丢角色。
async fn role_ids_by_name<'name>(
    roles: &dyn RoleRepo,
    names: impl Iterator<Item = &'name String>,
) -> anyhow::Result<Vec<Uuid>> {
    let by_name: HashMap<String, Uuid> = roles
        .list()
        .await?
        .into_iter()
        .map(|r| (r.name, r.id))
        .collect();
    let mut ids: Vec<Uuid> = Vec::new();
    for name in names {
        match by_name.get(name) {
            Some(&id) if !ids.contains(&id) => ids.push(id),
            Some(_) => {}
            None => anyhow::bail!("角色 {name} 已授予但不在角色目录中"),
        }
    }
    Ok(ids)
}

/// [`ensure_membership`] 要确保的一条成员关系。
#[derive(Clone, Copy, Debug)]
pub(crate) struct Membership<'roles> {
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    /// 声明的租户角色名。
    pub roles: &'roles [String],
}

/// 幂等确保成员关系 + 租户角色(取**并集**,同平台角色的理由:不清掉运行期授的租户角色)。
/// 不是成员 → `add`(发 `tenant.member_added`);已是成员 → 声明的角色都在身就不动,否则 `set_roles`
/// 写并集(发 `tenant.member_roles_set`)。**不改成员状态**:运行期被停用的成员,重跑 seed 不会被恢复。
pub(crate) async fn ensure_membership(
    repos: IdmSeedRepos<'_>,
    membership: Membership<'_>,
    by: Option<&str>,
) -> anyhow::Result<()> {
    let Membership {
        tenant_id,
        user_id,
        roles: declared,
    } = membership;
    let key = MemberKey { tenant_id, user_id };
    let existing = match repos.members.get(key).await? {
        Some(found) => found,
        None => {
            let ids = role_ids_by_name(repos.roles, declared.iter()).await?;
            match repos.members.add(key, &ids, by).await {
                Ok(_) => return Ok(()),
                // 并发 seed 抢先加了 → 当已是成员走并集
                Err(IdmError::Conflict(_)) => repos
                    .members
                    .get(key)
                    .await?
                    .context("并发 seed 冲突后仍查不到成员关系")?,
                Err(error) => return Err(anyhow::anyhow!("加成员失败: {error:?}")),
            }
        }
    };
    if !declared.iter().any(|d| !existing.roles.contains(d)) {
        return Ok(()); // 幂等:无写、无事件
    }
    let union = role_ids_by_name(repos.roles, existing.roles.iter().chain(declared.iter())).await?;
    repos.members.set_roles(key, &union, by).await?;
    Ok(())
}

/// 系统所有者最多一个:库里已经有**别的**账号持有 owner 时,拒绝再把它授给 `username`(seed 换了所有者的
/// 用户名、或两份 seed 各声明一个都会撞到这里)。要换人先在库里处理掉旧的 —— seed 不替你剥夺谁的 owner。
async fn ensure_sole_owner(
    repos: IdmSeedRepos<'_>,
    declared_user: Option<Uuid>,
    username: &str,
) -> anyhow::Result<()> {
    let holders = role_holders(repos.users, RoleName::Owner).await?;
    let others: Vec<&str> = holders
        .iter()
        .filter(|h| Some(h.user_id) != declared_user)
        .map(|h| h.username.as_str())
        .collect();
    anyhow::ensure!(
        others.is_empty(),
        "owner(系统所有者)只能有一个:库里已有账号 {} 持有 owner,seed 不能再授给 {username}(要换人先处理掉旧的)",
        others.join(", ")
    );
    Ok(())
}

/// 一条**已过时**的 seed 声明:声明了 `role`,但库里现有的持有者(`holders`,逗号分隔的用户名)说明这条声明不该再执行。
#[derive(Debug, PartialEq, Eq)]
struct StaleDeclaration {
    role: RoleName,
    holders: String,
}

/// 这个账号的 owner 声明是否**已过时**(`declared` = 按声明的用户名查到的账号,查不到为 `None`):库里恰好有一个存活的
/// owner,且不是声明的那个账号(多半是所有者经 `PUT /frontend/auth/me` 改了用户名)。零个(首次 seed)/ 就是它 /
/// 多于一个(启动期检查 [`ensure_single_owner`] 已拒)→ 不算。superadmin 的声明不在这里判,见 [`apply`] 里的
/// 「只在全新部署时授超管」。
async fn stale_declaration(
    users: &dyn UserRepo,
    user_seed: &UserSeed,
    declared: Option<Uuid>,
) -> anyhow::Result<Option<StaleDeclaration>> {
    if user_seed.declares(RoleName::Owner)
        && let [only] = role_holders(users, RoleName::Owner).await?.as_slice()
        && Some(only.user_id) != declared
    {
        return Ok(Some(StaleDeclaration {
            role: RoleName::Owner,
            holders: only.username.clone(),
        }));
    }
    Ok(None)
}

/// [`apply`] 的结果:哪些已存在的账号因为**确认不了是运维建的**(密码和 seed 对不上)被跳过了补授。
/// 跳过的账号 [`apply_profiles`] 也不给建初始资料(抢注者不该拿到 seed 里的显示名)。
#[derive(Debug, Default)]
pub struct SeedReport {
    pub skipped: Vec<SkippedGrants>,
}

/// 一个被跳过补授的账号:账号 id + 用户名 + 它缺的、seed 本要补给它的东西(「平台角色 x」「组织 s 的角色 r」「组织 s 的成员关系」)。
/// 判「跳没跳过」只看 `user_id`([`SeedReport::is_skipped`]):用户名是给人看的 —— seed 的用户名经 `find_by_identifier`
/// 也可能命中邮箱等于它的另一个账号,那时两边的用户名对不上。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedGrants {
    pub user_id: Uuid,
    pub username: String,
    pub missing: Vec<String>,
}

impl SeedReport {
    fn is_skipped(&self, user_id: Uuid) -> bool {
        self.skipped.iter().any(|s| s.user_id == user_id)
    }
}

/// seed 要给一个**已存在**的同名账号补授它还没有的东西(平台角色 / 成员关系 / 组织角色)时,先确认这个账号是运维建的:
/// 用 seed 里的密码校验它的密码 hash。对不上 → 返回 `Some(缺的项)`,调用方**跳过这个账号的全部补授**(见
/// [`skip_unverified`]:只警告,不中断启动)。否则公开注册抢注 seed 里的用户名(或 superadmin 自删后被人注册同名)
/// 就能在下次启动时白拿平台角色 / 组织管理员;而报错又会让 idm 起不来(prod 每次启动都跑 seed,运维改过密码、
/// 运行期撤过权都会撞上)。已经都有了 → 不校验(幂等重跑、运维改过密码都不受影响),返回 `None`。
async fn verify_seed_owner(
    repos: IdmSeedRepos<'_>,
    hasher: &dyn PasswordHasher,
    tenant_ids: &HashMap<String, Uuid>,
    existing: &UserWithHash,
    seed: &UserSeed,
    platform_roles: &[String],
    memberships: &[MembershipSeed],
) -> anyhow::Result<Option<SkippedGrants>> {
    let user_id = existing.user.id;
    let mut pending: Vec<String> = Vec::new();
    let current = repos.roles.roles_for_user(user_id).await?;
    for role in platform_roles.iter().filter(|r| !current.contains(r)) {
        pending.push(format!("平台角色 {role}"));
    }
    for membership in memberships {
        let tenant_id = resolve_tenant(repos.tenants, tenant_ids, &membership.slug).await?;
        match repos.members.get(MemberKey { tenant_id, user_id }).await? {
            None => pending.push(format!("组织 {} 的成员关系", membership.slug)),
            Some(have) => {
                for role in membership.roles.iter().filter(|r| !have.roles.contains(r)) {
                    pending.push(format!("组织 {} 的角色 {role}", membership.slug));
                }
            }
        }
    }
    if pending.is_empty() {
        return Ok(None);
    }
    // 库里的哈希串解析不了(坏串 / 不是本实现认得的格式)→ 同样确认不了是运维建的,按对不上处理(调用方走
    // [`skip_unverified`]);报错会让 idm 起不来(prod 每次启动都跑 seed)。
    let matches = match hasher.verify(&seed.password, &existing.password_hash) {
        Ok(matched) => matched,
        Err(error) => {
            tracing::warn!(
                username = %existing.user.username,
                "seed 校验账号 {name} 的密码时,库里存的密码哈希解析失败({error:?}):确认不了是运维建的账号,\
                 按密码对不上处理(跳过补授,启动照常)。查 idm.user_password 里这个账号的 password_hash 是否被改坏",
                name = existing.user.username,
            );
            false
        }
    };
    Ok((!matches).then(|| SkippedGrants {
        user_id,
        username: existing.user.username.clone(),
        missing: pending,
    }))
}

/// 确认不了是运维建的账号([`verify_seed_owner`] 返回了缺的项):**不授任何东西**、记进报告、打一条警告说清
/// 账号名 / 缺什么 / 为什么跳过 / 怎么处理,然后照常启动。声明的是 owner / superadmin、而库里一个都没有时,
/// 日志里另说明后果,并升为 **ERROR**(0 个不拦启动,同 [`ensure_single_owner`] 的「最多一个」;
/// 所以只能靠这条 ERROR 让人去看容器日志)。
async fn skip_unverified(
    users: &dyn UserRepo,
    report: &mut SeedReport,
    skip: SkippedGrants,
    user_seed: &UserSeed,
) -> anyhow::Result<()> {
    let no_owner = user_seed.declares(RoleName::Owner)
        && role_holders(users, RoleName::Owner).await?.is_empty();
    let no_root = (user_seed.declares(RoleName::Owner) || user_seed.declares(RoleName::Superadmin))
        && role_holders(users, RoleName::Owner).await?.is_empty()
        && role_holders(users, RoleName::Superadmin).await?.is_empty();
    let consequence = if no_root {
        "库里现在既没有系统所有者也没有超管:系统监控、登录日志、任命平台管理员、任免超管暂时都没人能用。"
    } else if no_owner {
        "库里现在没有系统所有者:任免超管暂时没人能用。"
    } else {
        ""
    };
    // 同一条日志,级别按后果分:库里缺了声明的最高角色(有能力没人能用)→ ERROR,
    // 要运维去看容器日志;其余 → WARN。tracing 的级别必须是常量,所以用宏展开两份。
    macro_rules! log_skip {
        ($level:ident) => {
            tracing::$level!(
                username = %skip.username,
                missing = %skip.missing.join("、"),
                "seed 声明的账号 {name} 已存在,但缺 {missing};它的密码和 seed 里写的对不上,确认不了是运维建的账号\
                 (可能是有人公开注册抢注了这个用户名,也可能是自己人运行期改过密码、之后又被撤掉了这些授予),\
                 跳过这个账号的全部补授,启动照常。{consequence}处理:要补授 → 在后台手动授,或把 seed 里 {name} 的 \
                 password 改成它现在的密码再启动;运行期是有意撤掉的 → 从 seed 去掉这些角色 / 成员关系即可消掉这条警告;\
                 账号不是自己人 → 在 idm 库删掉 / 改名它(idm.users)再启动",
                name = skip.username,
                missing = skip.missing.join("、"),
            )
        };
    }
    if no_owner || no_root {
        log_skip!(error);
    } else {
        log_skip!(warn);
    }
    report.skipped.push(skip);
    Ok(())
}

/// 一个持某平台角色的存活账号。
#[derive(Debug, PartialEq, Eq)]
struct RoleHolder {
    user_id: Uuid,
    username: String,
}

/// 持 `role` 的存活账号,按建号先后。最多取 50 个(只用来判「有没有 / 多于一个」并列名字)。
async fn role_holders(users: &dyn UserRepo, role: RoleName) -> anyhow::Result<Vec<RoleHolder>> {
    let filter = UserListFilter {
        roles_any: vec![role.as_str().to_owned()],
        ..Default::default()
    };
    let page = users
        .list(
            &filter,
            UserSortBy::CreatedAt,
            SortDirection::Ascending,
            &ListPage::Offset {
                offset: 0,
                limit: 50,
                with_total: false,
            },
        )
        .await?;
    let holders: Vec<RoleHolder> = page
        .rows
        .into_iter()
        .map(|user| RoleHolder {
            user_id: user.id,
            username: user.username,
        })
        .collect();
    Ok(holders)
}

/// **启动期不变量**(装配了 idm 的进程每次启动都查,不受 `seed_on_start` 控制):持 owner(系统所有者)的存活账号最多一个。
/// 任何接口都授不出 owner,但运维可能直接改库 / 两份 seed 各声明一个 —— 这里**拒绝启动**,列出这些账号,指向清理办法
/// (`scripts/prod/README.md`「升级到系统所有者」)。superadmin 不限个数。
pub async fn ensure_single_owner(users: &dyn UserRepo) -> anyhow::Result<()> {
    let holders = role_holders(users, RoleName::Owner).await?;
    let names: Vec<&str> = holders.iter().map(|h| h.username.as_str()).collect();
    anyhow::ensure!(
        holders.len() <= 1,
        "owner(系统所有者)只能有一个,库里却有 {} 个账号持有:{}。接口撤不掉 owner —— 先决定保留哪一个,\
         按 scripts/prod/README.md「升级到系统所有者」在 idm 库删掉其余账号的 owner 授予(idm.user_roles),再启动",
        holders.len(),
        names.join(", ")
    );
    Ok(())
}

/// 启动后(seed 之后)检查有没有系统所有者:没有 → WARN 说明后果(没人能任免超管),**不拦启动** ——
/// 已有部署不改 seed 也能升级。返回是否有所有者(测试用)。
pub async fn warn_if_no_owner(users: &dyn UserRepo) -> anyhow::Result<bool> {
    let present = !role_holders(users, RoleName::Owner).await?.is_empty();
    if !present {
        tracing::warn!(
            "库里没有系统所有者(owner):超管照常可用,但没人能任免超管。要设一个,在 seed 里给某个账号的 \
             platform_roles 加上 \"owner\" 再启动(见 scripts/prod/README.md「升级到系统所有者」)"
        );
    }
    Ok(present)
}

/// 按 slug 解析租户 id:先看本次声明的,再去库里找(引用了别处建好的租户)。
async fn resolve_tenant(
    tenants: &dyn TenantRepo,
    declared: &HashMap<String, Uuid>,
    slug: &str,
) -> anyhow::Result<Uuid> {
    if let Some(id) = declared.get(slug) {
        return Ok(*id);
    }
    tenants
        .get_by_slug(slug)
        .await
        .map(|t| t.id)
        .map_err(|error| {
            anyhow::anyhow!("引用了不存在的租户 slug {slug}(先在 [[tenants]] 声明): {error:?}")
        })
}

/// 幂等应用 seed:upsert role(按 `RoleName::scope()`)→ upsert 租户 → find-or-create 账号 →
/// 补授平台角色 → 补齐成员关系与租户角色。`by` = 审计主体(seeder 用 "system")。
/// **并发安全**:账号 / 租户 / 成员撞唯一约束(另一实例已建)→ 退回查已存在的,收敛不报错。
/// **已存在的账号缺声明的东西、密码又和 seed 对不上**(抢注 / 运维改过密码后运行期撤了权)→ 警告并跳过它的补授,
/// 不报错(见 [`verify_seed_owner`]);跳过了谁在返回的 [`SeedReport`] 里,把它交给 [`apply_profiles`]。
pub async fn apply(
    repos: IdmSeedRepos<'_>,
    hasher: &dyn PasswordHasher,
    data: &SeedData,
    by: Option<&str>,
) -> anyhow::Result<SeedReport> {
    data.validate()?;
    let mut report = SeedReport::default();
    // 1. 角色(幂等 upsert,作用域按代码闭集;已有库里迁移默认的 `tenant` 在这里收敛)。
    let mut role_ids: HashMap<&'static str, Uuid> = HashMap::new();
    for role in RoleName::ALL {
        let id = repos
            .roles
            .upsert(
                NewRole {
                    name: role.as_str(),
                    display_name: role.display_name(),
                    scope: role.scope(),
                },
                by,
            )
            .await
            .with_context(|| format!("seed role {} 失败", role.as_str()))?;
        role_ids.insert(role.as_str(), id);
    }

    // 2. 租户(默认租户固定 id)。
    let mut tenant_ids: HashMap<String, Uuid> = HashMap::new();
    for tenant in &data.tenants {
        let id = ensure_tenant(repos.tenants, tenant, by).await?;
        tenant_ids.insert(tenant.slug.clone(), id);
    }

    // 超管**只在全新部署时**由 seed 授出:库里既没有系统所有者、也没有超管(在处理任何账号之前判一次)。
    // 之后超管的任免归所有者 —— 被撤销、被删号、或者自己注销的超管,都不会因为还写在 seed 里就在重启时被加回 / 重建,
    // 老 seed 里留着超管改名前的用户名也不会凭空多建一个。
    let bootstrap_superadmins = role_holders(repos.users, RoleName::Owner).await?.is_empty()
        && role_holders(repos.users, RoleName::Superadmin)
            .await?
            .is_empty();

    // 3. 账号(幂等:已存在则取,否则建)。新建走 **create_with_roles** —— 让 `user.created`
    //    事件**带上平台角色**,CQRS 投影据此落 `account_index.roles`。
    let mut memberships = 0usize;
    for user_seed in &data.users {
        let username = user_seed.username.trim().to_lowercase();
        let email = user_seed.email.as_deref().map(|e| e.trim().to_lowercase());
        let memberships_declared = user_seed.effective_memberships();
        let existing = repos.users.find_by_identifier(&username).await?;
        let declared = existing.as_ref().map(|u| u.user.id);
        // 过时的 owner 声明(见 [`stale_declaration`]:多半是所有者经 PUT /frontend/auth/me 改了用户名,
        // 或旧用户名被人注册了)—— 跳过(不建第二个所有者、也不把角色授给占了旧名的账号),
        // 不报错:prod 每次启动都跑 seed,报错 = idm 起不来。
        if let Some(stale) = stale_declaration(repos.users, user_seed, declared).await? {
            let role = stale.role.as_str();
            let holders = stale.holders;
            tracing::warn!(
                declared = %username,
                role = %role,
                holders = %holders,
                "seed 声明的 {role} 账号 {username} 在库里不是现有的 {role}(现有:{holders};可能改过用户名):\
                 跳过这条声明(不新建账号、不授角色,也不动它的成员关系)。把 seed 里这一条的 username 改成库里的真名 \
                 可消掉这条警告;真要换所有者,先按 scripts/prod/README.md 处理掉旧的"
            );
            continue;
        }
        // 不是全新部署:seed 不再授超管(见上面的 bootstrap_superadmins)。
        let mut platform_roles = user_seed.effective_platform_roles();
        if !bootstrap_superadmins && user_seed.declares(RoleName::Superadmin) {
            match &existing {
                // 带着 superadmin、库里却没有这个账号:多半是超管改过用户名 / 被删 / 已注销的过时声明。即使同时声明了 owner
                // 也整条跳过 —— 否则会按旧用户名、用 seed 里的密码新建一个所有者账号,而不是把所有者给到真正在用的那个超管。
                None => {
                    tracing::warn!(
                        declared = %username,
                        "seed 声明的超管账号 {username} 在库里不存在,而库里已经有系统所有者或超管:跳过这条声明\
                         (不新建账号、不授任何角色)。超管只在全新部署时由 seed 建出,之后由系统所有者在后台任命;\
                         这个账号可能改过用户名、被删除或已注销 —— 要把所有者给现有的超管,把这一条的 username 改成库里的真名;\
                         要另建一个所有者账号,写一条只有 platform_roles = [\"owner\"] 的新账号"
                    );
                    continue;
                }
                Some(existing_user) => {
                    platform_roles = without_superadmin_regrant(
                        repos.roles,
                        existing_user.user.id,
                        &username,
                        &platform_roles,
                    )
                    .await?;
                }
            }
        }
        let resolved: anyhow::Result<Vec<Uuid>> = platform_roles
            .iter()
            .map(|name| {
                role_ids
                    .get(name.as_str())
                    .copied()
                    .with_context(|| format!("账号 {username} 引用了未声明的角色 {name}"))
            })
            .collect();
        let platform_role_ids = resolved?;
        if user_seed.declares(RoleName::Owner) {
            ensure_sole_owner(repos, declared, &username).await?;
        }
        let user_id = match existing {
            // 已存在(幂等再跑):补齐平台角色 —— 走 set_roles(并集)而非 grant(见 ensure_roles_with_event)。
            // 要补授它还没有的东西时,先确认这个同名账号是运维建的(见 verify_seed_owner);确认不了 → 警告、
            // 跳过它的全部补授(平台角色 + 成员关系),不中断启动。
            Some(existing_user) => {
                if let Some(skip) = verify_seed_owner(
                    repos,
                    hasher,
                    &tenant_ids,
                    &existing_user,
                    user_seed,
                    &platform_roles,
                    &memberships_declared,
                )
                .await?
                {
                    skip_unverified(repos.users, &mut report, skip, user_seed).await?;
                    continue;
                }
                ensure_roles_with_event(repos.roles, existing_user.user.id, &platform_roles, by)
                    .await?;
                existing_user.user.id
            }
            None => {
                let hash = hasher
                    .hash(&user_seed.password)
                    .map_err(|e| anyhow::anyhow!("argon2 hash 失败: {e:?}"))?;
                match repos
                    .users
                    .create_with_roles(
                        NewUser {
                            username: &username,
                            email: email.as_deref(),
                            password_hash: &hash,
                            quick_signup: false,
                        },
                        &platform_role_ids,
                        by,
                    )
                    .await
                {
                    Ok(created) => created.id,
                    // 并发 seed:另一实例已抢先建 → 退回补齐角色(幂等收敛,同上走 set_roles)。
                    Err(IdmError::Conflict(_)) => {
                        let existing_user = repos
                            .users
                            .find_by_identifier(&username)
                            .await?
                            .context("并发 seed 冲突后仍查不到用户")?;
                        if let Some(skip) = verify_seed_owner(
                            repos,
                            hasher,
                            &tenant_ids,
                            &existing_user,
                            user_seed,
                            &platform_roles,
                            &memberships_declared,
                        )
                        .await?
                        {
                            skip_unverified(repos.users, &mut report, skip, user_seed).await?;
                            continue;
                        }
                        let user = existing_user.user;
                        ensure_roles_with_event(repos.roles, user.id, &platform_roles, by).await?;
                        user.id
                    }
                    Err(error) => {
                        return Err(anyhow::anyhow!("seed account {username} 失败: {error:?}"));
                    }
                }
            }
        };

        // 4. 成员关系 + 租户角色(并集)。
        for membership_seed in memberships_declared {
            let tenant_id =
                resolve_tenant(repos.tenants, &tenant_ids, &membership_seed.slug).await?;
            let membership = Membership {
                tenant_id,
                user_id,
                roles: &membership_seed.roles,
            };
            ensure_membership(repos, membership, by)
                .await
                .with_context(|| {
                    format!(
                        "seed 账号 {username} 在租户 {} 的成员关系失败",
                        membership_seed.slug
                    )
                })?;
            memberships += 1;
        }
    }

    tracing::info!(
        roles = RoleName::ALL.len(),
        tenants = data.tenants.len(),
        accounts = data.users.len(),
        memberships,
        "idm seed 已应用(幂等)"
    );
    Ok(report)
}

/// seed 账号的**初始 profile**(1:1 挂 user)。跟在 [`apply`] 之后跑 —— 那时账号已在,username 才解析得到。
///
/// **跨模块、不跨 schema**:username → idm `UserRepo` 解析 user_id(标识引用),数据写 app `ProfileRepo`。
/// 同 [`crate::app::mock_data::apply`] 的范式,组合根是唯一能同时握两边的地方。
///
/// **只在 app/idm 同进程(`Mount::Both`)调**:纯 idm 进程的 `profile_repo` 是内存占位
/// (`app_pool=None`),写进去会静默丢、重启蒸发 —— 同 `router.rs` 不给纯 idm 进程挂后台资料端点的理由。
/// 分进程拓扑下初始 profile 由用户自己 PUT 建(`/profiles/me` 未建时回空资料,不阻断)。
///
/// **find-or-create,已有行绝不覆盖**:`upsert` 是全量替换,而 seed 每次启动都跑 —— 直接 upsert
/// 会把用户运行期改的 display_name/phone 清回 seed 值、连头像绑定一起解掉(每次重启资料重置)。
/// 这与 `apply` 里账号"已存在则不动密码"、角色 / 成员关系写并集是同一条铁律:
/// **seed 只负责把东西 bootstrap 出来,不负责把它按回初始值**。
///
/// `report` = 同一份 seed 的 [`apply`] 结果:被跳过补授的账号(密码对不上 seed)不建资料。
pub async fn apply_profiles(
    profiles: &dyn ProfileRepo,
    users: &dyn UserRepo,
    data: &SeedData,
    report: &SeedReport,
    by: Option<String>,
) -> anyhow::Result<()> {
    let mut created = 0usize;
    for user_seed in &data.users {
        let username = user_seed.username.trim().to_lowercase();
        let found = users.find_by_identifier(&username).await?;
        // 过时的 owner 声明 / 不是全新部署时声明的、库里不存在的超管账号:`apply` 已跳过它,这里同样跳过 ——
        // 不报错,也不给占了旧名的别人建资料。
        if (found.is_none() && user_seed.declares(RoleName::Superadmin))
            || stale_declaration(users, user_seed, found.as_ref().map(|u| u.user.id))
                .await?
                .is_some()
        {
            continue;
        }
        let user = found
            .with_context(|| format!("seed profile 的账号 {username} 在 idm 不存在(apply 先跑)"))?
            .user;
        // `apply` 因为确认不了是运维建的而跳过补授的账号(多半是抢注):同样不建 —— 不让它拿到 seed 里的显示名。
        // 按 id 判(不按用户名:seed 的用户名可能经邮箱命中另一个账号,见 [`SkippedGrants`])。
        if report.is_skipped(user.id) {
            continue;
        }
        if profiles.get(user.id).await?.is_some() {
            continue; // 幂等:已有资料 → 保持用户的现值,不按回 seed
        }
        profiles
            .upsert(
                user.id,
                ProfileFields {
                    display_name: user_seed.display_name.clone(),
                    ..Default::default()
                },
                by.clone(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("建 seed profile({username})失败: {e:?}"))?;
        created += 1;
    }
    tracing::info!(
        accounts = data.users.len(),
        profiles_created = created,
        "seed 账号的初始 profile 已应用(幂等)"
    );
    Ok(())
}

// 单元测试在同目录的 `seed_tests.rs`(比产品代码还长)。用 `#[path]` 挂进来而不是建 `seed/` 目录:
// 本文件保持叶子模块。
#[cfg(test)]
#[path = "seed_tests.rs"]
mod tests;
