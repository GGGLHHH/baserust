//! 授权判定 [`Policy`]:role → 权限集;以及它的入参结构体 [`RoleNames`] / [`PermissionCheck`]、后台准入权限清单
//! [`admin_entry_permissions`]。模块总览见上一级 [`crate::kernel::authorization`]。

use std::collections::{HashMap, HashSet};
use std::iter;
use std::str::FromStr;

use idm::AuthUser;
use uuid::Uuid;

use super::access::Access;
use super::permission::{Permission, PermissionScope};
use super::role_name::{self, RoleName};
use crate::kernel::app_error::AppError;

/// [`Policy::permissions_for`] 的入参:平台角色与(当前)租户角色两组角色名。
#[derive(Clone, Copy, Debug, Default)]
pub struct RoleNames<'roles> {
    /// 平台角色(token `roles`)。
    pub platform: &'roles [String],
    /// 租户角色(token `tenant_roles`)。
    pub tenant: &'roles [String],
}

/// role → 权限集。默认从 `RoleName::default_permissions()` 派生(见 `app::seed::SeedData::policy`);
/// 设 `APP_DB_HOST` 时改从 `role_permissions` 表载(运行期可改)。装进 `AppState`
/// (`Arc`,廉价 Clone)。**不可变**:启动时载入一次,运行期只读。
///
/// **作用域**(spec §4.3):平台角色(token `roles`)只贡献平台级权限,当前租户角色(`tenant_roles`)只贡献
/// 租户级权限;token 没带当前租户时租户角色一律不算。闭集内角色的跨作用域映射行载入时 WARN 并忽略(§6.1)。
#[derive(Default, Debug)]
pub struct Policy {
    by_role: HashMap<String, HashSet<Permission>>,
}

/// [`Policy::require_all`] / [`Policy::require_any`] 要检查的东西:两组权限按名字区分,不靠参数位置。
#[derive(Clone, Copy, Debug)]
pub struct PermissionCheck<'permissions> {
    /// 令牌的 per-token scope(降权令牌);空 = 不收窄,即满 role 权限。
    pub scope: &'permissions [Permission],
    /// 要检查的权限(AND / OR 由调用的方法决定)。
    pub required: &'permissions [Permission],
}

impl Policy {
    /// 从 (role 名, 权限) 序列构建。同名 role 的权限取并集;权限为空的 role 也建条目(算"已覆盖")。
    /// **载入期按 `implies` 展开**(`read:all ⇒ read`):配 `read:all` 即自动有 `read`,从根消除漏底权 footgun。
    ///
    /// **跨作用域的行 WARN 并忽略**(spec §6.1):`RoleName` 闭集内的角色作用域已知(`RoleName::scope`),
    /// 映射到别的作用域的权限(如库里遗留的 `superadmin → widgets:read`)不进策略。闭集外的角色名
    /// (测试 / 下游自定义)作用域未知,载入时不过滤 —— 判定时 [`Self::permissions_for`] 仍按权限作用域只取对的那一半。
    pub fn new(roles: impl IntoIterator<Item = (String, Vec<Permission>)>) -> Self {
        let mut by_role: HashMap<String, HashSet<Permission>> = HashMap::new();
        for (role, permissions) in roles {
            let role_scope: Option<PermissionScope> = RoleName::from_str(&role)
                .ok()
                .map(|r| PermissionScope::from(r.scope()));
            let set = by_role.entry(role.clone()).or_default();
            for permission in permissions {
                if let Some(mismatched) = role_scope.filter(|scope| *scope != permission.scope()) {
                    tracing::warn!(
                        role = %role,
                        permission = %permission.wire(),
                        role_scope = ?mismatched,
                        permission_scope = ?permission.scope(),
                        "role_permissions 行跨了作用域(平台角色只取平台级权限、租户角色只取租户级权限),忽略该行"
                    );
                    continue;
                }
                set.insert(permission);
                set.extend(permission.implies().iter().copied());
            }
        }
        Self { by_role }
    }

    /// 平台角色 + 租户角色给的权限并集:平台角色**只贡献平台级**权限,租户角色**只贡献租户级**权限。
    /// 纯按角色算,不看 token 有没有当前租户 —— 判定请求用 [`Self::permissions_of`]。
    #[must_use]
    pub fn permissions_for(&self, roles: RoleNames<'_>) -> HashSet<Permission> {
        let RoleNames {
            platform: platform_roles,
            tenant: tenant_roles,
        } = roles;
        let pick = |roles: &[String], scope: PermissionScope| -> Vec<Permission> {
            roles
                .iter()
                .filter_map(|r| self.by_role.get(r))
                .flatten()
                .copied()
                .filter(|p| p.scope() == scope)
                .collect()
        };
        pick(platform_roles, PermissionScope::Platform)
            .into_iter()
            .chain(pick(tenant_roles, PermissionScope::Tenant))
            .collect()
    }

    /// 某个已认证身份按角色拿到的权限(未 ∩ scope)。**没有当前租户时租户角色不算**(防御:token 带了
    /// `tenant_roles` 却缺 `tenant_id` 是畸形令牌,不让它借租户角色拿权)。
    #[must_use]
    pub fn permissions_of(&self, user: &AuthUser) -> HashSet<Permission> {
        let tenant_roles: &[String] = if user.tenant_id.is_some() {
            &user.tenant_roles
        } else {
            &[]
        };
        self.permissions_for(RoleNames {
            platform: &user.roles,
            tenant: tenant_roles,
        })
    }

    /// 角色给没给这一个权限(未 ∩ scope)。和 `permissions_of(user).contains(&permission)` 是同一个结论,只是不把角色的
    /// 权限展开成集合:每个请求都要判两三次,后台组闸一次可能判十个。
    fn grants(&self, user: &AuthUser, permission: Permission) -> bool {
        let roles = match permission.scope() {
            PermissionScope::Platform => &user.roles,
            PermissionScope::Tenant if user.tenant_id.is_none() => return false,
            PermissionScope::Tenant => &user.tenant_roles,
        };
        roles.iter().any(|role| {
            self.by_role
                .get(role)
                .is_some_and(|permissions| permissions.contains(&permission))
        })
    }

    /// **RBAC gate**:用户的 role 给了该权限 → Ok,否则 → 403。token 里的 roles 内存展开,不查库。
    pub fn require(&self, user: &AuthUser, permission: Permission) -> Result<(), AppError> {
        self.require_scoped(user, &[], permission)
    }

    /// **RBAC + scope gate**:有效权限 = `role 权限 ∩ scope`(`scope` 空 = 无 scope 限制,即满 role 权限)。
    /// scope 只能收窄不能放大 —— 降权令牌(PAT/第三方)即便 role 够,scope 没给也拒。
    ///
    /// 租户级权限要求 token 带**当前租户**:没有 → `AppError::TenantRequired`(403 `tenant_required`),
    /// 不论角色(平台管理员也一样,不能借平台角色读租户数据)。
    pub fn require_scoped(
        &self,
        user: &AuthUser,
        scope: &[Permission],
        permission: Permission,
    ) -> Result<(), AppError> {
        if permission.scope() == PermissionScope::Tenant && user.tenant_id.is_none() {
            return Err(AppError::TenantRequired);
        }
        // role 侧已在 `new` 展开 implies。
        let role_grants = self.grants(user, permission);
        // scope 侧同样吃 implies:scope 含 `read:all` 即视为含 `read`,与 role 侧一致,降权令牌不踩漏底权坑。
        let in_scope = scope.is_empty()
            || scope.contains(&permission)
            || scope.iter().any(|s| s.implies().contains(&permission));
        if role_grants && in_scope {
            Ok(())
        } else {
            Err(AppError::Forbidden)
        }
    }

    /// **多权限 AND**:全部通过才放行(逐个 [`Self::require_scoped`],role ∩ scope 语义不变)。
    /// `check.required` 空 = 恒 Ok(无要求);调用方别拿空表当"禁止"用。
    pub fn require_all(&self, user: &AuthUser, check: PermissionCheck<'_>) -> Result<(), AppError> {
        check
            .required
            .iter()
            .try_for_each(|&permission| self.require_scoped(user, check.scope, permission))
    }

    /// **多权限 OR**:任一通过即放行,全败 → 403。`check.required` 空 = 恒 403(无可满足支)。
    pub fn require_any(&self, user: &AuthUser, check: PermissionCheck<'_>) -> Result<(), AppError> {
        if check
            .required
            .iter()
            .any(|&permission| self.require_scoped(user, check.scope, permission).is_ok())
        {
            Ok(())
        } else {
            Err(AppError::Forbidden)
        }
    }

    /// **平台角色闸(防接管,分级)**:`roles` = 要授出的平台角色名,或目标账号**现有**的原始平台角色名(`user_roles` 原样)。
    /// 要什么权限由 [`platform_authority_required`](role_name::platform_authority_required) 按最高一级定:有 owner / superadmin →
    /// `platform:superadmins`(只有系统所有者);有其他平台角色(闭集外名字也算)→ `platform:roles`;都经
    /// [`Self::require_scoped`](role ∩ scope),不够 → 403;没有平台角色 → 放行(普通账号由各端点自己的闸管)。
    /// 账号管理(改信息 / 改资料 / 重置密码 / 删号 / 改角色)与组织成员接口(改角色 / 移出)共用这一道。
    pub fn require_platform_role_authority(
        &self,
        user: &AuthUser,
        scope: &[Permission],
        roles: &[String],
    ) -> Result<(), AppError> {
        match role_name::platform_authority_required(roles) {
            Some(permission) => self.require_scoped(user, scope, permission),
            None => Ok(()),
        }
    }

    /// **后台准入**(`/admin` 组闸与后台登录共用,spec §4.2「当前租户角色或平台角色里有后台权限」):
    /// 当前租户里有 `admin:login`,**或**持有任一平台级权限(平台管理员,不必属于任何租户)。
    /// 都经 [`Self::require_scoped`](role ∩ scope)判定;可选的「准入权限」清单见 [`admin_entry_permissions`]
    /// (OpenAPI 文档按同一份清单注入)。拒绝:没有当前租户且没有任何平台级权限 → `TenantRequired`,否则 `Forbidden`。
    pub fn require_admin_entry(
        &self,
        user: &AuthUser,
        scope: &[Permission],
    ) -> Result<(), AppError> {
        if admin_entry().any(|p| self.require_scoped(user, scope, p).is_ok()) {
            return Ok(());
        }
        if user.tenant_id.is_none() && !self.has_platform_permission(&user.roles) {
            Err(AppError::TenantRequired)
        } else {
            Err(AppError::Forbidden)
        }
    }

    /// **后台登录挑进哪里**(spec §4.2 后台登录 + Task 10b):`tenants` = 有效成员关系
    /// `(租户 id, 该租户里的角色)`,按 `last_used_at` 倒序。
    /// - 第一个「租户角色给了 `admin:login`」的租户 → `Ok(Some(id))`(平台角色不参与这一步:平台管理员在某租户里
    ///   只是普通成员,不因平台权限就进那个租户);
    /// - 都没有、但平台角色给了任一平台级权限 → `Ok(None)`(平台上下文);
    /// - 否则:一个有效成员关系都没有 → `TenantRequired`(前端显示「还没加入任何组织」),有 → `Forbidden`。
    ///
    /// 与 [`Self::require_admin_entry`] 同一准入口径(登录后的 token 必然过组闸);那边判一个已定的 token,这里挑 token 进哪里。
    pub fn admin_login_entry<'roles>(
        &self,
        platform_roles: &[String],
        tenants: impl IntoIterator<Item = (Uuid, &'roles [String])>,
    ) -> Result<Option<Uuid>, AppError> {
        let mut any_membership = false;
        for (tenant, roles) in tenants {
            any_membership = true;
            if self
                .permissions_for(RoleNames {
                    platform: &[],
                    tenant: roles,
                })
                .contains(&Permission::AdminLogin)
            {
                return Ok(Some(tenant));
            }
        }
        if self.has_platform_permission(platform_roles) {
            Ok(None)
        } else if any_membership {
            Err(AppError::Forbidden)
        } else {
            Err(AppError::TenantRequired)
        }
    }

    /// 平台角色给了任一平台级权限(= 平台管理员,可不属于任何租户进后台)。
    fn has_platform_permission(&self, platform_roles: &[String]) -> bool {
        self.permissions_for(RoleNames {
            platform: platform_roles,
            tenant: &[],
        })
        .iter()
        .any(|p| p.scope() == PermissionScope::Platform)
    }

    /// **数据可见域(ownership mode)**:边缘的 RBAC∩scope 推出"能不能看全部"——有 `all_permission`(经
    /// `require_scoped`,故 role 与 scope 都参与)→ [`Access::All`],否则只看自己 → [`Access::Own`]。
    /// 这是三轴的扣点:类型级判定(RBAC∩scope)**参数化**行级 ownership;真正的过滤在查询里(见 `Access`)。
    #[must_use]
    pub fn data_access(
        &self,
        user: &AuthUser,
        scope: &[Permission],
        all_permission: Permission,
    ) -> Access {
        if self.require_scoped(user, scope, all_permission).is_ok() {
            Access::All
        } else {
            Access::Own(user.id)
        }
    }

    /// 启动期不变量:每个被账号引用的 role 都得有策略条目(漏配=该 role 永远拿不到权限,是 wiring 错)。
    /// 失败即拒启动 —— 同 `AuthService::build` 缺端口即 panic 的 fail-fast 哲学。
    pub fn assert_roles_covered<'role>(
        &self,
        roles: impl IntoIterator<Item = &'role str>,
    ) -> anyhow::Result<()> {
        for role in roles {
            anyhow::ensure!(
                self.by_role.contains_key(role),
                "角色 `{role}` 无授权策略条目(seed.toml 漏配 permissions)"
            );
        }
        Ok(())
    }
}

/// 后台准入可凭的权限(任一即可):租户级的 `admin:login` + 全部平台级权限。
/// [`Policy::require_admin_entry`] 与 OpenAPI 的 admin 组注入共用这一份(文档与执行同源)。
#[must_use]
pub fn admin_entry_permissions() -> Vec<Permission> {
    admin_entry().collect()
}

fn admin_entry() -> impl Iterator<Item = Permission> {
    iter::once(Permission::AdminLogin).chain(
        Permission::ALL
            .into_iter()
            .filter(|p| p.scope() == PermissionScope::Platform),
    )
}
