//! 授权核心([`Permission`] / [`RoleName`] / [`Policy`] / [`Access`])的单元测试:几个类型一起测(默认策略、作用域、
//! 准入口径),所以不拆到各自的文件里。

// 原来经 `use super::*` 从 `authorization.rs` 带进来的名字;拆成目录模块后在这里直接导入。
use std::collections::HashSet;

use idm::{AuthUser, RoleScope};
use uuid::Uuid;

use super::*;
use crate::kernel::app_error::AppError;
use crate::kernel::tenant_id::DEFAULT_TENANT_ID;

/// 平台上下文身份:只有平台角色。
fn user(roles: &[&str]) -> AuthUser {
    AuthUser::new(
        Uuid::nil(),
        "u".to_owned(),
        roles.iter().map(|s| s.to_string()).collect(),
    )
}

/// 在默认租户里、带租户角色的身份。
fn member(tenant_roles: &[&str]) -> AuthUser {
    user(&[]).in_tenant(
        DEFAULT_TENANT_ID.as_uuid(),
        tenant_roles.iter().map(|s| s.to_string()).collect(),
    )
}

/// 每个变体都标了作用域;平台级 = 账号管理、租户管理、**资料**(资料全局一份,spec §6.2:
/// 租户管理员不能改所有人的资料);各角色的默认权限与角色作用域一致
/// (否则载入时被当成跨作用域行忽略,默认策略自己就会 WARN)。
#[test]
fn perm_scopes_cover_all_variants() {
    let platform: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| p.scope() == PermissionScope::Platform)
        .collect();
    assert_eq!(
        platform,
        vec![
            Permission::UsersAdmin,
            Permission::TenantsAdmin,
            Permission::OpsRead,
            Permission::AuditRead,
            Permission::PlatformRoles,
            Permission::PlatformSuperadmins,
            Permission::ProfileRead,
            Permission::ProfileWrite,
            Permission::ProfileWriteAll,
        ]
    );
    // superadmin 独占三项、owner 独占项都是平台级
    for permission in SUPERADMIN_ONLY.into_iter().chain(OWNER_ONLY) {
        assert_eq!(
            permission.scope(),
            PermissionScope::Platform,
            "{permission:?}"
        );
    }
    assert_eq!(
        Permission::ALL
            .iter()
            .filter(|permission| permission.scope() == PermissionScope::Tenant)
            .count(),
        Permission::ALL.len() - platform.len()
    );
    // 成员管理是租户级:租户管理员(admin)默认两样都有,普通成员(user)一样没有,平台角色不给
    for permission in [Permission::MembersRead, Permission::MembersAdmin] {
        assert_eq!(
            permission.scope(),
            PermissionScope::Tenant,
            "{permission:?}"
        );
        assert!(
            RoleName::Admin.default_permissions().contains(&permission),
            "admin 应持 {permission:?}"
        );
        assert!(
            !RoleName::User.default_permissions().contains(&permission),
            "user 不该持 {permission:?}"
        );
        assert!(
            !RoleName::Superadmin
                .default_permissions()
                .contains(&permission),
            "平台角色不给 {permission:?}"
        );
    }
    for role in RoleName::ALL {
        let role_scope = PermissionScope::from(role.scope());
        for permission in role.default_permissions() {
            assert_eq!(
                permission.scope(),
                role_scope,
                "{role:?} 的默认权限 {permission:?} 跨了作用域"
            );
            for implied in permission.implies() {
                assert_eq!(implied.scope(), permission.scope(), "implies 不得跨作用域");
            }
        }
    }
}

/// 资料是全局的:租户角色(含租户管理员)默认不带任何 `profiles:*`,平台管理员带全部;
/// 即使旧库里还有 admin → profiles:write:all 的行,当租户角色用也拿不到(跨作用域行被忽略)。
#[test]
fn profile_perms_are_platform_only() {
    for role in [RoleName::Admin, RoleName::User] {
        assert!(
            role.default_permissions()
                .iter()
                .all(|p| p.resource() != "profiles"),
            "{role:?} 不该默认持有资料权限"
        );
    }
    let superadmin_permissions = RoleName::Superadmin.default_permissions();
    for permission in [
        Permission::ProfileRead,
        Permission::ProfileWrite,
        Permission::ProfileWriteAll,
    ] {
        assert!(
            superadmin_permissions.contains(&permission),
            "superadmin 应持 {permission:?}"
        );
    }
    let legacy = Policy::new([(
        "admin".to_owned(),
        vec![Permission::AdminLogin, Permission::ProfileWriteAll],
    )]);
    let tenant_admin = member(&["admin"]);
    assert!(matches!(
        legacy.require(&tenant_admin, Permission::ProfileWriteAll),
        Err(AppError::Forbidden)
    ));
    assert!(matches!(
        legacy.data_access(&tenant_admin, &[], Permission::ProfileWriteAll),
        Access::Own(_)
    ));
}

/// 平台角色只贡献平台级、租户角色只贡献租户级;没有当前租户时租户级权限 → TenantRequired。
#[test]
fn platform_and_tenant_roles_contribute_only_their_scope() {
    let policy = Policy::new([
        // 闭集外角色名:载入不过滤,判定时按权限作用域取
        (
            "mixed".to_owned(),
            vec![Permission::UsersAdmin, Permission::WidgetRead],
        ),
    ]);
    let as_platform = policy.permissions_for(RoleNames {
        platform: &["mixed".to_owned()],
        tenant: &[],
    });
    assert_eq!(as_platform, HashSet::from([Permission::UsersAdmin]));
    let as_tenant = policy.permissions_for(RoleNames {
        platform: &[],
        tenant: &["mixed".to_owned()],
    });
    assert_eq!(as_tenant, HashSet::from([Permission::WidgetRead]));

    // 平台上下文:平台级过,租户级 → tenant_required(不是普通 403)
    let platform_only = user(&["mixed"]);
    assert!(
        policy
            .require(&platform_only, Permission::UsersAdmin)
            .is_ok()
    );
    assert!(matches!(
        policy.require(&platform_only, Permission::WidgetRead),
        Err(AppError::TenantRequired)
    ));
    // 租户里:租户角色给租户级,不给平台级
    let tenant_member = member(&["mixed"]);
    assert!(
        policy
            .require(&tenant_member, Permission::WidgetRead)
            .is_ok()
    );
    assert!(matches!(
        policy.require(&tenant_member, Permission::UsersAdmin),
        Err(AppError::Forbidden)
    ));
    // 畸形令牌:有 tenant_roles 没 tenant_id → 租户角色不算
    let mut malformed = user(&[]);
    malformed.tenant_roles = vec!["mixed".to_owned()];
    assert!(policy.permissions_of(&malformed).is_empty());
}

/// 后台准入:租户里的 admin:login,或任一平台级权限;都不满足时按有没有租户区分 403 的机器码。
#[test]
fn admin_entry_by_tenant_admin_login_or_platform_perm() {
    let policy = default_policy();
    // 租户管理员:靠默认租户里的 admin:login
    assert!(policy.require_admin_entry(&member(&["admin"]), &[]).is_ok());
    // 平台管理员:不属于任何租户也能进(凭 users:admin / tenants:admin)
    let superadmin = user(&["superadmin"]);
    assert!(policy.require_admin_entry(&superadmin, &[]).is_ok());
    assert!(
        policy
            .require_admin_entry(&superadmin, &[Permission::TenantsAdmin])
            .is_ok()
    );
    // scope 收窄掉全部准入权限 → Forbidden(角色够也不行)
    assert!(matches!(
        policy.require_admin_entry(&superadmin, &[Permission::WidgetRead]),
        Err(AppError::Forbidden)
    ));
    // 普通成员 → Forbidden;没租户也没平台权限 → TenantRequired
    assert!(matches!(
        policy.require_admin_entry(&member(&["user"]), &[]),
        Err(AppError::Forbidden)
    ));
    assert!(matches!(
        policy.require_admin_entry(&user(&[]), &[]),
        Err(AppError::TenantRequired)
    ));
}

/// 后台登录挑租户:最近用过的租户里没有 admin:login → 跳到下一个有的;都没有 → 有平台权限进平台上下文,
/// 没有 → 有成员关系 Forbidden / 一个都没有 TenantRequired。平台角色不让「没有 admin:login 的租户」入选。
#[test]
fn admin_login_entry_picks_first_tenant_with_admin_login() {
    let policy = default_policy();
    let (tenant1, tenant2, tenant3) = (
        Uuid::from_u128(11),
        Uuid::from_u128(12),
        Uuid::from_u128(13),
    );
    let user_roles = vec!["user".to_owned()];
    let admin_roles = vec!["admin".to_owned()];
    let none: Vec<String> = vec![];
    let superadmin_roles = vec!["superadmin".to_owned()];

    let pick = |platform: &[String], tenants: &[(Uuid, &Vec<String>)]| {
        policy.admin_login_entry(platform, tenants.iter().map(|(t, r)| (*t, r.as_slice())))
    };
    assert_eq!(
        pick(
            &none,
            &[
                (tenant1, &user_roles),
                (tenant2, &admin_roles),
                (tenant3, &admin_roles)
            ]
        )
        .unwrap(),
        Some(tenant2),
        "按顺序挑第一个有 admin:login 的"
    );
    assert_eq!(
        pick(&superadmin_roles, &[(tenant1, &user_roles)]).unwrap(),
        None,
        "平台上下文"
    );
    assert_eq!(pick(&superadmin_roles, &[]).unwrap(), None);
    assert_eq!(
        pick(
            &superadmin_roles,
            &[(tenant1, &user_roles), (tenant2, &admin_roles)]
        )
        .unwrap(),
        Some(tenant2),
        "有后台权限的租户优先于平台上下文"
    );
    assert!(matches!(
        pick(&none, &[(tenant1, &user_roles)]),
        Err(AppError::Forbidden)
    ));
    assert!(matches!(pick(&none, &[]), Err(AppError::TenantRequired)));
    // 租户角色名塞进平台角色不算平台权限
    assert!(matches!(
        pick(&admin_roles, &[]),
        Err(AppError::TenantRequired)
    ));
}

/// 默认策略(同 seed 的 RoleName 默认映射)。
fn default_policy() -> Policy {
    Policy::new(
        RoleName::ALL
            .iter()
            .map(|r| (r.as_str().to_owned(), r.default_permissions())),
    )
}

/// 闭集内角色的跨作用域映射行(如旧库里的 superadmin → widgets:read)载入时忽略。
#[test]
fn cross_scope_rows_of_known_roles_are_ignored() {
    let policy = Policy::new([
        (
            "superadmin".to_owned(),
            vec![Permission::UsersAdmin, Permission::WidgetRead],
        ),
        (
            "admin".to_owned(),
            vec![Permission::UsersAdmin, Permission::AdminLogin],
        ),
    ]);
    // superadmin 当租户角色用也拿不到 widgets:read —— 那一行根本没进策略
    assert!(
        policy
            .permissions_for(RoleNames {
                platform: &[],
                tenant: &["superadmin".to_owned()],
            })
            .is_empty()
    );
    assert_eq!(
        policy.permissions_for(RoleNames {
            platform: &["superadmin".to_owned()],
            tenant: &[],
        }),
        HashSet::from([Permission::UsersAdmin])
    );
    // admin 当平台角色用拿不到 users:admin
    assert!(
        policy
            .permissions_for(RoleNames {
                platform: &["admin".to_owned()],
                tenant: &[],
            })
            .is_empty()
    );
    assert_eq!(
        policy.permissions_for(RoleNames {
            platform: &[],
            tenant: &["admin".to_owned()],
        }),
        HashSet::from([Permission::AdminLogin])
    );
}

/// round-trip:每个变体的 wire 串(serde rename)== `resource:action[:qualifier]` 三段投影。
/// 守住"变体 ↔ wire ↔ 投影"不漂移 —— 加变体忘补 `ALL`/投影/`rename` 都会挂这里。
#[test]
fn perm_wire_matches_projection() {
    for permission in Permission::ALL {
        let wire = serde_json::to_value(permission).unwrap();
        let wire = wire.as_str().unwrap();
        let mut segments = wire.split(':');
        assert_eq!(
            segments.next(),
            Some(permission.resource()),
            "{wire}: resource"
        );
        assert_eq!(segments.next(), Some(permission.action()), "{wire}: action");
        assert_eq!(segments.next(), permission.qualifier(), "{wire}: qualifier");
        assert_eq!(segments.next(), None, "{wire}: 多余段");
    }
}

/// RoleName: `as_str()` == serde rename(不漂移);superadmin 默认持全权闭集。
#[test]
fn parse_lossy_skips_unknown_roles_without_panic() {
    // 存量脏角色名(旧 seed / 手工 INSERT)只跳过,绝不打挂读路径。
    let roles = vec!["admin".to_owned(), "editor".to_owned(), "user".to_owned()];
    assert_eq!(
        RoleName::parse_lossy(roles),
        vec![RoleName::Admin, RoleName::User]
    );
}

/// 作用域闭集(spec §4.1 + 2026-11-26 角色补充):superadmin / platform_admin 是平台角色,admin / user 是租户角色。
#[test]
fn role_scope_platform_for_platform_roles() {
    for role in RoleName::ALL {
        let expect = if matches!(
            role,
            RoleName::Owner | RoleName::Superadmin | RoleName::PlatformAdmin
        ) {
            RoleScope::Platform
        } else {
            RoleScope::Tenant
        };
        assert_eq!(role.scope(), expect, "{role:?}");
    }
    assert_eq!(RoleName::PlatformAdmin.as_str(), "platform_admin");
    assert_eq!(
        "platform_admin".parse::<RoleName>(),
        Ok(RoleName::PlatformAdmin)
    );
    assert_eq!(RoleName::PlatformAdmin.display_name(), "平台管理员");
    assert_eq!(RoleName::Owner.as_str(), "owner");
    assert_eq!("owner".parse::<RoleName>(), Ok(RoleName::Owner));
    assert_eq!(RoleName::Owner.display_name(), "系统所有者");
}

/// 系统所有者默认 = 全部平台级权限(含独占的 platform:superadmins);superadmin = 平台级 − owner 独占;
/// 平台管理员两种独占都没有。三者都不带租户级权限。
#[test]
fn owner_superadmin_platform_admin_defaults_are_nested() {
    let set = |role: RoleName| -> HashSet<Permission> {
        role.default_permissions().into_iter().collect()
    };
    let all_platform: HashSet<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| p.scope() == PermissionScope::Platform)
        .collect();
    let owner = set(RoleName::Owner);
    let superadmin = set(RoleName::Superadmin);
    let platform_admin = set(RoleName::PlatformAdmin);
    assert_eq!(owner, all_platform, "owner = 全部平台级权限");
    assert_eq!(
        OWNER_ONLY,
        [Permission::PlatformSuperadmins, Permission::OpsRead]
    );
    assert_eq!(
        SUPERADMIN_ONLY,
        [Permission::AuditRead, Permission::PlatformRoles]
    );
    for permission in OWNER_ONLY {
        assert!(owner.contains(&permission));
        assert!(
            !superadmin.contains(&permission),
            "superadmin 不该有 {permission:?}"
        );
        assert!(
            !platform_admin.contains(&permission),
            "平台管理员不该有 {permission:?}"
        );
    }
    assert_eq!(superadmin.len() + OWNER_ONLY.len(), owner.len());
    assert!(superadmin.is_subset(&owner) && platform_admin.is_subset(&superadmin));
    assert_eq!(
        Permission::PlatformSuperadmins.wire(),
        "platform:superadmins"
    );
}

/// 动一个持平台角色的账号要什么:owner / superadmin → platform:superadmins;其余平台角色(含闭集外名字)→ platform:roles;
/// 没有平台角色 → 不额外要求。取的是最高的那一级。
#[test]
fn platform_authority_required_is_tiered() {
    let to_strings = |names: &[&str]| names.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let required = |names: &[&str]| platform_authority_required(&to_strings(names));
    assert_eq!(required(&["owner"]), Some(Permission::PlatformSuperadmins));
    assert_eq!(
        required(&["superadmin"]),
        Some(Permission::PlatformSuperadmins)
    );
    assert_eq!(
        required(&["platform_admin", "superadmin"]),
        Some(Permission::PlatformSuperadmins),
        "取最高一级"
    );
    assert_eq!(
        required(&["platform_admin"]),
        Some(Permission::PlatformRoles)
    );
    assert_eq!(
        required(&["legacy"]),
        Some(Permission::PlatformRoles),
        "闭集外 → fail-closed"
    );
    assert_eq!(required(&["admin", "user"]), None, "遗留租户角色行不算");
    assert_eq!(required(&[]), None);
}

/// 平台管理员默认 = 全部平台级权限减去 superadmin 独占三项;superadmin 仍是全部平台级(含新权限)。
#[test]
fn platform_admin_defaults_exclude_superadmin_only() {
    let platform_admin_permissions: HashSet<Permission> = RoleName::PlatformAdmin
        .default_permissions()
        .into_iter()
        .collect();
    let superadmin_permissions: HashSet<Permission> = RoleName::Superadmin
        .default_permissions()
        .into_iter()
        .collect();
    for permission in SUPERADMIN_ONLY {
        assert!(
            !platform_admin_permissions.contains(&permission),
            "平台管理员不该有 {permission:?}"
        );
        assert!(
            superadmin_permissions.contains(&permission),
            "superadmin 应有 {permission:?}"
        );
    }
    for permission in [
        Permission::UsersAdmin,
        Permission::TenantsAdmin,
        Permission::ProfileRead,
        Permission::ProfileWrite,
        Permission::ProfileWriteAll,
    ] {
        assert!(
            platform_admin_permissions.contains(&permission),
            "平台管理员应有 {permission:?}"
        );
    }
    assert_eq!(
        platform_admin_permissions.len() + SUPERADMIN_ONLY.len(),
        superadmin_permissions.len()
    );
    // 平台管理员凭平台级权限进后台(不属于任何租户也行)
    let policy = default_policy();
    assert!(
        policy
            .require_admin_entry(&user(&["platform_admin"]), &[])
            .is_ok()
    );
}

/// 目标账号是否持平台角色:闭集内按作用域;闭集外的名字算(fail-closed);遗留的租户角色行不算。
#[test]
fn holds_platform_role_is_fail_closed() {
    let to_strings = |names: &[&str]| names.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert!(holds_platform_role(&to_strings(&["owner"])));
    assert!(holds_platform_role(&to_strings(&["superadmin"])));
    assert!(holds_platform_role(&to_strings(&["platform_admin"])));
    assert!(
        holds_platform_role(&to_strings(&["auditor"])),
        "闭集外 → 算平台角色"
    );
    assert!(
        !holds_platform_role(&to_strings(&["admin", "user"])),
        "遗留租户角色行不算"
    );
    assert!(!holds_platform_role(&[]));
}

/// 平台角色闸分级:目标 / 授出的角色里有 owner / superadmin → 只有 owner(platform:superadmins);
/// 有平台管理员或闭集外名字 → owner / superadmin(platform:roles);平台管理员都不行;scope 收窄掉也不行。
#[test]
fn platform_role_authority_is_tiered() {
    let policy = default_policy();
    let to_strings = |names: &[&str]| names.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let owner = user(&["owner"]);
    let superadmin = user(&["superadmin"]);
    let platform_admin = user(&["platform_admin"]);
    let forbidden = |actor: &AuthUser, scope: &[Permission], target: &[String]| {
        matches!(
            policy.require_platform_role_authority(actor, scope, target),
            Err(AppError::Forbidden)
        )
    };
    for target in [to_strings(&["owner"]), to_strings(&["superadmin"])] {
        assert!(
            policy
                .require_platform_role_authority(&owner, &[], &target)
                .is_ok()
        );
        assert!(
            forbidden(&superadmin, &[], &target),
            "超管之间不能互相管:{target:?}"
        );
        assert!(forbidden(&platform_admin, &[], &target));
        assert!(
            forbidden(&owner, &[Permission::PlatformRoles], &target),
            "scope 收窄"
        );
    }
    for target in [to_strings(&["platform_admin"]), to_strings(&["legacy"])] {
        assert!(
            policy
                .require_platform_role_authority(&owner, &[], &target)
                .is_ok()
        );
        assert!(
            policy
                .require_platform_role_authority(&superadmin, &[], &target)
                .is_ok()
        );
        assert!(forbidden(&platform_admin, &[], &target));
        assert!(forbidden(&superadmin, &[Permission::UsersAdmin], &target));
    }
    // 普通账号 → 不设这道闸
    assert!(
        policy
            .require_platform_role_authority(&platform_admin, &[], &to_strings(&[]))
            .is_ok()
    );
    assert!(
        policy
            .require_platform_role_authority(&member(&["admin"]), &[], &to_strings(&["user"]))
            .is_ok()
    );
}

#[test]
fn role_name_wire_matches() {
    for role in RoleName::ALL {
        let wire = serde_json::to_value(role).unwrap();
        assert_eq!(
            wire.as_str(),
            Some(role.as_str()),
            "{role:?}: as_str ↔ serde rename"
        );
    }
    assert_eq!(
        RoleName::Owner.default_permissions().len(),
        Permission::ALL
            .iter()
            .filter(|p| p.scope() == PermissionScope::Platform)
            .count(),
        "系统所有者默认应持全部平台级权限"
    );
}

/// implies:角色只配 `read:all`(漏 `read`)→ 载入期自动补 `read`,顶层 read 闸不再 403。
#[test]
fn read_all_implies_read_role_and_scope() {
    let policy = Policy::new([("mgr".to_owned(), vec![Permission::WidgetReadAll])]);
    // role 侧:permissions_for 已含被蕴含的 read
    let permissions = policy.permissions_for(RoleNames {
        platform: &[],
        tenant: &["mgr".to_owned()],
    });
    assert!(
        permissions.contains(&Permission::WidgetRead),
        "read:all 应蕴含 read"
    );
    assert!(permissions.contains(&Permission::WidgetReadAll));
    let manager = member(&["mgr"]);
    assert!(
        policy.require(&manager, Permission::WidgetRead).is_ok(),
        "顶层 read 闸不应 403"
    );
    assert!(matches!(
        policy.data_access(&manager, &[], Permission::WidgetReadAll),
        Access::All
    ));
    // scope 侧:降权令牌 scope=[read:all] 也视为含 read
    assert!(
        policy
            .require_scoped(
                &manager,
                &[Permission::WidgetReadAll],
                Permission::WidgetRead
            )
            .is_ok()
    );
}

/// 多权限组合子:AND 缺一即拒、OR 任一即过;scope 收窄与 implies 语义同 require_scoped。
#[test]
fn require_all_and_any_combinators() {
    let policy = Policy::new([
        (
            "ops".to_owned(),
            vec![Permission::WidgetRead, Permission::WidgetDelete],
        ),
        ("aud".to_owned(), vec![Permission::UsersAdmin]),
    ]);
    // ops 的权限是租户级(租户角色),aud 的 users:admin 是平台级(平台角色)
    let both = member(&["ops"]);
    let mut admin_only = member(&[]);
    admin_only.roles = vec!["aud".to_owned()];
    let need = [Permission::WidgetRead, Permission::WidgetDelete];
    // AND:全有 → Ok;role 缺(aud 无 read/delete)→ Err
    let check = |scope, required| PermissionCheck { scope, required };
    assert!(policy.require_all(&both, check(&[], &need)).is_ok());
    assert!(policy.require_all(&admin_only, check(&[], &need)).is_err());
    // AND:scope 收窄掉 delete → Err(role 够也不行)
    assert!(
        policy
            .require_all(&both, check(&[Permission::WidgetRead], &need))
            .is_err()
    );
    // OR:任一支过即 Ok(aud 走 users:admin 支)
    let either = [Permission::WidgetRead, Permission::UsersAdmin];
    assert!(policy.require_any(&admin_only, check(&[], &either)).is_ok());
    assert!(policy.require_any(&both, check(&[], &either)).is_ok());
    // OR:两支全无 → Err
    assert!(
        policy
            .require_any(&member(&["nobody"]), check(&[], &either))
            .is_err()
    );
    // OR + scope 收窄:scope 只给 users:admin → read 支被收窄,靠 admin 支过
    assert!(
        policy
            .require_any(&admin_only, check(&[Permission::UsersAdmin], &either))
            .is_ok()
    );
    // OR + scope 收窄:scope 与两支皆不交 → 全败
    assert!(
        policy
            .require_any(&both, check(&[Permission::UsersAdmin], &either))
            .is_err()
    );
    // OR:implies 经由生效(read:all 蕴含 read → read 支过)
    let read_all_policy = Policy::new([("mgr".to_owned(), vec![Permission::WidgetReadAll])]);
    assert!(
        read_all_policy
            .require_any(&member(&["mgr"]), check(&[], &either))
            .is_ok()
    );
}

/// 隐藏角色目前只有系统所有者,而且是平台角色(租户角色上谈不上「隐藏账号」)。判定看**原始**角色名:
/// 持 owner(不论是否兼任别的角色)→ 隐藏;只持超管 / 平台管理员 / 闭集外名字 / 空 → 不隐藏;大小写不同的名字不算
/// (角色名是机器码)。`hidden_role_names` 与常量同源。
#[test]
fn hidden_accounts_are_owner_holders() {
    assert_eq!(HIDDEN_PLATFORM_ROLES, [RoleName::Owner]);
    assert!(
        HIDDEN_PLATFORM_ROLES
            .iter()
            .all(|role| role.scope() == RoleScope::Platform)
    );
    assert_eq!(hidden_role_names(), vec!["owner".to_owned()]);
    let names = |values: &[&str]| -> Vec<String> { values.iter().map(|v| v.to_string()).collect() };
    assert!(is_hidden_account(&names(&["owner"])));
    assert!(is_hidden_account(&names(&["superadmin", "owner"])));
    assert!(!is_hidden_account(&names(&[])));
    assert!(!is_hidden_account(&names(&[
        "superadmin",
        "platform_admin"
    ])));
    assert!(!is_hidden_account(&names(&["editor", "admin"])));
    assert!(!is_hidden_account(&names(&["Owner", "OWNER"])));
}

/// 一次判定的结果(`AppError` 不能直接比较)。
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Allowed,
    Forbidden,
    TenantRequired,
}

fn decision(result: Result<(), AppError>) -> Decision {
    match result {
        Ok(()) => Decision::Allowed,
        Err(AppError::Forbidden) => Decision::Forbidden,
        Err(AppError::TenantRequired) => Decision::TenantRequired,
        Err(other) => panic!("授权判定不该出别的错误: {other:?}"),
    }
}

/// 判定和「把角色展开成权限集、再看在不在里面」逐项一致:平台 / 租户角色的组合 × 有没有当前租户 × 令牌 scope ×
/// 每个权限,外加后台准入。判定可以不真的展开,结果不能变。
#[test]
fn every_decision_matches_the_expanded_permission_set() {
    let policy = Policy::new(
        RoleName::ALL
            .iter()
            .map(|role| (role.as_str().to_owned(), role.default_permissions()))
            .chain([
                // 闭集外的角色名:载入不过滤,两种作用域的权限都有
                (
                    "mixed".to_owned(),
                    vec![
                        Permission::UsersAdmin,
                        Permission::WidgetReadAll,
                        Permission::ContentWriteAll,
                    ],
                ),
                ("empty".to_owned(), vec![]),
            ]),
    );
    let role_sets: [&[&str]; 12] = [
        &[],
        &["owner"],
        &["superadmin"],
        &["platform_admin"],
        &["admin"],
        &["user"],
        &["mixed"],
        &["empty"],
        &["no-such-role"],
        &["user", "admin"],
        &["no-such-role", "mixed", "platform_admin"],
        &["admin", "admin"],
    ];
    let scopes: [&[Permission]; 6] = [
        &[],
        &[Permission::WidgetRead],
        &[Permission::WidgetReadAll],
        &[Permission::UsersAdmin, Permission::ContentWriteAll],
        &[Permission::AdminLogin],
        &Permission::ALL,
    ];
    for platform_roles in role_sets {
        for tenant_roles in role_sets {
            for current_tenant in [None, Some(DEFAULT_TENANT_ID.as_uuid())] {
                let mut identity = user(platform_roles);
                identity.tenant_id = current_tenant;
                identity.tenant_roles = tenant_roles.iter().map(|s| s.to_string()).collect();
                let granted = policy.permissions_of(&identity);
                for scope in scopes {
                    let expected = |permission: Permission| {
                        let in_scope = scope.is_empty()
                            || scope.iter().any(|held| {
                                *held == permission || held.implies().contains(&permission)
                            });
                        if permission.scope() == PermissionScope::Tenant && current_tenant.is_none()
                        {
                            Decision::TenantRequired
                        } else if in_scope && granted.contains(&permission) {
                            Decision::Allowed
                        } else {
                            Decision::Forbidden
                        }
                    };
                    let context = format!(
                        "平台 {platform_roles:?} 租户 {tenant_roles:?} 当前租户 {current_tenant:?} scope {scope:?}"
                    );
                    for permission in Permission::ALL {
                        assert_eq!(
                            decision(policy.require_scoped(&identity, scope, permission)),
                            expected(permission),
                            "{permission:?}: {context}"
                        );
                    }
                    let holds_platform_permission = granted
                        .iter()
                        .any(|permission| permission.scope() == PermissionScope::Platform);
                    let expected_entry = if admin_entry_permissions()
                        .into_iter()
                        .any(|permission| expected(permission) == Decision::Allowed)
                    {
                        Decision::Allowed
                    } else if current_tenant.is_none() && !holds_platform_permission {
                        Decision::TenantRequired
                    } else {
                        Decision::Forbidden
                    };
                    assert_eq!(
                        decision(policy.require_admin_entry(&identity, scope)),
                        expected_entry,
                        "后台准入: {context}"
                    );
                }
            }
        }
    }
}
