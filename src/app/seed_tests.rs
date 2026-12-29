//! idm 默认数据 seed([`apply`] / [`apply_profiles`] / [`SeedData`])的单元测试(内存 idm 仓储)。`seed.rs` 用 `#[path]`
//! 把本文件挂成它的 `mod tests`(测试比产品代码还长;这样 `seed.rs` 仍是单文件的叶子模块)。

use std::collections::HashSet;

use super::*;
use crate::features::profile::InMemoryProfileRepo;
use crate::kernel::authorization::{PermissionScope, RoleNames};
use idm::{
    Argon2Hasher, FakeHasher, InMemoryMemberRepo, InMemoryOutboxRepo, InMemoryRoleRepo,
    InMemoryTenantRepo, InMemoryUserRepo, OutboxRepo, RoleGrant,
};

/// 共享存储的一套内存 idm 仓储(等价于 PG 共表)。
struct Idm {
    users: InMemoryUserRepo,
    roles: InMemoryRoleRepo,
    tenants: InMemoryTenantRepo,
    members: InMemoryMemberRepo,
    outbox: InMemoryOutboxRepo,
}

impl Idm {
    fn new() -> Self {
        let users = InMemoryUserRepo::new();
        Self {
            roles: InMemoryRoleRepo::new_shared_with(&users),
            tenants: InMemoryTenantRepo::new_shared_with(&users),
            members: InMemoryMemberRepo::new_shared_with(&users),
            outbox: InMemoryOutboxRepo::new_shared_with(&users),
            users,
        }
    }

    fn repos(&self) -> IdmSeedRepos<'_> {
        IdmSeedRepos {
            users: &self.users,
            roles: &self.roles,
            tenants: &self.tenants,
            members: &self.members,
        }
    }

    async fn apply(&self, data: &SeedData) {
        let report = apply(self.repos(), &FakeHasher, data, Some("system"))
            .await
            .unwrap();
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    }

    async fn user_id_of(&self, name: &str) -> Uuid {
        self.users
            .find_by_identifier(name)
            .await
            .unwrap()
            .unwrap()
            .user
            .id
    }

    async fn events(&self, event_type: &str) -> usize {
        self.outbox
            .poll_unpublished(1000)
            .await
            .unwrap()
            .iter()
            .filter(|e| e.event_type == event_type)
            .count()
    }
}

fn parse(toml: &str) -> SeedData {
    let data: SeedData = toml::from_str(toml).unwrap();
    data.validate().unwrap();
    data
}

/// 嵌入的 seed.toml 能解析、校验通过,且账号引用的角色都是已知 `RoleName`(拼错 → 这里挂)。
/// 声明了默认租户,每个账号都至少在一个租户里(内存模式登录也直接进默认租户)。
#[test]
fn embedded_seed_accounts_reference_known_roles() {
    let data = SeedData::try_new(None).unwrap();
    let known: HashSet<&str> = RoleName::ALL.iter().map(|r| r.as_str()).collect();
    for role in data.granted_roles() {
        assert!(known.contains(role.as_str()), "账号引用了未知角色 `{role}`");
    }
    assert!(data.tenants.iter().any(|t| t.slug == DEFAULT_TENANT_SLUG));
    for user in &data.users {
        assert!(
            !user.effective_memberships().is_empty(),
            "{} 应是某个租户的成员",
            user.username
        );
    }
}

/// role→权限默认映射能建成 `Policy`:owner 当平台角色持全部平台级权限,
/// admin 当租户角色持后台准入。
#[test]
fn default_policy_owner_has_all_platform_perms() {
    let policy = SeedData::default().policy();
    let permissions = policy.permissions_for(RoleNames {
        platform: &["owner".to_owned()],
        tenant: &[],
    });
    for permission in Permission::ALL {
        let platform = permission.scope() == PermissionScope::Platform;
        assert_eq!(
            permissions.contains(&permission),
            platform,
            "{permission:?}"
        );
    }
    assert!(
        policy
            .permissions_for(RoleNames {
                platform: &[],
                tenant: &["admin".to_owned()],
            })
            .contains(&Permission::AdminLogin)
    );
}

/// 作用域写错位置 / 未知角色 / 默认租户改 id → 校验报错(启动即挂)。
#[test]
fn validation_rejects_misplaced_roles() {
    let bad = |text: &str| {
        let data: SeedData = toml::from_str(text).unwrap();
        assert!(data.validate().is_err(), "应拒:{text}");
    };
    bad(r#"[[users]]
username = "a"
password = "p"
platform_roles = ["admin"]"#);
    bad(r#"[[users]]
username = "a"
password = "p"
tenants = [{ slug = "default", roles = ["superadmin"] }]"#);
    bad(r#"[[users]]
username = "a"
password = "p"
platform_roles = ["root"]"#);
    // platform_admin 是平台角色,写进组织角色位置 → 拒
    bad(r#"[[users]]
username = "a"
password = "p"
tenants = [{ slug = "default", roles = ["platform_admin"] }]"#);
    bad(r#"[[tenants]]
id = "00000000-0000-0000-0000-000000000009"
slug = "default"
name = "x""#);
}

/// owner 只有一个:seed 声明给多个账号(新旧格式混着写也算)→ 载入即报错;声明 platform_admin 不受限。
#[test]
fn seed_rejects_multiple_owners() {
    let data: SeedData = toml::from_str(
        r#"[[users]]
username = "root1"
password = "p"
platform_roles = ["owner"]
[[users]]
username = "root2"
password = "p"
roles = ["owner"]"#,
    )
    .unwrap();
    let error = data.validate().unwrap_err().to_string();
    assert!(error.contains("owner(系统所有者)只能有一个"), "{error}");
    assert!(
        error.contains("root1") && error.contains("root2"),
        "{error}"
    );

    // 一个 owner + 多个平台管理员:合法
    parse(
        r#"[[users]]
username = "root"
password = "p"
platform_roles = ["owner"]
[[users]]
username = "pa1"
password = "p"
platform_roles = ["platform_admin"]
[[users]]
username = "pa2"
password = "p"
platform_roles = ["platform_admin"]"#,
    );
}

const ROOT_SEED: &str = r#"[[tenants]]
slug = "default"
name = "默认组织"
[[users]]
username = "root"
password = "p"
platform_roles = ["owner"]
tenants = [{ slug = "default", roles = ["admin"] }]"#;

/// 库里已有唯一的 owner、但 seed 声明的是另一个用户名(seed 换了名 / owner 自己改了名)→ 跳过这条
/// 声明,不报错、不建第二个;同一个账号重跑照常幂等。
#[tokio::test]
async fn seed_skips_owner_declared_under_another_name() {
    let idm = Idm::new();
    let first = parse(ROOT_SEED);
    idm.apply(&first).await;
    idm.apply(&first).await; // 同一账号:幂等

    let renamed = parse(
        r#"[[users]]
username = "newroot"
password = "p"
platform_roles = ["owner"]"#,
    );
    apply(idm.repos(), &FakeHasher, &renamed, None)
        .await
        .expect("声明过时应跳过而不是报错");
    assert!(
        idm.users
            .find_by_identifier("newroot")
            .await
            .unwrap()
            .is_none(),
        "没建出第二个 owner 账号"
    );
    assert_eq!(
        role_holders(&idm.users, RoleName::Owner)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// owner 经 `PUT /frontend/auth/me` 改了用户名 → 下次启动 seed 按旧名找不到它:不能报错(prod 每次启动都跑
/// seed,报错 = idm 起不来),也不能再建一个旧名的 owner。改名后的账号照旧是唯一的 owner。
#[tokio::test]
async fn seed_tolerates_renamed_owner() {
    let idm = Idm::new();
    let data = parse(ROOT_SEED);
    idm.apply(&data).await;
    let root = idm.user_id_of("root").await;
    idm.users.update(root, "boss", None, None).await.unwrap();

    apply(idm.repos(), &FakeHasher, &data, None)
        .await
        .expect("owner 改名后重跑 seed 不应报错");
    let profiles = InMemoryProfileRepo::new();
    apply_profiles(&profiles, &idm.users, &data, &SeedReport::default(), None)
        .await
        .expect("初始资料这一步同样跳过过时的声明");
    assert!(
        idm.users
            .find_by_identifier("root")
            .await
            .unwrap()
            .is_none(),
        "不应按旧名再建账号"
    );
    let holders = role_holders(&idm.users, RoleName::Owner).await.unwrap();
    assert_eq!(
        holders,
        vec![RoleHolder {
            user_id: root,
            username: "boss".to_owned(),
        }]
    );
    ensure_single_owner(&idm.users).await.unwrap();

    // 旧名随后被人公开注册了:同样跳过 —— 不授 owner、不加成员关系,也不因此起不来。
    let squatter = idm
        .users
        .create_with_roles(
            NewUser {
                username: "root",
                email: None,
                password_hash: "fake$attacker",
                quick_signup: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
    apply(idm.repos(), &FakeHasher, &data, None)
        .await
        .expect("旧名被占也不应让启动失败");
    assert!(
        idm.roles
            .roles_for_user(squatter.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        idm.members
            .get(MemberKey {
                tenant_id: DEFAULT_TENANT_ID.as_uuid(),
                user_id: squatter.id
            })
            .await
            .unwrap()
            .is_none()
    );
    apply_profiles(&profiles, &idm.users, &data, &SeedReport::default(), None)
        .await
        .unwrap();
    assert!(
        profiles.get(squatter.id).await.unwrap().is_none(),
        "不给占了旧名的账号建 seed 资料"
    );
}

/// 同名账号已存在、seed 要给它补授它还没有的平台角色 / 组织角色 / 成员关系,密码对不上 seed(抢注)→ 不报错
/// (prod 每次启动都跑 seed,报错 = idm 起不来),跳过补授并记进报告:什么都不授、也不给它建 seed 资料;
/// 声明的 owner 被抢注 → 库里 0 个 owner,启动检查照常放行。对得上 → 照常补授。
#[tokio::test]
async fn seed_skips_grants_to_squatted_account() {
    let idm = Idm::new();
    // 空库上有人先注册了 seed 里的用户名(公开注册;密码不是 seed 里的)
    let owner = idm
        .users
        .create_with_roles(
            NewUser {
                username: "root",
                email: None,
                password_hash: "fake$attacker",
                quick_signup: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
    let platform_admin = idm
        .users
        .create_with_roles(
            NewUser {
                username: "ops",
                email: None,
                password_hash: "fake$attacker",
                quick_signup: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
    let admin = idm
        .users
        .create_with_roles(
            NewUser {
                username: "admin",
                email: None,
                password_hash: "fake$attacker",
                quick_signup: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
    let tenant = DEFAULT_TENANT_ID.as_uuid();
    let profiles = InMemoryProfileRepo::new();
    let cases = [
        (owner.id, "root", ROOT_SEED, "平台角色 owner"),
        (
            platform_admin.id,
            "ops",
            r#"[[users]]
username = "ops"
password = "p"
display_name = "运维"
platform_roles = ["platform_admin"]"#,
            "平台角色 platform_admin",
        ),
        (
            admin.id,
            "admin",
            r#"[[tenants]]
slug = "default"
name = "默认组织"
[[users]]
username = "admin"
password = "p"
display_name = "管理员"
tenants = [{ slug = "default", roles = ["admin"] }]"#,
            "组织 default 的成员关系",
        ),
    ];
    for (id, name, seed, what) in cases {
        let data = parse(seed);
        let report = apply(idm.repos(), &FakeHasher, &data, None)
            .await
            .expect("密码对不上应跳过而不是报错");
        assert_eq!(report.skipped.len(), 1, "{what}");
        assert_eq!(report.skipped[0].username, name);
        assert!(
            report.skipped[0].missing.iter().any(|m| m == what),
            "{what}: {:?}",
            report.skipped[0].missing
        );
        assert!(
            idm.roles.roles_for_user(id).await.unwrap().is_empty(),
            "{what}"
        );
        assert!(
            idm.members
                .get(MemberKey {
                    tenant_id: tenant,
                    user_id: id
                })
                .await
                .unwrap()
                .is_none(),
            "{what}"
        );
        apply_profiles(&profiles, &idm.users, &data, &report, None)
            .await
            .unwrap();
        assert!(
            profiles.get(id).await.unwrap().is_none(),
            "不给抢注的账号建 seed 资料({what})"
        );
    }
    // 声明的 owner 被抢注、被跳过 → 库里 0 个 owner:启动检查(≤ 1)照常放行
    assert!(
        role_holders(&idm.users, RoleName::Owner)
            .await
            .unwrap()
            .is_empty()
    );
    ensure_single_owner(&idm.users).await.unwrap();

    // 密码对得上 seed(运维先建的号)→ 照常补授,报告为空
    let mine = parse(
        r#"[[users]]
username = "ops"
password = "attacker"
platform_roles = ["platform_admin"]"#,
    );
    let report = apply(idm.repos(), &FakeHasher, &mine, None).await.unwrap();
    assert!(report.skipped.is_empty());
    assert_eq!(
        idm.roles.roles_for_user(platform_admin.id).await.unwrap(),
        vec!["platform_admin".to_owned()]
    );
}

/// 库里存的密码哈希串解析不了(坏串 / 非 PHC,如手工改库、换过哈希实现)→ 不让启动失败,
/// 按「确认不了是运维建的」处理:跳过这个账号的全部补授、记进报告,其余照常。
#[tokio::test]
async fn seed_skips_grants_when_stored_hash_unparseable() {
    let idm = Idm::new();
    let broken = idm
        .users
        .create_with_roles(
            NewUser {
                username: "ops",
                email: None,
                password_hash: "not-a-phc-string",
                quick_signup: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
    let data = parse(
        r#"[[users]]
username = "ops"
password = "p"
platform_roles = ["platform_admin"]"#,
    );
    // 真哈希实现:坏串在 PHC 解析这一步就 Err(FakeHasher 永不 Err,测不到)
    let report = apply(idm.repos(), &Argon2Hasher, &data, None)
        .await
        .expect("哈希串解析失败不应让启动失败");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].user_id, broken.id);
    assert_eq!(report.skipped[0].username, "ops");
    assert_eq!(report.skipped[0].missing, vec!["平台角色 platform_admin"]);
    assert!(
        idm.roles
            .roles_for_user(broken.id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// 跳过判定按 user_id:seed 的用户名经 `find_by_identifier` 命中的是**另一个**账号(它的邮箱恰好等于这个用户名)、
/// 被跳过了补授 → `apply_profiles` 同样不给它建 seed 资料。按用户名比较时报告里记的是那个账号自己的用户名,
/// 和 seed 的对不上 → 漏判,抢注者拿到 seed 的显示名。
#[tokio::test]
async fn profiles_skip_is_keyed_by_user_id() {
    let idm = Idm::new();
    let eve = idm
        .users
        .create_with_roles(
            NewUser {
                username: "eve",
                email: Some("ops"),
                password_hash: "fake$attacker",
                quick_signup: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
    let data = parse(
        r#"[[users]]
username = "ops"
password = "p"
display_name = "运维"
platform_roles = ["platform_admin"]"#,
    );
    let report = apply(idm.repos(), &FakeHasher, &data, None).await.unwrap();
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    assert_eq!(report.skipped[0].user_id, eve.id);
    let profiles = InMemoryProfileRepo::new();
    apply_profiles(&profiles, &idm.users, &data, &report, None)
        .await
        .unwrap();
    assert!(
        profiles.get(eve.id).await.unwrap().is_none(),
        "被跳过的账号不该拿到 seed 资料"
    );
}

/// 已经持有声明的角色 / 成员关系 → 不校验密码:运维运行期改过密码,重跑 seed 照常(幂等,不报错)。
#[tokio::test]
async fn seed_skips_password_check_when_nothing_to_grant() {
    let idm = Idm::new();
    let data = parse(ROOT_SEED);
    idm.apply(&data).await;
    let root = idm.user_id_of("root").await;
    idm.users
        .update_password(root, "fake$rotated")
        .await
        .unwrap();
    let report = apply(idm.repos(), &FakeHasher, &data, None).await.unwrap();
    assert!(report.skipped.is_empty(), "什么都不缺 → 不校验、不跳过");
    assert_eq!(
        idm.roles.roles_for_user(root).await.unwrap(),
        vec!["owner".to_owned()]
    );

    // 但改过密码后 seed 再多声明一个组织角色 → 要补授 → 密码对不上 → 跳过补授(不报错),报告里写明缺什么
    let more = parse(
        r#"[[tenants]]
slug = "default"
name = "默认组织"
[[users]]
username = "root"
password = "p"
platform_roles = ["owner"]
tenants = [{ slug = "default", roles = ["admin", "user"] }]"#,
    );
    let report = apply(idm.repos(), &FakeHasher, &more, None)
        .await
        .expect("改过密码不应让启动失败");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].username, "root");
    assert_eq!(report.skipped[0].missing, vec!["组织 default 的角色 user"]);
    let member = idm
        .members
        .get(MemberKey {
            tenant_id: DEFAULT_TENANT_ID.as_uuid(),
            user_id: root,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(member.roles, vec!["admin".to_owned()], "没补授 user");
}

/// 运维改过密码、运行期又被撤掉了 seed 声明的东西(平台角色 / 组织角色 / 被移出组织)→ 重启 seed 不报错、
/// **不补授**(撤权在重启后仍然有效),报告里列出缺的项;库里的其他东西原样不动。
#[tokio::test]
async fn seed_does_not_regrant_runtime_revocations_after_password_change() {
    let idm = Idm::new();
    let data = parse(
        r#"[[tenants]]
slug = "default"
name = "默认组织"
[[tenants]]
slug = "acme"
name = "Acme"
[[users]]
username = "lead"
password = "p"
platform_roles = ["platform_admin"]
tenants = [{ slug = "default", roles = ["admin"] }, { slug = "acme", roles = ["user"] }]"#,
    );
    idm.apply(&data).await;
    let lead = idm.user_id_of("lead").await;
    let default = DEFAULT_TENANT_ID.as_uuid();
    let acme = idm.tenants.get_by_slug("acme").await.unwrap().id;
    idm.users
        .update_password(lead, "fake$rotated")
        .await
        .unwrap();
    // 运行期:superadmin 撤掉平台管理员、组织里把 admin 降成 user、从 acme 移出
    idm.roles.set_roles(lead, &[], None).await.unwrap();
    let user_role = role_ids_by_name(&idm.roles, ["user".to_owned()].iter())
        .await
        .unwrap();
    idm.members
        .set_roles(
            MemberKey {
                tenant_id: default,
                user_id: lead,
            },
            &user_role,
            None,
        )
        .await
        .unwrap();
    idm.members
        .remove(
            MemberKey {
                tenant_id: acme,
                user_id: lead,
            },
            None,
        )
        .await
        .unwrap();

    let report = apply(idm.repos(), &FakeHasher, &data, None)
        .await
        .expect("改过密码 + 运行期撤权,重启 seed 不应报错");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].username, "lead");
    assert_eq!(
        report.skipped[0].missing,
        vec![
            "平台角色 platform_admin",
            "组织 default 的角色 admin",
            "组织 acme 的成员关系",
        ]
    );
    assert!(idm.roles.roles_for_user(lead).await.unwrap().is_empty());
    assert_eq!(
        idm.members
            .get(MemberKey {
                tenant_id: default,
                user_id: lead
            })
            .await
            .unwrap()
            .unwrap()
            .roles,
        vec!["user".to_owned()]
    );
    assert!(
        idm.members
            .get(MemberKey {
                tenant_id: acme,
                user_id: lead
            })
            .await
            .unwrap()
            .is_none()
    );
}

/// 声明的 owner 改过密码、其 owner 授予又被删掉了(按 README 清理时删错 / 直接改库)→ 重启 seed 不报错、
/// 不补授:库里 0 个 owner,启动检查(≤ 1)照常放行;要恢复按警告里的办法(seed 填现在的密码再启动)。
#[tokio::test]
async fn seed_skips_owner_regrant_when_password_differs() {
    let idm = Idm::new();
    let data = parse(ROOT_SEED);
    idm.apply(&data).await;
    let root = idm.user_id_of("root").await;
    idm.users
        .update_password(root, "fake$rotated")
        .await
        .unwrap();
    idm.roles.set_roles(root, &[], None).await.unwrap();

    ensure_single_owner(&idm.users).await.unwrap();
    let report = apply(idm.repos(), &FakeHasher, &data, None)
        .await
        .expect("不应让 idm 起不来");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].missing, vec!["平台角色 owner"]);
    assert!(idm.roles.roles_for_user(root).await.unwrap().is_empty());
    assert!(
        role_holders(&idm.users, RoleName::Owner)
            .await
            .unwrap()
            .is_empty()
    );
    ensure_single_owner(&idm.users).await.unwrap();

    // 按警告处理:seed 里填上它现在的密码 → 补授回来
    let fixed = parse(&ROOT_SEED.replace(r#"password = "p""#, r#"password = "rotated""#));
    let report = apply(idm.repos(), &FakeHasher, &fixed, None).await.unwrap();
    assert!(report.skipped.is_empty());
    assert_eq!(
        idm.roles.roles_for_user(root).await.unwrap(),
        vec!["owner".to_owned()]
    );
}

/// 超管不限个数:seed 可以声明多个;一个账号可以同时是系统所有者和超管(升级时直接给现有的超管加上 owner)。
#[tokio::test]
async fn seed_allows_many_superadmins_and_owner_plus_superadmin() {
    let idm = Idm::new();
    idm.apply(&parse(
        r#"[[users]]
username = "boss"
password = "p"
platform_roles = ["superadmin", "owner"]
[[users]]
username = "sa1"
password = "p"
platform_roles = ["superadmin"]
[[users]]
username = "sa2"
password = "p"
platform_roles = ["superadmin"]"#,
    ))
    .await;
    assert_eq!(
        role_holders(&idm.users, RoleName::Superadmin)
            .await
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        role_holders(&idm.users, RoleName::Owner)
            .await
            .unwrap()
            .len(),
        1
    );
    ensure_single_owner(&idm.users).await.unwrap();
}

/// 库里已有超管时,seed 里声明的超管账号**在库里不存在** → 跳过、不新建(老部署的 seed 里留着超管改名前的用户名,
/// 不跳过就会凭空多出一个超管);账号已存在则照常补授超管;库里还没有超管时照常新建(首次 seed)。
#[tokio::test]
async fn seed_does_not_create_new_superadmin_once_one_exists() {
    let idm = Idm::new();
    idm.apply(&parse(
        r#"[[users]]
username = "sa1"
password = "p"
platform_roles = ["superadmin"]"#,
    ))
    .await;
    assert_eq!(
        role_holders(&idm.users, RoleName::Superadmin)
            .await
            .unwrap()
            .len(),
        1,
        "首次照常新建"
    );

    let stale = parse(
        r#"[[users]]
username = "old-root-name"
password = "p"
platform_roles = ["superadmin"]
tenants = [{ slug = "default", roles = ["admin"] }]"#,
    );
    apply(idm.repos(), &FakeHasher, &stale, None)
        .await
        .expect("过时的超管声明应跳过而不是报错");
    assert!(
        idm.users
            .find_by_identifier("old-root-name")
            .await
            .unwrap()
            .is_none(),
        "不凭空新建超管账号"
    );
    let profiles = InMemoryProfileRepo::new();
    apply_profiles(&profiles, &idm.users, &stale, &SeedReport::default(), None)
        .await
        .expect("初始资料这一步同样跳过过时的声明");

    // 已存在、但当前不是超管的账号:seed 不补授超管(只在首次建号时授出;撤掉的超管不会被重启加回去),
    // 也不算「确认不了是运维建的」那类跳过,照常启动
    let plain = idm
        .users
        .create_with_roles(
            NewUser {
                username: "plain",
                email: None,
                password_hash: "fake$p",
                quick_signup: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
    idm.apply(&parse(
        r#"[[users]]
username = "plain"
password = "p"
platform_roles = ["superadmin"]"#,
    ))
    .await;
    assert!(
        idm.roles.roles_for_user(plain.id).await.unwrap().is_empty(),
        "不给已存在的账号补授超管"
    );
}

/// 系统所有者在后台撤掉了 seed 里声明的超管 → 重启时 seed **不把超管加回去**(哪怕密码还对得上):
/// 超管只在全新部署时由 seed 授出,之后的任免归所有者。(撤销超管只有所有者能做,所以库里有所有者。)
#[tokio::test]
async fn seed_does_not_regrant_a_revoked_superadmin() {
    let idm = Idm::new();
    let data = parse(
        r#"[[tenants]]
slug = "default"
name = "默认组织"
[[users]]
username = "keeper"
password = "p"
platform_roles = ["owner"]
[[users]]
username = "root"
password = "p"
platform_roles = ["superadmin"]
tenants = [{ slug = "default", roles = ["admin"] }]"#,
    );
    idm.apply(&data).await;
    let root = idm.user_id_of("root").await;
    assert_eq!(
        idm.roles.roles_for_user(root).await.unwrap(),
        vec!["superadmin".to_owned()]
    );

    idm.roles.set_roles(root, &[], None).await.unwrap(); // 所有者撤销
    idm.apply(&data).await; // 重启
    assert!(
        idm.roles.roles_for_user(root).await.unwrap().is_empty(),
        "撤掉的超管不该被 seed 加回去"
    );
}

/// 超管只在全新部署时由 seed 授出:之后被删号(或自己注销)的超管,哪怕还写在 seed 里,重启时也**不会被重建**
/// (否则会用 seed 里的旧密码建出一个新超管)。
#[tokio::test]
async fn seed_does_not_recreate_a_deleted_superadmin() {
    let idm = Idm::new();
    let data = parse(
        r#"[[users]]
username = "boss"
password = "p"
platform_roles = ["owner"]
[[users]]
username = "sa1"
password = "p"
platform_roles = ["superadmin"]"#,
    );
    idm.apply(&data).await;
    let sa1 = idm.user_id_of("sa1").await;
    idm.users.soft_delete(sa1, None).await.unwrap();
    apply(idm.repos(), &FakeHasher, &data, None)
        .await
        .expect("删掉的超管还写在 seed 里,重启不应报错");
    assert!(
        idm.users.find_by_identifier("sa1").await.unwrap().is_none(),
        "不重建被删的超管"
    );
    assert!(
        role_holders(&idm.users, RoleName::Superadmin)
            .await
            .unwrap()
            .is_empty()
    );
    let profiles = InMemoryProfileRepo::new();
    apply_profiles(&profiles, &idm.users, &data, &SeedReport::default(), None)
        .await
        .expect("初始资料这一步同样跳过");
}

/// 已经有超管时,seed 给一个**还不存在**的账号同时声明 owner 和 superadmin(多半是超管改过名的过时声明):整条跳过,
/// 不按旧用户名新建所有者账号;另写一条只有 owner 的新账号则照常建出。
#[tokio::test]
async fn stale_superadmin_declaration_with_owner_is_skipped_but_owner_only_account_is_created() {
    let idm = Idm::new();
    idm.apply(&parse(
        r#"[[users]]
username = "root"
password = "p"
platform_roles = ["superadmin"]"#,
    ))
    .await;
    let data = parse(
        r#"[[users]]
username = "old-root-name"
password = "p"
platform_roles = ["superadmin", "owner"]"#,
    );
    apply(idm.repos(), &FakeHasher, &data, None)
        .await
        .expect("过时声明应跳过而不是报错");
    assert!(
        idm.users
            .find_by_identifier("old-root-name")
            .await
            .unwrap()
            .is_none(),
        "不按旧用户名新建所有者账号"
    );
    assert!(
        role_holders(&idm.users, RoleName::Owner)
            .await
            .unwrap()
            .is_empty()
    );

    idm.apply(&parse(
        r#"[[users]]
username = "keeper"
password = "p"
platform_roles = ["owner"]"#,
    ))
    .await;
    let keeper = idm.user_id_of("keeper").await;
    assert_eq!(
        idm.roles.roles_for_user(keeper).await.unwrap(),
        vec!["owner".to_owned()]
    );
}

/// 没有系统所有者也能启动(只警告):已有部署不改 seed 也能升级。
#[tokio::test]
async fn missing_owner_only_warns() {
    let idm = Idm::new();
    assert!(!warn_if_no_owner(&idm.users).await.unwrap());
    idm.apply(&parse(ROOT_SEED)).await;
    assert!(warn_if_no_owner(&idm.users).await.unwrap());
}

/// 启动期检查:库里持 owner 的存活账号多于一个(改动前经接口授出的存量)→ 报错并列出用户名、指向清理办法;
/// 一个 / 零个照常;被删掉的账号不算。
#[tokio::test]
async fn startup_rejects_store_with_multiple_owners() {
    let idm = Idm::new();
    ensure_single_owner(&idm.users).await.unwrap(); // 空库
    idm.apply(&parse(
        r#"[[users]]
username = "root"
password = "p"
platform_roles = ["owner"]"#,
    ))
    .await;
    ensure_single_owner(&idm.users).await.unwrap(); // 一个
    // 模拟改动前经账号接口授出的第二个 owner(seed 现在不会这样做,直接写库)
    let owner_role = role_ids_by_name(&idm.roles, ["owner".to_owned()].iter())
        .await
        .unwrap();
    let second = idm
        .users
        .create_with_roles(
            NewUser {
                username: "legacy-root",
                email: None,
                password_hash: "h",
                quick_signup: false,
            },
            &owner_role,
            None,
        )
        .await
        .unwrap();
    let error = ensure_single_owner(&idm.users)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("root") && error.contains("legacy-root"),
        "{error}"
    );
    assert!(error.contains("scripts/prod/README.md"), "{error}");
    // 清理(删号)后恢复
    idm.users.soft_delete(second.id, None).await.unwrap();
    ensure_single_owner(&idm.users).await.unwrap();
}

/// 旧格式 `[[accounts]].roles` 仍认:平台角色进 platform_roles,租户角色进默认租户。
#[test]
fn legacy_accounts_roles_are_split_by_scope() {
    let data = parse(
        r#"[[accounts]]
username = "old"
password = "p"
roles = ["superadmin", "admin"]"#,
    );
    let user = &data.users[0];
    assert_eq!(
        user.effective_platform_roles(),
        vec!["superadmin".to_owned()]
    );
    let memberships = user.effective_memberships();
    assert_eq!(memberships.len(), 1);
    assert_eq!(memberships[0].slug, DEFAULT_TENANT_SLUG);
    assert_eq!(memberships[0].roles, vec!["admin".to_owned()]);
}

const TENANT_SEED: &str = r#"
[[tenants]]
slug = "default"
name = "默认组织"

[[tenants]]
slug = "acme"
name = "Acme"

[[users]]
username = "boss"
password = "p"
platform_roles = ["superadmin"]
tenants = [{ slug = "default", roles = ["admin"] }]

[[users]]
username = "alice"
password = "p"
tenants = [{ slug = "default", roles = ["user"] }, { slug = "acme", roles = ["admin"] }]
"#;

/// seed 幂等:租户按固定 id / slug upsert(不重复建)、成员关系与租户角色补齐;重跑不再写、不再发事件。
#[tokio::test]
async fn seed_is_idempotent_with_tenants() {
    let idm = Idm::new();
    let data = parse(TENANT_SEED);
    idm.apply(&data).await;
    idm.apply(&data).await;

    // 租户:default 是固定 id(内存存储自带,不重复建),acme 只建一次
    let page = idm
        .tenants
        .list(&ListPage::Offset {
            offset: 0,
            limit: 100,
            with_total: true,
        })
        .await
        .unwrap();
    let slugs: Vec<String> = page.rows.iter().map(|t| t.slug.clone()).collect();
    assert_eq!(slugs.len(), 2, "{slugs:?}");
    assert!(slugs.contains(&"default".to_owned()) && slugs.contains(&"acme".to_owned()));
    assert_eq!(idm.events("tenant.created").await, 1, "只建一次 acme");

    // boss:平台角色 superadmin + 默认租户 admin
    let boss = idm.user_id_of("boss").await;
    assert_eq!(
        idm.roles.roles_for_user(boss).await.unwrap(),
        vec!["superadmin".to_owned()]
    );
    let member = idm
        .members
        .get(MemberKey {
            tenant_id: DEFAULT_TENANT_ID.as_uuid(),
            user_id: boss,
        })
        .await
        .unwrap()
        .expect("boss 应是默认租户成员");
    assert_eq!(member.roles, vec!["admin".to_owned()]);

    // alice:两个租户,各自的角色;没有平台角色
    let alice = idm.user_id_of("alice").await;
    assert!(idm.roles.roles_for_user(alice).await.unwrap().is_empty());
    let mut memberships: Vec<(String, Vec<String>)> = idm
        .members
        .memberships_for_user(alice)
        .await
        .unwrap()
        .into_iter()
        .map(|m| (m.tenant.slug, m.roles))
        .collect();
    memberships.sort();
    assert_eq!(
        memberships,
        vec![
            ("acme".to_owned(), vec!["admin".to_owned()]),
            ("default".to_owned(), vec!["user".to_owned()]),
        ]
    );
    assert_eq!(
        idm.events("tenant.member_added").await,
        3,
        "三条成员关系各加一次"
    );
    assert_eq!(idm.events("tenant.member_roles_set").await, 0, "重跑不再写");
}

/// 已是成员:声明里多了角色 → 写并集(保留运行期授的租户角色)并发一条 member_roles_set;再跑不再发。
#[tokio::test]
async fn rerun_unions_tenant_roles_and_keeps_runtime_grants() {
    let idm = Idm::new();
    idm.apply(&parse(
        r#"[[tenants]]
slug = "default"
name = "默认组织"
[[users]]
username = "alice"
password = "p"
tenants = [{ slug = "default", roles = ["user"] }]"#,
    ))
    .await;
    let alice = idm.user_id_of("alice").await;
    let tenant = DEFAULT_TENANT_ID.as_uuid();
    // 运行期:租户管理员给 alice 加了一个闭集外的租户角色 editor
    let editor = idm
        .roles
        .upsert(
            NewRole {
                name: "editor",
                display_name: "编辑",
                scope: RoleScope::Tenant,
            },
            None,
        )
        .await
        .unwrap();
    let user_role = role_ids_by_name(&idm.roles, ["user".to_owned()].iter())
        .await
        .unwrap();
    idm.members
        .set_roles(
            MemberKey {
                tenant_id: tenant,
                user_id: alice,
            },
            &[user_role[0], editor],
            None,
        )
        .await
        .unwrap();
    let before = idm.events("tenant.member_roles_set").await;

    let data = parse(
        r#"[[tenants]]
slug = "default"
name = "默认组织"
[[users]]
username = "alice"
password = "p"
tenants = [{ slug = "default", roles = ["user", "admin"] }]"#,
    );
    idm.apply(&data).await;
    let member = idm
        .members
        .get(MemberKey {
            tenant_id: tenant,
            user_id: alice,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        member.roles,
        vec!["admin".to_owned(), "editor".to_owned(), "user".to_owned()],
        "并集:补上 admin,保留运行期的 editor"
    );
    assert_eq!(idm.events("tenant.member_roles_set").await, before + 1);
    idm.apply(&data).await;
    assert_eq!(
        idm.events("tenant.member_roles_set").await,
        before + 1,
        "幂等重跑不应再发事件"
    );
}

/// 平台角色补授**必须发事件**(`grant` 零事件 → 搜索投影永久陈旧),且写**并集**(不清运行期授的平台角色)。
#[tokio::test]
async fn rerun_emits_roles_set_and_keeps_runtime_platform_grants() {
    let idm = Idm::new();
    let first = parse(
        r#"[[users]]
username = "alice"
password = "p""#,
    );
    idm.apply(&first).await;
    let alice = idm.user_id_of("alice").await;
    // 运行期授了一个闭集外的平台角色 auditor
    let auditor = idm
        .roles
        .upsert(
            NewRole {
                name: "auditor",
                display_name: "审计员",
                scope: RoleScope::Platform,
            },
            None,
        )
        .await
        .unwrap();
    idm.roles
        .grant(
            RoleGrant {
                user_id: alice,
                role_id: auditor,
            },
            None,
        )
        .await
        .unwrap();

    let data = parse(
        r#"[[users]]
username = "alice"
password = "p"
platform_roles = ["platform_admin"]"#,
    );
    idm.apply(&data).await;
    let mut names = idm.roles.roles_for_user(alice).await.unwrap();
    names.sort();
    assert_eq!(
        names,
        vec!["auditor".to_owned(), "platform_admin".to_owned()]
    );
    let roles_set: Vec<_> = idm
        .outbox
        .poll_unpublished(100)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.event_type == "user.roles_set")
        .collect();
    assert_eq!(roles_set.len(), 1, "补授必须发一条 user.roles_set");
    assert_eq!(
        roles_set[0].payload["roles"],
        serde_json::json!(["auditor", "platform_admin"])
    );
    idm.apply(&data).await;
    assert_eq!(
        idm.events("user.roles_set").await,
        1,
        "幂等重跑不应再发事件"
    );
}

/// 角色作用域按代码闭集写进 idm(Task 1 的过渡做法是一律 platform)。
#[tokio::test]
async fn roles_are_upserted_with_their_scope() {
    let idm = Idm::new();
    idm.apply(&SeedData::default()).await;
    for role in idm.roles.list().await.unwrap() {
        let parsed: RoleName = role.name.parse().unwrap();
        let expect = parsed.scope();
        assert_eq!(role.scope, expect, "{}", role.name);
    }
}

/// 初始 profile:建号后带出 display_name;**重跑绝不按回** —— `upsert` 是全量替换而 seed 每次
/// 启动都跑,不先查就写会把用户改过的资料清回 seed 值、连头像一起解绑(每次重启资料重置)。
#[tokio::test]
async fn profiles_created_once_and_never_reset_on_rerun() {
    let idm = Idm::new();
    let profiles = InMemoryProfileRepo::new();
    let by = Some("system".to_owned());
    let data = parse(
        r#"[[users]]
username = "alice"
password = "pwd"
display_name = "Alice"
tenants = [{ slug = "default", roles = ["user"] }]"#,
    );

    idm.apply(&data).await;
    apply_profiles(
        &profiles,
        &idm.users,
        &data,
        &SeedReport::default(),
        by.clone(),
    )
    .await
    .unwrap();
    let user_id = idm.user_id_of("alice").await;
    let profile = profiles
        .get(user_id)
        .await
        .unwrap()
        .expect("初始 profile 应已建");
    assert_eq!(profile.display_name.as_deref(), Some("Alice"));

    // 用户运行期改名 + 绑头像
    let avatar = Uuid::now_v7();
    profiles
        .upsert(
            user_id,
            ProfileFields {
                display_name: Some("Alice Liddell".to_owned()),
                phone: Some("13800000000".to_owned()),
                avatar_content_id: Some(avatar),
            },
            by.clone(),
        )
        .await
        .unwrap();

    // 重跑(= 每次容器重启)
    apply_profiles(&profiles, &idm.users, &data, &SeedReport::default(), by)
        .await
        .unwrap();
    let profile = profiles.get(user_id).await.unwrap().unwrap();
    assert_eq!(
        profile.display_name.as_deref(),
        Some("Alice Liddell"),
        "重跑不得把用户改的名按回 seed 值"
    );
    assert_eq!(
        profile.avatar_content_id,
        Some(avatar),
        "重跑不得解掉头像绑定"
    );
}

/// 生产 seed 模板(`seed.prod.toml.example`)两个占位换成任意密码后能解析、校验通过;对**空库**跑一次:系统所有者与默认超管
/// 都建出来、各持各的平台角色、都在默认组织当 admin(同一次全新部署里先建 owner、后建超管,超管不会因为「库里已有所有者」
/// 被当成非全新而跳过 —— 全新与否在 `apply` 开头按库的初始状态判一次)。重跑幂等。
#[tokio::test]
async fn prod_seed_template_bootstraps_owner_and_superadmin_on_empty_store() {
    let template = include_str!("../../seed.prod.toml.example");
    assert!(template.contains("CHANGE_ME_strong_random_password"));
    assert!(template.contains("CHANGE_ME_superadmin_password"));
    let filled = template
        .replace("CHANGE_ME_strong_random_password", "owner-secret-1")
        .replace("CHANGE_ME_superadmin_password", "superadmin-secret-1");
    let data = parse(&filled);
    let declared: Vec<(&str, Vec<String>)> = data
        .users
        .iter()
        .map(|u| (u.username.as_str(), u.effective_platform_roles()))
        .collect();
    assert_eq!(
        declared,
        vec![
            ("owner", vec!["owner".to_owned()]),
            ("superadmin", vec!["superadmin".to_owned()]),
        ],
        "模板默认启用的账号"
    );

    let idm = Idm::new();
    for _ in 0..2 {
        idm.apply(&data).await;
        for (username, password, role) in [
            ("owner", "owner-secret-1", "owner"),
            ("superadmin", "superadmin-secret-1", "superadmin"),
        ] {
            let found = idm
                .users
                .find_by_identifier(username)
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("{username} 应被建出来"));
            assert!(
                FakeHasher.verify(password, &found.password_hash).unwrap(),
                "{username} 的密码是模板里填的那个"
            );
            let user_id = found.user.id;
            assert_eq!(
                idm.roles.roles_for_user(user_id).await.unwrap(),
                vec![role.to_owned()],
                "{username} 持 {role}"
            );
            let membership = idm
                .members
                .get(MemberKey {
                    tenant_id: DEFAULT_TENANT_ID.as_uuid(),
                    user_id,
                })
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("{username} 应在默认组织"));
            assert_eq!(membership.roles, vec!["admin".to_owned()], "{username}");
        }
    }
    assert_eq!(idm.events("user.created").await, 2, "重跑不重复建号");
}
