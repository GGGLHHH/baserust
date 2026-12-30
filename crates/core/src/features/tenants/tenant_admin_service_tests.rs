//! [`TenantAdminService`] 的单元测试(内存 idm 仓储当假适配器)。`tenant_admin_service.rs` 用 `#[path]` 把本文件挂成它的
//! `mod tests`(测试比产品代码还长;这样 `tenant_admin_service.rs` 仍是单文件的叶子模块)。

use super::*;
use crate::features::tenants::static_member_platform_roles::StaticMemberPlatformRoles;
use crate::features::tenants::static_member_profiles::StaticMemberProfiles;
use crate::kernel::authorization::Permission;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Barrier;
use tokio::time as tokio_time;

use idm::{
    InMemoryMemberRepo, InMemoryRoleRepo, InMemorySessionRepo, InMemoryTenantRepo,
    InMemoryUserRepo, NewRole, NewUser,
};

fn new_user<'fields>(username: &'fields str, email: Option<&'fields str>) -> NewUser<'fields> {
    NewUser {
        username,
        email,
        password_hash: "hash",
        quick_signup: false,
    }
}

use crate::features::tenants::ports::{
    MemberPlatformRoles, MemberProfile, MemberProfiles, MemberSearchPage, MemberSearchRow,
    MemberSearchSort,
};
use crate::kernel::pagination::PageInfo;
use crate::kernel::sort_order::SortOrder;

struct Env {
    service: TenantAdminService,
    users: Arc<InMemoryUserRepo>,
    tenants: Arc<InMemoryTenantRepo>,
    members: Arc<InMemoryMemberRepo>,
    sessions: Arc<InMemorySessionRepo>,
    roles: Arc<InMemoryRoleRepo>,
}

/// 内存装配:各 idm 仓储共享存储;角色目录 superadmin(平台)/ admin、user(租户)。
async fn env_with(search: Option<Arc<dyn MemberSearchIndex>>) -> Env {
    let users = InMemoryUserRepo::new();
    let roles = InMemoryRoleRepo::new_shared_with(&users);
    let sessions = InMemorySessionRepo::new_shared_with(&users);
    let members = InMemoryMemberRepo::new_shared_with(&users);
    let tenants = InMemoryTenantRepo::new_shared_with(&users);
    for role in RoleName::ALL {
        roles
            .upsert(
                NewRole {
                    name: role.as_str(),
                    display_name: role.display_name(),
                    scope: role.scope(),
                },
                None,
            )
            .await
            .unwrap();
    }
    let users = Arc::new(users);
    let tenants = Arc::new(tenants);
    let members = Arc::new(members);
    let sessions = Arc::new(sessions);
    let roles = Arc::new(roles);
    let service = TenantAdminService::new(
        tenants.clone(),
        members.clone(),
        users.clone(),
        roles.clone(),
        sessions.clone(),
        MemberEnrichment::new_empty(),
        search,
    );
    Env {
        service,
        users,
        tenants,
        members,
        sessions,
        roles,
    }
}

async fn account(env: &Env, name: &str) -> Uuid {
    env.users
        .create_with_roles(new_user(name, None), &[], None)
        .await
        .unwrap()
        .id
}

async fn tenant(env: &Env, slug: &str) -> TenantId {
    let fields = NewTenant { slug, name: slug };
    let created = env.tenants.create(fields, None).await.unwrap();
    TenantId::try_new(created.id).unwrap()
}

/// 在 `tenant` 里给 `user` 建一个活跃会话(refresh hash = `hash`)。
async fn session(env: &Env, user: Uuid, tenant: TenantId, hash: &str) {
    env.sessions
        .create(
            user,
            Some(tenant.as_uuid()),
            hash,
            time::OffsetDateTime::now_utc() + time::Duration::hours(1),
            None,
        )
        .await
        .unwrap();
}

async fn active(env: &Env, hash: &str) -> bool {
    env.sessions
        .find_active(hash, time::OffsetDateTime::now_utc())
        .await
        .unwrap()
        .is_some()
}

/// 移出成员 = 吊销他在**该租户**的会话(别的租户的会话不动);重试(成员行已没了)回 404 但照样补吊销。
#[tokio::test]
async fn remove_member_revokes_sessions_in_that_tenant_only() {
    let env = env_with(None).await;
    let tenant_a = tenant(&env, "a").await;
    let tenant_b = tenant(&env, "b").await;
    let bob = account(&env, "bob").await;
    for tenant_id in [tenant_a, tenant_b] {
        env.service
            .put_member(tenant_id, bob, &[RoleName::User], None)
            .await
            .unwrap();
    }
    session(&env, bob, tenant_a, "in-a").await;
    session(&env, bob, tenant_b, "in-b").await;

    env.service
        .remove_member(tenant_a, bob, None)
        .await
        .unwrap();
    assert!(!active(&env, "in-a").await, "该租户的会话应被吊销");
    assert!(active(&env, "in-b").await, "别的租户的会话不动");

    // 模拟「上次移出成功、吊销失败」:成员行已没了、会话还活着 → 重试回 404,但会话被补吊销
    env.members
        .remove(member_key(tenant_b, bob), None)
        .await
        .unwrap();
    assert!(active(&env, "in-b").await);
    assert!(matches!(
        env.service.remove_member(tenant_b, bob, None).await,
        Err(AppError::NotFound)
    ));
    assert!(!active(&env, "in-b").await, "重试应补吊销");
}

/// 成员仓储包装:**第一次** `get` 回 None(模拟「查时还不是成员、加入前被并发加进来」),其余转给内存实现。
struct StaleGet {
    inner: Arc<InMemoryMemberRepo>,
    /// 还没回过那一次 None。
    first_get: AtomicBool,
}

#[async_trait::async_trait]
impl MemberRepo for StaleGet {
    async fn add(
        &self,
        member: MemberKey,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<idm::Membership, idm::IdmError> {
        self.inner.add(member, role_ids, by).await
    }
    async fn remove(&self, member: MemberKey, by: Option<&str>) -> Result<(), idm::IdmError> {
        self.inner.remove(member, by).await
    }
    async fn set_status(
        &self,
        member: MemberKey,
        status: idm::MemberStatus,
        by: Option<&str>,
    ) -> Result<(), idm::IdmError> {
        self.inner.set_status(member, status, by).await
    }
    async fn set_roles(
        &self,
        member: MemberKey,
        role_ids: &[Uuid],
        by: Option<&str>,
    ) -> Result<(), idm::IdmError> {
        self.inner.set_roles(member, role_ids, by).await
    }
    async fn get(&self, member: MemberKey) -> Result<Option<idm::Membership>, idm::IdmError> {
        if self.first_get.swap(false, Ordering::SeqCst) {
            return Ok(None);
        }
        self.inner.get(member).await
    }
    async fn list_by_tenant(
        &self,
        tenant_id: Uuid,
        page: &ListPage,
    ) -> Result<idm::ListResult<idm::Membership>, idm::IdmError> {
        self.inner.list_by_tenant(tenant_id, page).await
    }
    async fn memberships_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<idm::Membership>, idm::IdmError> {
        self.inner.memberships_for_user(user_id).await
    }
    async fn touch_last_used(&self, member: MemberKey) -> Result<(), idm::IdmError> {
        self.inner.touch_last_used(member).await
    }
}

/// PUT 成员:账号不存在 / 已删 → 404,且**不落任何成员关系**(先查账号再写)。
#[tokio::test]
async fn put_member_unknown_or_deleted_account_is_404_without_writing() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let ghost = Uuid::now_v7();
    assert!(matches!(
        env.service
            .put_member(acme, ghost, &[RoleName::User], None)
            .await,
        Err(AppError::NotFound)
    ));
    assert!(
        env.members
            .get(member_key(acme, ghost))
            .await
            .unwrap()
            .is_none(),
        "不存在的账号不该落成员关系"
    );

    let dave = account(&env, "dave").await;
    env.users.soft_delete(dave, None).await.unwrap();
    assert!(matches!(
        env.service
            .put_member(acme, dave, &[RoleName::User], None)
            .await,
        Err(AppError::NotFound)
    ));
    assert!(
        env.members
            .get(member_key(acme, dave))
            .await
            .unwrap()
            .is_none(),
        "已删的账号不该落成员关系"
    );
}

/// PUT 成员幂等:加入时撞上「已是成员」(并发加入)→ 改走全量换角色,不报 409。
#[tokio::test]
async fn put_member_falls_back_to_set_roles_on_conflict() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let carol = account(&env, "carol").await;
    env.service
        .put_member(acme, carol, &[RoleName::Admin], None)
        .await
        .unwrap();
    let racy = TenantAdminService::new(
        env.tenants.clone(),
        Arc::new(StaleGet {
            inner: env.members.clone(),
            first_get: AtomicBool::new(true),
        }),
        env.users.clone(),
        env.roles.clone(),
        env.sessions.clone(),
        MemberEnrichment::new_empty(),
        None,
    );
    let member = racy
        .put_member(acme, carol, &[RoleName::User], None)
        .await
        .unwrap();
    assert_eq!(member.roles, vec![RoleName::User]);
    let back = env.service.member_role_names(acme, carol).await.unwrap();
    assert_eq!(back, vec!["user".to_string()]);
}

/// 停用租户 = 吊销该租户里所有人的会话;别的租户的会话不动;恢复不会让旧会话复活。
#[tokio::test]
async fn suspend_tenant_revokes_its_sessions() {
    let env = env_with(None).await;
    let tenant_a = tenant(&env, "a").await;
    let tenant_b = tenant(&env, "b").await;
    let bob = account(&env, "bob").await;
    let carol = account(&env, "carol").await;
    for (tenant_id, user_id) in [(tenant_a, bob), (tenant_a, carol), (tenant_b, bob)] {
        env.service
            .put_member(tenant_id, user_id, &[], None)
            .await
            .unwrap();
    }
    session(&env, bob, tenant_a, "bob-a").await;
    session(&env, carol, tenant_a, "carol-a").await;
    session(&env, bob, tenant_b, "bob-b").await;
    let put = |status| UpdateTenant {
        name: "a".into(),
        status,
    };
    env.service
        .update_tenant(tenant_a.as_uuid(), put(TenantStatus::Suspended), None)
        .await
        .unwrap();
    env.service
        .update_tenant(tenant_a.as_uuid(), put(TenantStatus::Active), None)
        .await
        .unwrap();
    assert!(!active(&env, "bob-a").await);
    assert!(!active(&env, "carol-a").await);
    assert!(active(&env, "bob-b").await);
}

fn page() -> PageParams {
    PageParams::Offset {
        page: 1,
        size: 20,
        with_total: true,
    }
}

#[tokio::test]
async fn add_member_by_exact_username_only() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let alice = env
        .users
        .create_with_roles(new_user("alice", Some("alice@x.io")), &[], None)
        .await
        .unwrap()
        .id;
    let add = |username: &str, roles: Vec<RoleName>| AddMember {
        username: username.into(),
        roles,
    };
    for miss in ["alice@x.io", "Alice", "ali", "nobody"] {
        assert!(
            matches!(
                env.service.add_member(acme, add(miss, vec![]), None).await,
                Err(AppError::AccountNotFound)
            ),
            "{miss}"
        );
    }
    // 平台角色 → 422(先于查账号)
    assert!(matches!(
        env.service
            .add_member(acme, add("nobody", vec![RoleName::Superadmin]), None)
            .await,
        Err(AppError::Validation(_))
    ));
    let member = env
        .service
        .add_member(
            acme,
            add(" alice ", vec![RoleName::User, RoleName::User]),
            None,
        )
        .await
        .unwrap();
    assert_eq!(member.id, alice);
    assert_eq!(member.roles, vec![RoleName::User]);
    assert_eq!(member.status, MemberStatus::Active);
    assert!(matches!(
        env.service
            .add_member(acme, add("alice", vec![]), None)
            .await,
        Err(AppError::Conflict(_))
    ));
}

#[tokio::test]
async fn members_are_scoped_to_their_tenant() {
    let env = env_with(None).await;
    let tenant_a = tenant(&env, "a").await;
    let tenant_b = tenant(&env, "b").await;
    let bob = account(&env, "bob").await;
    env.service
        .put_member(tenant_b, bob, &[RoleName::Admin], None)
        .await
        .unwrap();
    assert!(
        env.service
            .list_members(tenant_a, &ListMembers::default(), page())
            .await
            .unwrap()
            .items
            .is_empty()
    );
    for result in [
        env.service
            .set_member_roles(tenant_a, bob, &[RoleName::User], None)
            .await
            .err(),
        env.service.remove_member(tenant_a, bob, None).await.err(),
        env.service.member_role_names(tenant_a, bob).await.err(),
    ] {
        assert!(matches!(result, Some(AppError::NotFound)), "{result:?}");
    }
    // b 里的成员关系没动
    let list = env
        .service
        .list_members(tenant_b, &ListMembers::default(), page())
        .await
        .unwrap();
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].roles, vec![RoleName::Admin]);
}

#[tokio::test]
async fn put_member_adds_then_replaces_roles() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let carol = account(&env, "carol").await;
    let member = env
        .service
        .put_member(acme, carol, &[RoleName::Admin], None)
        .await
        .unwrap();
    assert_eq!(member.roles, vec![RoleName::Admin]);
    let member = env
        .service
        .put_member(acme, carol, &[], None)
        .await
        .unwrap();
    assert!(member.roles.is_empty());
    assert!(matches!(
        env.service
            .put_member(acme, Uuid::now_v7(), &[], None)
            .await,
        Err(AppError::NotFound)
    ));
}

#[tokio::test]
async fn update_tenant_renames_and_suspends() {
    let env = env_with(None).await;
    let created = env
        .service
        .create_tenant(
            CreateTenant {
                slug: "acme".into(),
                name: "Acme".into(),
            },
            None,
        )
        .await
        .unwrap();
    let updated = env
        .service
        .update_tenant(
            created.id,
            UpdateTenant {
                name: "Acme Inc".into(),
                status: TenantStatus::Suspended,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        (updated.name.as_str(), updated.status),
        ("Acme Inc", TenantStatus::Suspended)
    );
    assert_eq!(updated.slug, "acme");
    assert!(matches!(
        env.service.get_tenant(Uuid::now_v7()).await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        env.service.tenant_scope(Uuid::nil()).await,
        Err(AppError::NotFound)
    ));
}

#[tokio::test]
async fn list_without_search_backend_rejects_q() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let filter = ListMembers {
        query: Some("x".into()),
        ..Default::default()
    };
    assert!(matches!(
        env.service.list_members(acme, &filter, page()).await,
        Err(AppError::Validation(_))
    ));
    // 纯空白 q 不算搜索
    let filter = ListMembers {
        query: Some("  ".into()),
        ..Default::default()
    };
    assert!(
        env.service
            .list_members(acme, &filter, page())
            .await
            .is_ok()
    );
}

/// 假投影:回放预置行(测投影分支的映射,不测查询语义)。
struct FakeIndex(Vec<MemberSearchRow>);

#[async_trait::async_trait]
impl MemberSearchIndex for FakeIndex {
    async fn query(
        &self,
        _tenant: TenantId,
        _query: Option<&str>,
        exclude_platform_roles: &[String],
        _sort: MemberSearchSort,
        _order: SortOrder,
        _page: &PageParams,
    ) -> Result<MemberSearchPage, AppError> {
        // service 恒把隐藏角色(系统所有者)交给投影排除
        assert_eq!(exclude_platform_roles, ["owner".to_owned()]);
        Ok(MemberSearchPage {
            rows: self.0.clone(),
            total: Some(self.0.len() as u64),
            next_after: None,
        })
    }
}

#[tokio::test]
async fn list_with_search_backend_maps_projection_rows() {
    let id = Uuid::now_v7();
    let row = |status: Option<&str>| MemberSearchRow {
        user_id: id,
        username: "dora".into(),
        email: None,
        display_name: Some("Dora".into()),
        roles: vec!["admin".into(), "legacy".into()],
        status: status.map(str::to_owned),
        added_at: Some(time::OffsetDateTime::from_unix_timestamp(1_770_000_000).unwrap()),
    };
    let env = env_with(Some(Arc::new(FakeIndex(vec![row(Some("inactive"))])))).await;
    let acme = tenant(&env, "acme").await;
    let filter = ListMembers {
        query: Some("do".into()),
        ..Default::default()
    };
    let got = env
        .service
        .list_members(acme, &filter, page())
        .await
        .unwrap();
    assert_eq!(got.items.len(), 1);
    let member = &got.items[0];
    assert_eq!(member.display_name.as_deref(), Some("Dora"));
    assert_eq!(member.roles, vec![RoleName::Admin], "闭集外角色名跳过");
    assert_eq!(member.status, MemberStatus::Inactive);

    let bad = env_with(Some(Arc::new(FakeIndex(vec![row(Some("weird"))])))).await;
    let acme = tenant(&bad, "acme").await;
    assert!(matches!(
        bad.service
            .list_members(acme, &ListMembers::default(), page())
            .await,
        Err(AppError::Internal(_))
    ));
}

/// 建一个持 owner 平台角色的账号(系统所有者 = 隐藏账号)。
async fn owner_account(env: &Env, name: &str) -> Uuid {
    let owner_role = env
        .roles
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|role| role.name == "owner")
        .unwrap()
        .id;
    env.users
        .create_with_roles(new_user(name, None), &[owner_role], None)
        .await
        .unwrap()
        .id
}

/// 隐藏账号(系统所有者)在 idm 直查路的成员列表里不出现,total 跟着减(别的租户的不算);按成员 user_id 的接口 → 404,
/// 不写、不吊销;按用户名加它 → 和查不到一样 `AccountNotFound`。
#[tokio::test]
async fn hidden_owner_excluded_from_members_and_404_by_id() {
    let env = env_with(None).await;
    let home = tenant(&env, "home").await;
    let other = tenant(&env, "other").await;
    let boss = owner_account(&env, "boss").await;
    let alice = account(&env, "alice").await;
    let carol = account(&env, "carol").await;
    // 所有者在 home 里(seed 声明的那种成员关系,直接经仓储建),alice / carol 也在
    let admin_role = env
        .roles
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|role| role.name == "admin")
        .unwrap()
        .id;
    env.members
        .add(member_key(home, boss), &[admin_role], None)
        .await
        .unwrap();
    for user in [alice, carol] {
        env.service
            .put_member(home, user, &[RoleName::User], None)
            .await
            .unwrap();
    }
    session(&env, boss, home, "boss-home").await;

    let listing = env
        .service
        .list_members(home, &ListMembers::default(), page())
        .await
        .unwrap();
    let mut ids: Vec<Uuid> = listing.items.iter().map(|m| m.id).collect();
    ids.sort();
    let mut expected = vec![alice, carol];
    expected.sort();
    assert_eq!(ids, expected);
    assert!(matches!(
        listing.page_info,
        PageInfo::Offset { total: Some(2), .. }
    ));
    // 所有者不是 other 的成员:other 的 total 不该被减
    env.service
        .put_member(other, alice, &[RoleName::User], None)
        .await
        .unwrap();
    let listing = env
        .service
        .list_members(other, &ListMembers::default(), page())
        .await
        .unwrap();
    assert!(matches!(
        listing.page_info,
        PageInfo::Offset { total: Some(1), .. }
    ));

    for result in [
        env.service.member_role_names(home, boss).await.map(|_| ()),
        env.service
            .set_member_roles(home, boss, &[RoleName::User], None)
            .await
            .map(|_| ()),
        env.service.remove_member(home, boss, None).await,
        env.service
            .put_member(home, boss, &[RoleName::User], None)
            .await
            .map(|_| ()),
        env.service
            .put_member(other, boss, &[RoleName::User], None)
            .await
            .map(|_| ()),
        env.service.reject_hidden(boss).await,
    ] {
        assert!(matches!(result, Err(AppError::NotFound)), "{result:?}");
    }
    assert!(env.service.reject_hidden(alice).await.is_ok());
    for username in ["boss", " boss "] {
        let request = AddMember {
            username: username.into(),
            roles: vec![RoleName::User],
        };
        assert!(matches!(
            env.service.add_member(other, request, None).await,
            Err(AppError::AccountNotFound)
        ));
    }

    // 一个写都没发生:还是 home 的 admin、不在 other、会话没被吊销
    let membership = env
        .members
        .get(member_key(home, boss))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(membership.roles, vec!["admin".to_owned()]);
    assert!(
        env.members
            .get(member_key(other, boss))
            .await
            .unwrap()
            .is_none()
    );
    assert!(active(&env, "boss-home").await);
}

/// 资料来源坏了。
struct BrokenProfiles;

#[async_trait::async_trait]
impl MemberProfiles for BrokenProfiles {
    async fn batch(&self, _: &[Uuid]) -> Result<HashMap<Uuid, MemberProfile>, AppError> {
        Err(AppError::Conflict("profiles".into()))
    }
}

/// 平台角色来源坏了。
struct BrokenPlatformRoles;

#[async_trait::async_trait]
impl MemberPlatformRoles for BrokenPlatformRoles {
    async fn batch(&self, _: &[Uuid]) -> Result<HashMap<Uuid, Vec<String>>, AppError> {
        Err(AppError::Conflict("roles".into()))
    }
}

/// idm 的角色仓储坏了。
struct BrokenRoles;

#[async_trait::async_trait]
impl RoleRepo for BrokenRoles {
    async fn upsert(&self, _: NewRole<'_>, _: Option<&str>) -> Result<Uuid, IdmError> {
        unreachable!("取成员视图用不到")
    }
    async fn grant(&self, _: idm::RoleGrant, _: Option<&str>) -> Result<(), IdmError> {
        unreachable!("取成员视图用不到")
    }
    async fn roles_for_user(&self, _: Uuid) -> Result<Vec<String>, IdmError> {
        Err(IdmError::Conflict("roles".into()))
    }
    async fn roles_for_users(&self, _: &[Uuid]) -> Result<HashMap<Uuid, Vec<String>>, IdmError> {
        unreachable!("取成员视图用不到")
    }
    async fn list(&self) -> Result<Vec<idm::Role>, IdmError> {
        unreachable!("取成员视图用不到")
    }
    async fn set_roles(&self, _: Uuid, _: &[Uuid], _: Option<&str>) -> Result<(), IdmError> {
        unreachable!("取成员视图用不到")
    }
}

/// 单个成员的视图,几处同时出问题时报哪一个:不是成员 / 账号已删(404)→ 资料读不到 → 平台角色读不到。
#[tokio::test]
async fn single_member_errors_surface_in_a_fixed_order() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let bob = account(&env, "bob").await;
    let gone = account(&env, "gone").await;
    for user in [bob, gone] {
        env.members
            .add(member_key(acme, user), &[], None)
            .await
            .unwrap();
    }
    env.users.soft_delete(gone, None).await.unwrap();
    let outsider = account(&env, "outsider").await;
    let outcome = async |profiles_ok: bool, roles_ok: bool, user: Uuid| {
        let profiles: Arc<dyn MemberProfiles> = if profiles_ok {
            Arc::new(StaticMemberProfiles::new())
        } else {
            Arc::new(BrokenProfiles)
        };
        let roles: Arc<dyn RoleRepo> = if roles_ok {
            env.roles.clone()
        } else {
            Arc::new(BrokenRoles)
        };
        let service = TenantAdminService::new(
            env.tenants.clone(),
            env.members.clone(),
            env.users.clone(),
            roles,
            env.sessions.clone(),
            MemberEnrichment {
                profiles,
                ..MemberEnrichment::new_empty()
            },
            None,
        );
        match service.member_view(acme, user).await {
            Ok(view) => view.username,
            Err(AppError::NotFound) => "404".to_owned(),
            Err(AppError::Conflict(source)) => source,
            Err(other) => panic!("没料到的错误: {other:?}"),
        }
    };
    assert_eq!(outcome(true, true, bob).await, "bob");
    assert_eq!(outcome(true, false, bob).await, "roles");
    assert_eq!(outcome(false, true, bob).await, "profiles");
    assert_eq!(outcome(false, false, bob).await, "profiles");
    assert_eq!(outcome(false, false, gone).await, "404");
    assert_eq!(outcome(false, false, outsider).await, "404");
}

/// 成员列表的补充数据出错时报哪一个:资料在前、平台角色在后,两个都坏报资料的;本页没有人就不看平台角色(它坏了照样是空页)。
/// 投影路和 idm 直查路一样。
#[tokio::test]
async fn enrichment_errors_surface_in_a_fixed_order() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let empty = tenant(&env, "empty").await;
    let bob = account(&env, "bob").await;
    env.service
        .put_member(acme, bob, &[RoleName::User], None)
        .await
        .unwrap();
    let row = MemberSearchRow {
        user_id: bob,
        username: "bob".into(),
        email: None,
        display_name: None,
        roles: vec!["user".into()],
        status: Some("active".into()),
        added_at: None,
    };
    let service = |rows: Option<Vec<MemberSearchRow>>, profiles_ok: bool, roles_ok: bool| {
        let profiles: Arc<dyn MemberProfiles> = if profiles_ok {
            Arc::new(StaticMemberProfiles::new())
        } else {
            Arc::new(BrokenProfiles)
        };
        let platform_roles: Arc<dyn MemberPlatformRoles> = if roles_ok {
            Arc::new(StaticMemberPlatformRoles::new())
        } else {
            Arc::new(BrokenPlatformRoles)
        };
        TenantAdminService::new(
            env.tenants.clone(),
            env.members.clone(),
            env.users.clone(),
            env.roles.clone(),
            env.sessions.clone(),
            MemberEnrichment {
                profiles,
                platform_roles,
            },
            rows.map(|rows| Arc::new(FakeIndex(rows)) as Arc<dyn MemberSearchIndex>),
        )
    };
    let failure = async |service: TenantAdminService, tenant: TenantId| match service
        .list_members(tenant, &ListMembers::default(), page())
        .await
    {
        Ok(_) => None,
        Err(AppError::Conflict(source)) => Some(source),
        Err(other) => panic!("没料到的错误: {other:?}"),
    };
    for projection in [Some(vec![row]), None] {
        let with = |profiles_ok, roles_ok| service(projection.clone(), profiles_ok, roles_ok);
        assert_eq!(failure(with(true, true), acme).await, None);
        assert_eq!(
            failure(with(true, false), acme).await.as_deref(),
            Some("roles")
        );
        assert_eq!(
            failure(with(false, true), acme).await.as_deref(),
            Some("profiles")
        );
        assert_eq!(
            failure(with(false, false), acme).await.as_deref(),
            Some("profiles")
        );
    }
    for projection in [Some(vec![]), None] {
        let listing = service(projection, true, false)
            .list_members(empty, &ListMembers::default(), page())
            .await
            .unwrap();
        assert!(listing.items.is_empty());
        assert!(matches!(
            listing.page_info,
            PageInfo::Offset { total: Some(0), .. }
        ));
    }
}

/// 投影里的一行普通成员。
fn projected(user_id: Uuid, username: &str) -> MemberSearchRow {
    MemberSearchRow {
        user_id,
        username: username.into(),
        email: None,
        display_name: None,
        roles: vec!["user".into()],
        status: Some("active".into()),
        added_at: None,
    }
}

/// 管一个成员额外要什么权限,只看端口给的原始平台角色名:按最高一级定,闭集外的名字照样算(fail-closed),
/// 错放进来的组织角色名不算。投影路和 idm 直查路一样。
#[tokio::test]
async fn list_flags_members_by_their_raw_platform_roles() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let cases: [(&str, &[&str], bool, Option<Permission>); 6] = [
        ("plain", &[], false, None),
        (
            "helper",
            &["platform_admin"],
            true,
            Some(Permission::PlatformRoles),
        ),
        (
            "chief",
            &["platform_admin", "superadmin"],
            true,
            Some(Permission::PlatformSuperadmins),
        ),
        ("legacy", &["editor"], true, Some(Permission::PlatformRoles)),
        ("misfiled", &["admin"], false, None),
        (
            "both",
            &["admin", "editor"],
            true,
            Some(Permission::PlatformRoles),
        ),
    ];
    let mut roles = HashMap::new();
    let mut rows = Vec::new();
    for (name, names, ..) in cases {
        let id = account(&env, name).await;
        env.service
            .put_member(acme, id, &[RoleName::User], None)
            .await
            .unwrap();
        rows.push(projected(id, name));
        if !names.is_empty() {
            roles.insert(id, names.iter().map(|name| name.to_string()).collect());
        }
    }
    let enrichment = MemberEnrichment {
        profiles: Arc::new(StaticMemberProfiles::new()),
        platform_roles: Arc::new(StaticMemberPlatformRoles(roles)),
    };
    for search in [
        Some(Arc::new(FakeIndex(rows)) as Arc<dyn MemberSearchIndex>),
        None,
    ] {
        let service = TenantAdminService::new(
            env.tenants.clone(),
            env.members.clone(),
            env.users.clone(),
            env.roles.clone(),
            env.sessions.clone(),
            enrichment.clone(),
            search,
        );
        let listing = service
            .list_members(acme, &ListMembers::default(), page())
            .await
            .unwrap();
        assert_eq!(listing.items.len(), cases.len());
        for (name, _, holds, permission) in cases {
            let member = listing
                .items
                .iter()
                .find(|member| member.username == name)
                .unwrap();
            assert_eq!(
                (member.holds_platform_role, member.manage_permission),
                (holds, permission),
                "{name}"
            );
        }
    }
}

/// 两边都到了才放行:只有同时发出去才走得完。
struct Rendezvous(Barrier);

#[async_trait::async_trait]
impl MemberProfiles for Rendezvous {
    async fn batch(&self, _: &[Uuid]) -> Result<HashMap<Uuid, MemberProfile>, AppError> {
        self.0.wait().await;
        Ok(HashMap::new())
    }
}

#[async_trait::async_trait]
impl MemberPlatformRoles for Rendezvous {
    async fn batch(&self, _: &[Uuid]) -> Result<HashMap<Uuid, Vec<String>>, AppError> {
        self.0.wait().await;
        Ok(HashMap::new())
    }
}

/// 资料和平台角色是同时去取的,不是取完一样再取另一样。
#[tokio::test]
async fn list_fetches_profiles_and_platform_roles_together() {
    let env = env_with(None).await;
    let acme = tenant(&env, "acme").await;
    let rendezvous = Arc::new(Rendezvous(Barrier::new(2)));
    let service = TenantAdminService::new(
        env.tenants.clone(),
        env.members.clone(),
        env.users.clone(),
        env.roles.clone(),
        env.sessions.clone(),
        MemberEnrichment {
            profiles: rendezvous.clone(),
            platform_roles: rendezvous,
        },
        Some(Arc::new(FakeIndex(vec![projected(Uuid::now_v7(), "bob")]))),
    );
    let filter = ListMembers::default();
    let listing = tokio_time::timeout(
        Duration::from_secs(5),
        service.list_members(acme, &filter, page()),
    )
    .await
    .expect("一样等着另一样:没有同时取")
    .unwrap();
    assert_eq!(listing.items.len(), 1);
}
