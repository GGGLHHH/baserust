//! [`UserAdminService`] 的单元测试(内存 idm 仓储当假适配器)。`user_admin_service.rs` 用 `#[path]` 把本文件挂成它的
//! `mod tests`(测试比产品代码还长;这样 `user_admin_service.rs` 仍是单文件的叶子模块)。

use std::sync::Mutex;

use idm::{FakeHasher, InMemoryRoleRepo, InMemorySessionRepo, InMemoryUserRepo, NewRole};

/// 平台角色的目录行。
fn platform_role<'fields>(name: &'fields str, display_name: &'fields str) -> NewRole<'fields> {
    NewRole {
        name,
        display_name,
        scope: RoleScope::Platform,
    }
}

use super::*;
use crate::features::users::ports::{ProfileBrief, UserSearchPage, UserSearchRow, UserSearchSort};
use crate::features::users::static_profile_directory::StaticProfileDirectory;
use crate::kernel::pagination::PageInfo;

/// 内存装配:user/role repo **共享** RoleStore(否则新号角色对 list/roles_for_user 不可见);
/// seed 角色 superadmin/admin/user(闭集);FakeHasher + 空富化目录。
async fn test_service() -> UserAdminService {
    let memory_users = InMemoryUserRepo::new();
    let memory_roles = InMemoryRoleRepo::new_shared_with(&memory_users);
    for (name, display_name) in [
        ("superadmin", "Superadmin"),
        ("admin", "Admin"),
        ("user", "User"),
    ] {
        memory_roles
            .upsert(platform_role(name, display_name), None)
            .await
            .unwrap();
    }
    UserAdminService::new(
        Arc::new(memory_users),
        Arc::new(memory_roles),
        Arc::new(InMemorySessionRepo::new()),
        Arc::new(FakeHasher),
        Arc::new(StaticProfileDirectory::new()),
        None,
    )
}

#[tokio::test]
async fn create_then_list_and_set_roles() {
    let service = test_service().await;
    // 角色现按 id 传;从目录按名取 id(存活名唯一)。
    let catalog = service.list_roles().await.unwrap();
    let role_id = |name: &str| {
        catalog
            .items
            .iter()
            .find(|r| r.name.as_str() == name)
            .unwrap()
            .id
    };
    let created = service
        .create(
            CreateUser {
                username: "alice".into(),
                email: Some("a@x.io".into()),
                password: "password123".into(),
                roles: vec![role_id("admin")],
            },
            Some("root"),
        )
        .await
        .unwrap();
    assert_eq!(created.roles, vec![RoleName::Admin]);

    // 未知角色 → Validation(422)
    let error = service
        .create(
            CreateUser {
                username: "z".into(),
                email: None,
                password: "password123".into(),
                roles: vec![Uuid::now_v7()],
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::Validation(_)));

    // set_roles 全量替换
    let after = service
        .set_roles(
            created.id,
            SetRoles {
                roles: vec![role_id("superadmin"), role_id("user")],
            },
            None,
        )
        .await
        .unwrap();
    let mut sorted_roles = after.roles.clone();
    sorted_roles.sort_by_key(|x| x.as_str());
    assert_eq!(sorted_roles, vec![RoleName::Superadmin, RoleName::User]);

    // 含未知角色的 set_roles → Validation(全量原子,不留半态)
    let error = service
        .set_roles(
            created.id,
            SetRoles {
                roles: vec![role_id("superadmin"), Uuid::now_v7()],
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::Validation(_)));

    // list 命中(username 模糊 + offset)
    let page = service
        .list(
            &ListUsers {
                username: Some("ali".into()),
                ..Default::default()
            },
            PageParams::Offset {
                page: 1,
                size: 20,
                with_total: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].username, "alice");
}

#[tokio::test]
async fn get_missing_is_not_found() {
    let service = test_service().await;
    assert!(matches!(
        service.get(Uuid::now_v7()).await,
        Err(AppError::NotFound)
    ));
}

/// set_roles 对不存在用户先报 404,不做写(空 roles 也不许漏过去空替换 + 发事件)。
#[tokio::test]
async fn set_roles_on_missing_user_is_404_before_mutating() {
    let service = test_service().await;
    let error = service
        .set_roles(Uuid::now_v7(), SetRoles { roles: vec![] }, None)
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::NotFound));
}

/// create 传重复角色 id:响应 roles 去重(与 idm ON CONFLICT 落库一致,不回显两遍)。
#[tokio::test]
async fn create_dedups_duplicate_role_ids_in_response() {
    let service = test_service().await;
    let catalog = service.list_roles().await.unwrap();
    let admin = catalog
        .items
        .iter()
        .find(|r| r.name == RoleName::Admin)
        .unwrap()
        .id;
    let created = service
        .create(
            CreateUser {
                username: "dup".into(),
                email: None,
                password: "password123".into(),
                roles: vec![admin, admin],
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(created.roles, vec![RoleName::Admin]);
}

fn offset_page() -> PageParams {
    PageParams::Offset {
        page: 1,
        size: 20,
        with_total: true,
    }
}

#[tokio::test]
async fn list_without_search_backend_rejects_q_and_display_name_sort() {
    let service = test_service().await;

    let error = service
        .list(
            &ListUsers {
                query: Some("x".into()),
                ..Default::default()
            },
            offset_page(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::Validation(_)));

    let error = service
        .list(
            &ListUsers {
                sort_by: UserSortField::DisplayName,
                ..Default::default()
            },
            offset_page(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::Validation(_)));
}

#[tokio::test]
async fn list_without_search_backend_and_plain_filter_falls_back_to_idm() {
    let service = test_service().await;
    service
        .create(
            CreateUser {
                username: "bob".into(),
                email: None,
                password: "password123".into(),
                roles: vec![],
            },
            None,
        )
        .await
        .unwrap();

    let page = service
        .list(&ListUsers::default(), offset_page())
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].username, "bob");
}

/// 钉死 `list()` 的 422 门是 `.trim().is_empty()` 而非 `.is_empty()`——纯空白 `q` 不该被当成
/// "要搜索" 拦下,应落回 idm 直查路(无 search 后端也能正常翻页)。
#[tokio::test]
async fn list_without_search_backend_whitespace_q_falls_back_to_idm_not_422() {
    let service = test_service().await;
    service
        .create(
            CreateUser {
                username: "dora".into(),
                email: None,
                password: "password123".into(),
                roles: vec![],
            },
            None,
        )
        .await
        .unwrap();

    let page = service
        .list(
            &ListUsers {
                query: Some("   ".into()),
                ..Default::default()
            },
            offset_page(),
        )
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].username, "dora");
}

/// 假 search 后端:忽略入参,原样回放预置行(测投影分支的映射/富化,不测查询语义)。
struct FakeSearchIndex {
    rows: Vec<UserSearchRow>,
}

#[async_trait::async_trait]
impl UserSearchIndex for FakeSearchIndex {
    async fn query(
        &self,
        _filter: &UserSearchFilter,
        _sort: UserSearchSort,
        _order: SortOrder,
        _page: &PageParams,
    ) -> Result<UserSearchPage, AppError> {
        Ok(UserSearchPage {
            rows: self.rows.clone(),
            total: Some(self.rows.len() as u64),
            next_after: None,
        })
    }
}

#[tokio::test]
async fn list_with_search_backend_uses_projection_and_enriches_avatar() {
    let id = Uuid::now_v7();
    let mut avatar_seed = HashMap::new();
    avatar_seed.insert(
        id,
        ProfileBrief {
            // 富化目录也带 display_name,但投影路必须优先用投影自带的值,不应被覆盖。
            display_name: Some("should-not-be-used".into()),
            avatar_url: Some("avatar.png".into()),
        },
    );

    let memory_users = InMemoryUserRepo::new();
    let memory_roles = InMemoryRoleRepo::new_shared_with(&memory_users);
    let service = UserAdminService::new(
        Arc::new(memory_users),
        Arc::new(memory_roles),
        Arc::new(InMemorySessionRepo::new()),
        Arc::new(FakeHasher),
        Arc::new(StaticProfileDirectory(avatar_seed)),
        Some(Arc::new(FakeSearchIndex {
            rows: vec![UserSearchRow {
                id,
                username: "carol".into(),
                email: Some("c@x.io".into()),
                email_verified: true,
                created_at: time::OffsetDateTime::now_utc(),
                updated_at: None,
                roles: vec!["user".into()],
                display_name: Some("Carol Projection".into()),
            }],
        })),
    );

    let page = service
        .list(
            &ListUsers {
                query: Some("carol".into()),
                ..Default::default()
            },
            offset_page(),
        )
        .await
        .unwrap();

    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].username, "carol");
    assert_eq!(
        page.items[0].display_name.as_deref(),
        Some("Carol Projection")
    );
    assert_eq!(page.items[0].avatar_url.as_deref(), Some("avatar.png"));
    assert!(
        page.items[0].roles.is_empty(),
        "平台账号列表的角色列只有平台角色(user 是租户角色,不显示)"
    );
}

/// 假 search 后端:记录收到的 `UserSearchFilter`(测 `list_via_projection` 组 filter 时是否把
/// `username` 也透传给底层——回归点:曾经只传 `q`,`username` 被静默丢弃)。
struct RecordingSearchIndex {
    received: Mutex<Option<UserSearchFilter>>,
}

#[async_trait::async_trait]
impl UserSearchIndex for RecordingSearchIndex {
    async fn query(
        &self,
        filter: &UserSearchFilter,
        _sort: UserSearchSort,
        _order: SortOrder,
        _page: &PageParams,
    ) -> Result<UserSearchPage, AppError> {
        *self.received.lock().expect("锁未中毒") = Some(filter.clone());
        Ok(UserSearchPage {
            rows: vec![],
            total: Some(0),
            next_after: None,
        })
    }
}

#[tokio::test]
async fn list_via_projection_passes_username_filter_through() {
    let memory_users = InMemoryUserRepo::new();
    let memory_roles = InMemoryRoleRepo::new_shared_with(&memory_users);
    let recorder = Arc::new(RecordingSearchIndex {
        received: Mutex::new(None),
    });
    let service = UserAdminService::new(
        Arc::new(memory_users),
        Arc::new(memory_roles),
        Arc::new(InMemorySessionRepo::new()),
        Arc::new(FakeHasher),
        Arc::new(StaticProfileDirectory::new()),
        Some(recorder.clone()),
    );

    service
        .list(
            &ListUsers {
                username: Some("alice".into()),
                query: Some("wonder".into()),
                ..Default::default()
            },
            offset_page(),
        )
        .await
        .unwrap();

    let got = recorder
        .received
        .lock()
        .expect("锁未中毒")
        .clone()
        .expect("query 应被调用一次");
    assert_eq!(
        got.username.as_deref(),
        Some("alice"),
        "username 过滤应透传给投影后端,不该被静默丢弃"
    );
    assert_eq!(got.query.as_deref(), Some("wonder"));
}

/// 读改写防丢 + 守卫可见性:闭集外存量角色(读模型/目录均不可见)——
/// 全量替换若会静默剥除它 → 409;显式带上该 id → 放行;守卫解析(role_names_by_ids)能看见原始名。
#[tokio::test]
async fn set_roles_fails_closed_on_legacy_role_strip() {
    let memory_users = InMemoryUserRepo::new();
    let memory_roles = InMemoryRoleRepo::new_shared_with(&memory_users);
    let mut ids = HashMap::new();
    for (name, display_name) in [("admin", "Admin"), ("user", "User"), ("editor", "Editor")] {
        ids.insert(
            name,
            memory_roles
                .upsert(platform_role(name, display_name), None)
                .await
                .unwrap(),
        );
    }
    let service = UserAdminService::new(
        Arc::new(memory_users),
        Arc::new(memory_roles),
        Arc::new(InMemorySessionRepo::new()),
        Arc::new(FakeHasher),
        Arc::new(StaticProfileDirectory::new()),
        None,
    );
    // 守卫解析走未过滤目录:editor 原始名可见(闭集过滤的目录会让提权闸失明)
    let names = service.role_names_by_ids(&[ids["editor"]]).await.unwrap();
    assert_eq!(names, vec!["editor".to_string()]);

    // 建号直接带存量角色(模拟旧部署遗留分配行)
    let user = service
        .create(
            CreateUser {
                username: "legacy".into(),
                email: None,
                password: "password123".into(),
                roles: vec![ids["editor"], ids["user"]],
            },
            None,
        )
        .await
        .unwrap();
    // 不带 editor 的全量替换 → 409(防按"所见"读改写静默剥除)
    let error = service
        .set_roles(
            user.id,
            SetRoles {
                roles: vec![ids["admin"]],
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Conflict(_)),
        "应 409,得 {error:?}"
    );
    // 显式带上 editor → 放行
    service
        .set_roles(
            user.id,
            SetRoles {
                roles: vec![ids["admin"], ids["editor"]],
            },
            None,
        )
        .await
        .unwrap();
}

/// 隐藏账号(系统所有者)的装配:目录里多一个 owner 角色;建一个所有者 `boss` 和一个普通号 `alice`。
async fn service_with_owner() -> (UserAdminService, Uuid, Uuid) {
    let memory_users = InMemoryUserRepo::new();
    let memory_roles = InMemoryRoleRepo::new_shared_with(&memory_users);
    let owner_role = memory_roles
        .upsert(platform_role("owner", "Owner"), None)
        .await
        .unwrap();
    memory_roles
        .upsert(platform_role("superadmin", "Superadmin"), None)
        .await
        .unwrap();
    let service = UserAdminService::new(
        Arc::new(memory_users),
        Arc::new(memory_roles),
        Arc::new(InMemorySessionRepo::new()),
        Arc::new(FakeHasher),
        Arc::new(StaticProfileDirectory::new()),
        None,
    );
    let create = |username: &str, roles: Vec<Uuid>| CreateUser {
        username: username.into(),
        email: Some(format!("{username}@x.io")),
        password: "password123".into(),
        roles,
    };
    let boss = service
        .create(create("boss", vec![owner_role]), None)
        .await
        .unwrap()
        .id;
    let alice = service
        .create(create("alice", vec![]), None)
        .await
        .unwrap()
        .id;
    (service, boss, alice)
}

/// 隐藏账号在 idm 直查路的列表里永不出现(total 跟着对);`role=owner` 单独筛 → 空页(offset total 0 / cursor 无下一页),
/// 和别的角色一起筛 → 只按别的角色;按 id 的详情 / 改 / 删 / 设角色 / 重置密码 → 404 且不写。原始角色名(给闸用)照常。
#[tokio::test]
async fn hidden_owner_excluded_from_list_and_404_by_id() {
    let (service, boss, alice) = service_with_owner().await;

    let page = service
        .list(&ListUsers::default(), offset_page())
        .await
        .unwrap();
    assert_eq!(
        page.items.iter().map(|u| u.id).collect::<Vec<_>>(),
        vec![alice]
    );
    assert!(matches!(
        page.page_info,
        PageInfo::Offset { total: Some(1), .. }
    ));
    let only_owner = ListUsers {
        role: vec![RoleName::Owner],
        ..Default::default()
    };
    let page = service.list(&only_owner, offset_page()).await.unwrap();
    assert!(page.items.is_empty());
    assert!(matches!(
        page.page_info,
        PageInfo::Offset { total: Some(0), .. }
    ));
    let page = service
        .list(
            &only_owner,
            PageParams::Cursor {
                after: None,
                limit: 10,
            },
        )
        .await
        .unwrap();
    assert!(page.items.is_empty());
    assert!(matches!(
        page.page_info,
        PageInfo::Cursor {
            has_more: false,
            ..
        }
    ));
    let mixed = ListUsers {
        role: vec![RoleName::Owner, RoleName::Superadmin],
        ..Default::default()
    };
    assert!(
        service
            .list(&mixed, offset_page())
            .await
            .unwrap()
            .items
            .is_empty()
    );

    assert!(matches!(service.get(boss).await, Err(AppError::NotFound)));
    let update = UpdateUser {
        username: "renamed".into(),
        email: None,
    };
    assert!(matches!(
        service.update(boss, update, None).await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        service.delete(boss, None).await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        service
            .set_roles(boss, SetRoles { roles: vec![] }, None)
            .await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        service
            .reset_password(
                boss,
                ResetPassword {
                    new_password: "taken-over".into()
                }
            )
            .await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        service.reject_hidden(boss).await,
        Err(AppError::NotFound)
    ));
    assert!(service.reject_hidden(alice).await.is_ok());
    assert!(service.reject_hidden(Uuid::now_v7()).await.is_ok());

    // 什么都没写:还在、名字没变、还是 owner(原始角色名照常给闸用)
    let hidden = service.hidden_accounts().await.unwrap();
    assert_eq!(hidden.len(), 1);
    assert_eq!((hidden[0].id, hidden[0].username.as_str()), (boss, "boss"));
    assert_eq!(
        service.raw_role_names(boss).await.unwrap(),
        vec!["owner".to_owned()]
    );
    // 普通号照常
    assert!(service.get(alice).await.is_ok());
}

/// 投影路:隐藏角色恒进 `roles_none`、从 `roles_any` 去掉;只按隐藏角色筛 → 不查投影,直接空页。
#[tokio::test]
async fn projection_list_always_excludes_hidden_roles() {
    let seen: Arc<Mutex<Vec<UserSearchFilter>>> = Arc::default();
    let memory_users = InMemoryUserRepo::new();
    let memory_roles = InMemoryRoleRepo::new_shared_with(&memory_users);
    let service = UserAdminService::new(
        Arc::new(memory_users),
        Arc::new(memory_roles),
        Arc::new(InMemorySessionRepo::new()),
        Arc::new(FakeHasher),
        Arc::new(StaticProfileDirectory::new()),
        Some(Arc::new(FilterLog(seen.clone()))),
    );
    service
        .list(&ListUsers::default(), offset_page())
        .await
        .unwrap();
    service
        .list(
            &ListUsers {
                role: vec![RoleName::Owner, RoleName::Superadmin],
                role_not: vec![RoleName::Owner],
                ..Default::default()
            },
            offset_page(),
        )
        .await
        .unwrap();
    let page = service
        .list(
            &ListUsers {
                role: vec![RoleName::Owner],
                ..Default::default()
            },
            offset_page(),
        )
        .await
        .unwrap();
    assert!(matches!(
        page.page_info,
        PageInfo::Offset { total: Some(0), .. }
    ));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "只按隐藏角色筛不查投影");
    assert_eq!(seen[0].roles_none, vec!["owner".to_owned()]);
    assert!(seen[0].roles_any.is_empty());
    assert_eq!(seen[1].roles_any, vec!["superadmin".to_owned()]);
    assert_eq!(seen[1].roles_none, vec!["owner".to_owned()], "不重复加");
}

/// 假 search 后端:记下每次的过滤条件,回空页。
struct FilterLog(Arc<Mutex<Vec<UserSearchFilter>>>);

#[async_trait::async_trait]
impl UserSearchIndex for FilterLog {
    async fn query(
        &self,
        filter: &UserSearchFilter,
        _sort: UserSearchSort,
        _order: SortOrder,
        _page: &PageParams,
    ) -> Result<UserSearchPage, AppError> {
        self.0.lock().unwrap().push(filter.clone());
        Ok(UserSearchPage {
            rows: Vec::new(),
            total: Some(0),
            next_after: None,
        })
    }
}

/// 角色来源坏了。
struct BrokenRoles;

#[async_trait::async_trait]
impl RoleRepo for BrokenRoles {
    async fn upsert(&self, _: NewRole<'_>, _: Option<&str>) -> Result<Uuid, idm::IdmError> {
        unreachable!("读接口用不到")
    }
    async fn grant(&self, _: idm::RoleGrant, _: Option<&str>) -> Result<(), idm::IdmError> {
        unreachable!("读接口用不到")
    }
    async fn roles_for_user(&self, _: Uuid) -> Result<Vec<String>, idm::IdmError> {
        Err(idm::IdmError::Conflict("roles".into()))
    }
    async fn roles_for_users(
        &self,
        _: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<String>>, idm::IdmError> {
        Err(idm::IdmError::Conflict("roles".into()))
    }
    async fn list(&self) -> Result<Vec<idm::Role>, idm::IdmError> {
        Err(idm::IdmError::Conflict("roles".into()))
    }
    async fn set_roles(&self, _: Uuid, _: &[Uuid], _: Option<&str>) -> Result<(), idm::IdmError> {
        unreachable!("读接口用不到")
    }
}

/// 资料来源坏了。
struct BrokenProfiles;

#[async_trait::async_trait]
impl ProfileDirectory for BrokenProfiles {
    async fn batch(&self, _: &[Uuid]) -> Result<HashMap<Uuid, ProfileBrief>, AppError> {
        Err(AppError::Conflict("profiles".into()))
    }
}

/// 按 id 读账号,几处同时出问题时报哪一个:账号不存在(404)→ 角色读不到 → 隐藏账号(404)→ 资料读不到。
#[tokio::test]
async fn single_account_errors_surface_in_a_fixed_order() {
    let users = Arc::new(InMemoryUserRepo::new());
    let memory_roles = Arc::new(InMemoryRoleRepo::new_shared_with(&users));
    let owner_role = memory_roles
        .upsert(platform_role("owner", "Owner"), None)
        .await
        .unwrap();
    let account = async |name: &str, roles: &[Uuid]| {
        let fields = NewUser {
            username: name,
            email: None,
            password_hash: "hash",
            quick_signup: false,
        };
        users
            .create_with_roles(fields, roles, None)
            .await
            .unwrap()
            .id
    };
    let alice = account("alice", &[]).await;
    let boss = account("boss", &[owner_role]).await;
    let ghost = Uuid::now_v7();
    let service = |roles_ok: bool, profiles_ok: bool| {
        let roles: Arc<dyn RoleRepo> = if roles_ok {
            memory_roles.clone()
        } else {
            Arc::new(BrokenRoles)
        };
        let profiles: Arc<dyn ProfileDirectory> = if profiles_ok {
            Arc::new(StaticProfileDirectory::new())
        } else {
            Arc::new(BrokenProfiles)
        };
        UserAdminService::new(
            users.clone(),
            roles,
            Arc::new(InMemorySessionRepo::new()),
            Arc::new(FakeHasher),
            profiles,
            None,
        )
    };
    let outcome = async |service: UserAdminService, id: Uuid| match service.get(id).await {
        Ok(view) => view.username,
        Err(AppError::NotFound) => "404".to_owned(),
        Err(AppError::Conflict(source)) => source,
        Err(other) => panic!("没料到的错误: {other:?}"),
    };
    for (roles_ok, profiles_ok, id, expected) in [
        (true, true, alice, "alice"),
        (true, false, alice, "profiles"),
        (false, true, alice, "roles"),
        (false, false, alice, "roles"),
        (true, false, boss, "404"),
        (false, false, boss, "roles"),
        (true, false, ghost, "404"),
        (false, false, ghost, "404"),
    ] {
        assert_eq!(
            outcome(service(roles_ok, profiles_ok), id).await,
            expected,
            "角色{roles_ok} 资料{profiles_ok} {id}"
        );
    }
    // 闸用的原始角色名:账号不存在先于角色读不到;不隐藏系统所有者
    let healthy = service(true, true);
    assert_eq!(healthy.raw_role_names(boss).await.unwrap(), ["owner"]);
    assert!(healthy.raw_role_names(alice).await.unwrap().is_empty());
    let broken = service(false, true);
    assert!(matches!(
        broken.raw_role_names(ghost).await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        broken.raw_role_names(alice).await,
        Err(AppError::Conflict(_))
    ));
}
