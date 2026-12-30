//! **一个请求同时最多用 idm 池的一条连接。**
//!
//! 请求路径的连接池等 5 秒借不到连接就放弃(→ 503,`infra::pg::PoolTuning`)。一个请求同时发几条走同一个池的查询
//! (`tokio::join!`),池满时排队的就多几倍,人人都等得更久:原来排得到的请求也会等过 5 秒,还连累用这个池的别的接口。
//! 所以能同时发的只有走**不同池**的查询(如 idm 和 app 的资料库)。
//!
//! 这里给账号 / 组织 / 成员管理换上「只有一条连接」的内存 idm 仓储,把它们的接口挨个请求一遍:哪个请求有查询要和自己的另一条
//! 抢连接,就报哪个。

use crate::http_support;

use std::collections::HashMap;
use std::mem;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use baserust::app::adapters::IdmAccountPlatformRoles;
use baserust::features::tenants::{
    MemberEnrichment, MemberPlatformRoles, StaticMemberProfiles, TenantAdminService,
};
use baserust::features::users::{StaticProfileDirectory, UserAdminService};
use baserust::kernel::app_error::AppError;
use baserust::kernel::authorization::RoleName;
use http_support::{DEFAULT_TENANT, PASSWORD, SUPERADMIN, TestServer, expect};
use idm::{
    FakeHasher, IdmError, InMemoryMemberRepo, InMemoryRoleRepo, InMemorySessionRepo,
    InMemoryTenantRepo, InMemoryUserRepo, ListPage, ListResult, MemberKey, MemberRepo, Membership,
    NewRole, NewTenant, NewUser, RoleRepo, SessionRepo, Tenant, TenantRepo, User, UserRepo,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::task;
use uuid::Uuid;

/// 只有一条连接的 idm 池。
struct SingleConnection {
    connection: Semaphore,
    /// 跑过的查询。
    queries: Mutex<Vec<&'static str>>,
    /// 其中来要连接时,连接正被另一条占着的。
    waited: Mutex<Vec<&'static str>>,
}

impl SingleConnection {
    fn new() -> Self {
        Self {
            connection: Semaphore::new(1),
            queries: Mutex::default(),
            waited: Mutex::default(),
        }
    }

    /// 要到连接再跑一条查询。内存仓储一口气就跑完,所以占着连接先让出一次:同时发的另一条这时才有机会来要连接。
    async fn run<T>(&self, name: &'static str, query: impl Future<Output = T>) -> T {
        self.queries.lock().unwrap().push(name);
        let _connection = match self.connection.try_acquire() {
            Ok(connection) => connection,
            Err(_) => {
                self.waited.lock().unwrap().push(name);
                self.connection.acquire().await.unwrap()
            }
        };
        task::yield_now().await;
        query.await
    }
}

/// 经 [`SingleConnection`] 跑查询的 idm 仓储。
struct Pooled<T> {
    repo: T,
    pool: Arc<SingleConnection>,
}

/// 给 [`Pooled`] 实现一个 idm 仓储端口:每个方法都是一条查询,原样转给里面的内存仓储。
macro_rules! pooled {
    ($port:ident for $repo:ty { $(fn $method:ident($($name:ident: $kind:ty),*) -> $output:ty;)* }) => {
        #[async_trait]
        impl $port for Pooled<$repo> {
            $(
                async fn $method(&self, $($name: $kind),*) -> Result<$output, IdmError> {
                    let name = concat!(stringify!($port), "::", stringify!($method));
                    self.pool.run(name, self.repo.$method($($name),*)).await
                }
            )*
        }
    };
}

pooled!(UserRepo for InMemoryUserRepo {
    fn create(user: NewUser<'_>, by: Option<&str>) -> User;
    fn find_by_identifier(identifier: &str) -> Option<idm::UserWithHash>;
    fn find_by_id(id: Uuid) -> User;
    fn find_by_ids(ids: &[Uuid]) -> Vec<User>;
    fn update(id: Uuid, username: &str, email: Option<&str>, by: Option<&str>) -> User;
    fn soft_delete(id: Uuid, by: Option<&str>) -> ();
    fn update_password(user_id: Uuid, password_hash: &str) -> ();
    fn password_hash(user_id: Uuid) -> Option<String>;
    fn list(
        filter: &idm::UserListFilter,
        sort_by: idm::UserSortBy,
        direction: idm::SortDirection,
        page: &ListPage
    ) -> ListResult<idm::UserListRow>;
    fn create_with_roles(user: NewUser<'_>, role_ids: &[Uuid], by: Option<&str>) -> User;
    fn create_with_membership(
        user: NewUser<'_>,
        tenant_id: Uuid,
        role_ids: &[Uuid],
        by: Option<&str>
    ) -> User;
    fn find_by_phone(phone: &str) -> Option<User>;
    fn find_by_verified_email(email: &str) -> Option<User>;
    fn set_verified_email(id: Uuid, email: &str, by: Option<&str>) -> User;
    fn set_phone(id: Uuid, phone: &str, by: Option<&str>) -> User;
    fn create_phone_user_with_membership(
        user: idm::NewPhoneUser<'_>,
        tenant_id: Option<Uuid>,
        role_ids: &[Uuid],
        by: Option<&str>
    ) -> User;
    fn set_initial_password(user_id: Uuid, password_hash: &str) -> ();
    fn account_security(id: Uuid) -> idm::AccountSecurity;
    fn rename_quick_account(id: Uuid, username: &str, max_changes: u32, by: Option<&str>) -> User;
});

pooled!(RoleRepo for InMemoryRoleRepo {
    fn upsert(role: NewRole<'_>, by: Option<&str>) -> Uuid;
    fn grant(grant: idm::RoleGrant, by: Option<&str>) -> ();
    fn roles_for_user(user_id: Uuid) -> Vec<String>;
    fn roles_for_users(user_ids: &[Uuid]) -> HashMap<Uuid, Vec<String>>;
    fn list() -> Vec<idm::Role>;
    fn set_roles(user_id: Uuid, role_ids: &[Uuid], by: Option<&str>) -> ();
});

pooled!(MemberRepo for InMemoryMemberRepo {
    fn add(member: MemberKey, role_ids: &[Uuid], by: Option<&str>) -> Membership;
    fn remove(member: MemberKey, by: Option<&str>) -> ();
    fn set_status(member: MemberKey, status: idm::MemberStatus, by: Option<&str>) -> ();
    fn set_roles(member: MemberKey, role_ids: &[Uuid], by: Option<&str>) -> ();
    fn get(member: MemberKey) -> Option<Membership>;
    fn list_by_tenant(tenant_id: Uuid, page: &ListPage) -> ListResult<Membership>;
    fn memberships_for_user(user_id: Uuid) -> Vec<Membership>;
    fn touch_last_used(member: MemberKey) -> ();
});

pooled!(TenantRepo for InMemoryTenantRepo {
    fn create(tenant: NewTenant<'_>, by: Option<&str>) -> Tenant;
    fn upsert_fixed(id: Uuid, tenant: NewTenant<'_>, by: Option<&str>) -> Tenant;
    fn get(id: Uuid) -> Tenant;
    fn get_by_slug(slug: &str) -> Tenant;
    fn list(page: &ListPage) -> ListResult<Tenant>;
    fn update_name(id: Uuid, name: &str, by: Option<&str>) -> Tenant;
    fn set_status(id: Uuid, status: idm::TenantStatus, by: Option<&str>) -> Tenant;
    fn soft_delete(id: Uuid, by: Option<&str>) -> ();
});

pooled!(SessionRepo for InMemorySessionRepo {
    fn create(
        user_id: Uuid,
        tenant_id: Option<Uuid>,
        token_hash: &str,
        expires_at: OffsetDateTime,
        by: Option<&str>
    ) -> idm::Session;
    fn find_active(token_hash: &str, now: OffsetDateTime) -> Option<idm::Session>;
    fn revoke(session_id: Uuid) -> bool;
    fn revoke_all(user_id: Uuid, except: Option<Uuid>) -> ();
    fn revoke_for_member(member: MemberKey) -> ();
    fn revoke_for_tenant(tenant_id: Uuid) -> ();
});

/// 一页成员的平台角色,逐个问 idm(真实现是 `IdmMemberPlatformRoles`,同样走 idm 的池)。
#[async_trait]
impl MemberPlatformRoles for Pooled<InMemoryRoleRepo> {
    async fn batch(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, Vec<String>>, AppError> {
        let mut found = HashMap::new();
        for user_id in user_ids {
            found.insert(*user_id, self.roles_for_user(*user_id).await?);
        }
        Ok(found)
    }
}

/// 账号、组织、成员管理的接口(没接 search:列表也直接查 idm)挨个请求一遍,没有哪条查询要等同一个请求的另一条让出连接。
#[tokio::test]
async fn admin_requests_never_compete_with_themselves_for_an_idm_connection() {
    let users = InMemoryUserRepo::new();
    let roles = InMemoryRoleRepo::new_shared_with(&users);
    let members = InMemoryMemberRepo::new_shared_with(&users);
    let tenants = InMemoryTenantRepo::new_shared_with(&users);
    let sessions = InMemorySessionRepo::new_shared_with(&users);
    for role in RoleName::ALL {
        let fields = NewRole {
            name: role.as_str(),
            display_name: role.display_name(),
            scope: role.scope(),
        };
        roles.upsert(fields, None).await.unwrap();
    }
    let fields = NewTenant {
        slug: "default",
        name: "默认组织",
    };
    tenants
        .upsert_fixed(DEFAULT_TENANT, fields, None)
        .await
        .unwrap();
    let account = async |username| {
        let fields = NewUser {
            username,
            ..Default::default()
        };
        users.create(fields, None).await.unwrap().id
    };
    let alice = account("alice").await;
    let bob = account("bob").await;

    let pool = Arc::new(SingleConnection::new());
    let server = TestServer::start_with(|state| {
        let users = Arc::new(Pooled {
            repo: users,
            pool: pool.clone(),
        });
        let roles = Arc::new(Pooled {
            repo: roles,
            pool: pool.clone(),
        });
        let sessions = Arc::new(Pooled {
            repo: sessions,
            pool: pool.clone(),
        });
        state.user_admin = UserAdminService::new(
            users.clone(),
            roles.clone(),
            sessions.clone(),
            Arc::new(FakeHasher),
            Arc::new(StaticProfileDirectory::new()),
            None,
        );
        state.account_platform_roles =
            Arc::new(IdmAccountPlatformRoles::new(state.user_admin.clone()));
        state.tenant_admin = TenantAdminService::new(
            Arc::new(Pooled {
                repo: tenants,
                pool: pool.clone(),
            }),
            Arc::new(Pooled {
                repo: members,
                pool: pool.clone(),
            }),
            users,
            roles.clone(),
            sessions,
            MemberEnrichment {
                profiles: Arc::new(StaticMemberProfiles::new()),
                platform_roles: roles,
            },
            None,
        );
    })
    .await;
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;

    let mut competing = Vec::new();
    for (method, path, body, status) in [
        (Method::GET, "auth/roles", Value::Null, 200),
        (Method::GET, "auth/users", Value::Null, 200),
        (
            Method::POST,
            "auth/users",
            json!({ "username": "carol", "email": null, "password": "pwd123", "roles": [] }),
            201,
        ),
        (Method::GET, "auth/users/{alice}", Value::Null, 200),
        (
            Method::PUT,
            "auth/users/{alice}",
            json!({ "username": "alice", "email": "alice@example.com" }),
            200,
        ),
        (
            Method::PUT,
            "auth/users/{alice}/roles",
            json!({ "roles": [] }),
            200,
        ),
        (
            Method::POST,
            "auth/users/{alice}/password",
            json!({ "new_password": "pwd456" }),
            204,
        ),
        (
            Method::PUT,
            "users/{alice}/profile",
            json!({ "display_name": "Alice", "phone": null, "avatar_content_id": null }),
            200,
        ),
        (Method::GET, "users/{alice}/profile", Value::Null, 200),
        (Method::GET, "platform/tenants", Value::Null, 200),
        (
            Method::POST,
            "platform/tenants",
            json!({ "slug": "acme", "name": "Acme" }),
            201,
        ),
        (Method::GET, "platform/tenants/{tenant}", Value::Null, 200),
        (
            Method::PUT,
            "platform/tenants/{tenant}/members/{alice}",
            json!({ "roles": ["user"] }),
            200,
        ),
        (
            Method::GET,
            "platform/tenants/{tenant}/members",
            Value::Null,
            200,
        ),
        (
            Method::POST,
            "auth/members",
            json!({ "username": "bob", "roles": ["user"] }),
            201,
        ),
        (
            Method::PUT,
            "auth/members/{bob}/roles",
            json!({ "roles": ["admin"] }),
            200,
        ),
        (Method::GET, "auth/members", Value::Null, 200),
        (Method::DELETE, "auth/members/{bob}", Value::Null, 204),
        (
            Method::DELETE,
            "platform/tenants/{tenant}/members/{alice}",
            Value::Null,
            204,
        ),
        (
            Method::PUT,
            "platform/tenants/{tenant}",
            json!({ "name": "默认组织", "status": "suspended" }),
            200,
        ),
        (Method::DELETE, "auth/users/{alice}", Value::Null, 204),
    ] {
        let url = format!("/api/v1/admin/{path}")
            .replace("{tenant}", &DEFAULT_TENANT.to_string())
            .replace("{alice}", &alice.to_string())
            .replace("{bob}", &bob.to_string());
        let mut request = superadmin.request(method.clone(), &url);
        if !body.is_null() {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        expect(response, StatusCode::from_u16(status).unwrap()).await;
        let queries = mem::take(&mut *pool.queries.lock().unwrap());
        assert!(
            !queries.is_empty(),
            "{method} {path} 没查 idm,列在这里没有意义"
        );
        let waited = mem::take(&mut *pool.waited.lock().unwrap());
        if !waited.is_empty() {
            competing.push(format!(
                "{method} {path}: {waited:?} 等了连接,全部查询 {queries:?}"
            ));
        }
    }
    assert!(
        competing.is_empty(),
        "这些请求和自己抢 idm 连接:{competing:#?}"
    );
}
