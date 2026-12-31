//! `search::rebuild`(全量回填)的契约一致性:同一份账号 / 组织 / 成员 / 资料,回填进内存仓储和 PG 仓储,两张表都要和
//! **直接从源头算出来的每一行**相等 —— 不拿一个实现去对另一个实现,回填内部怎么分批、怎么写都不影响标准答案。
//!
//! 覆盖页边界(空 / 不满一页 / 刚好一页 / 一页多一条 / 刚好两页)、多组织、没有成员的组织、已删账号、引号 / 逗号 / 反斜杠 /
//! 非 ASCII、空角色和多角色、已有的旧行(水位更高也照样覆写)、快照之外的旧行(不动)。
//!
//! 内存入口默认就跑;PG 入口要 `--features pg-conformance`(`just test-pg`):写走 system 账号(同 `rebuild_search`),
//! 读走运行时账号(同请求路径)。

use std::slice;
use std::sync::Arc;

use baserust::app::adapters::ProfileDisplayNames;
use baserust::features::profile::{InMemoryProfileRepo, ProfileFields, ProfileRepo};
use baserust::features::search::rebuild::PAGE_LIMIT;
use baserust::features::search::{
    AccountIndexRow, AdminUserIndexRow, IdmSources, InMemorySearchIndexRepo, RebuildCounts,
    SearchIndexRepo, Watermarks, rebuild,
};
use baserust::kernel::tenant_id::TenantId;
use idm::{
    InMemoryMemberRepo, InMemoryRoleRepo, InMemoryTenantRepo, InMemoryUserRepo, MemberKey,
    MemberRepo, MemberStatus, NewRole, NewTenant, NewUser, RoleRepo, RoleScope, TenantRepo,
    UserRepo,
};
use time::OffsetDateTime;
use uuid::Uuid;

const WATERMARKS: Watermarks = Watermarks { idm: 100, app: 200 };

/// 一份源数据,和它应当回填出来的每一行。
struct Scenario {
    users: InMemoryUserRepo,
    tenants: InMemoryTenantRepo,
    members: InMemoryMemberRepo,
    profiles: Arc<InMemoryProfileRepo>,
    accounts: Vec<AccountIndexRow>,
    memberships: Vec<AdminUserIndexRow>,
    /// 源里已删的账号(还挂着成员关系):不回填,索引里原有的旧行不动。
    gone: Uuid,
}

/// PG 的 `timestamptz` 只到微秒:内存里的时刻截到微秒再比。
fn to_micros(moment: OffsetDateTime) -> OffsetDateTime {
    moment
        .replace_nanosecond(moment.microsecond() * 1000)
        .expect("微秒数恒合法")
}

async fn role(roles: &InMemoryRoleRepo, name: &str, scope: RoleScope) -> Uuid {
    let role = NewRole {
        name,
        display_name: name,
        scope,
    };
    roles.upsert(role, None).await.unwrap()
}

impl Scenario {
    /// `accounts` 个存活账号;每个组织收前 `member_counts[n]` 个账号当成员。
    async fn new(accounts: usize, member_counts: &[usize]) -> Self {
        let users = InMemoryUserRepo::new();
        let roles = InMemoryRoleRepo::new_shared_with(&users);
        let tenants = InMemoryTenantRepo::new_shared_with(&users);
        let members = InMemoryMemberRepo::new_shared_with(&users);
        let profiles = Arc::new(InMemoryProfileRepo::new());
        let platform_roles = [
            role(&roles, "platform,\"odd\"", RoleScope::Platform).await,
            role(&roles, "platform_admin", RoleScope::Platform).await,
        ];
        let tenant_roles = [
            role(&roles, "back\\slash {x}", RoleScope::Tenant).await,
            role(&roles, "管理员", RoleScope::Tenant).await,
        ];

        let mut ids = Vec::with_capacity(accounts);
        for nth in 0..accounts {
            let username = format!("re'build \"{nth}\" {{,}} \\ ☃");
            let email = format!("mail{nth}@example.com");
            let user = NewUser {
                username: &username,
                email: (nth % 3 != 0).then_some(email.as_str()),
                password_hash: "hash",
                quick_signup: false,
            };
            let id = users.create(user, None).await.unwrap().id;
            if nth % 10 == 0 {
                let granted = &platform_roles[..=nth / 10 % 2];
                roles.set_roles(id, granted, None).await.unwrap();
            }
            if nth % 4 == 0 {
                // 改过的账号:更新时间晚于建号时间
                let renamed = format!("{username} v2");
                users.update(id, &renamed, None, None).await.unwrap();
            }
            if nth % 7 != 0 {
                let fields = ProfileFields {
                    display_name: (nth % 5 != 0).then(|| format!("显示名, '{nth}'")),
                    ..Default::default()
                };
                profiles.upsert(id, fields, None).await.unwrap();
            }
            ids.push(id);
        }
        let gone = NewUser {
            username: "gone",
            password_hash: "hash",
            ..Default::default()
        };
        let gone = users.create(gone, None).await.unwrap().id;

        let mut expected_members = Vec::new();
        for (nth_tenant, count) in member_counts.iter().enumerate() {
            let slug = format!("t{nth_tenant}");
            let tenant = NewTenant {
                slug: &slug,
                name: "T",
            };
            let tenant_id = tenants.create(tenant, None).await.unwrap().id;
            let gone_member = MemberKey {
                tenant_id,
                user_id: gone,
            };
            members.add(gone_member, &[], None).await.unwrap();
            for (nth, user_id) in ids.iter().take(*count).enumerate() {
                let member = MemberKey {
                    tenant_id,
                    user_id: *user_id,
                };
                members
                    .add(member, &tenant_roles[..nth % 3], None)
                    .await
                    .unwrap();
                if nth % 6 == 0 {
                    members
                        .set_status(member, MemberStatus::Inactive, None)
                        .await
                        .unwrap();
                }
                expected_members.push(member);
            }
        }
        users.soft_delete(gone, None).await.unwrap();

        // 标准答案:逐个账号 / 逐个成员关系从源头点查出来。
        let mut scenario = Self {
            users,
            tenants,
            members,
            profiles,
            accounts: Vec::new(),
            memberships: Vec::new(),
            gone,
        };
        for id in &ids {
            let mut platform_roles = roles.roles_for_user(*id).await.unwrap();
            platform_roles.sort();
            let account = scenario.expected_account(*id, platform_roles).await;
            scenario.accounts.push(account);
        }
        for member in expected_members {
            let row = scenario.expected_member(member).await;
            scenario.memberships.push(row);
        }
        scenario
    }

    async fn display_name(&self, user_id: Uuid) -> Option<String> {
        self.profiles
            .get(user_id)
            .await
            .unwrap()
            .and_then(|profile| profile.display_name)
    }

    async fn expected_account(&self, user_id: Uuid, roles: Vec<String>) -> AccountIndexRow {
        let user = self.users.find_by_id(user_id).await.unwrap();
        AccountIndexRow {
            user_id,
            username: Some(user.username),
            email: user.email,
            email_verified: user.email_verified,
            display_name: self.display_name(user_id).await,
            roles,
            created_at: Some(user.created_at),
            account_updated_at: Some(user.updated_at),
            deleted: false,
            idm_sequence: Some(WATERMARKS.idm),
            profile_sequence: Some(WATERMARKS.app),
        }
    }

    async fn expected_member(&self, member: MemberKey) -> AdminUserIndexRow {
        let user = self.users.find_by_id(member.user_id).await.unwrap();
        let membership = self.members.get(member).await.unwrap().expect("成员关系");
        AdminUserIndexRow {
            username: Some(user.username),
            email: user.email,
            email_verified: user.email_verified,
            display_name: self.display_name(member.user_id).await,
            created_at: Some(user.created_at),
            deleted: false,
            idm_sequence: Some(WATERMARKS.idm),
            profile_sequence: Some(WATERMARKS.app),
            roles: membership.roles,
            status: Some(membership.status.as_str().to_owned()),
            added_at: Some(membership.added_at),
            removed: false,
            member_sequence: Some(WATERMARKS.idm),
            ..AdminUserIndexRow::new(TenantId::try_new(member.tenant_id).unwrap(), member.user_id)
        }
    }
}

/// 索引里原有的一行旧数据:每一列都不对,水位还比回填的高。
fn stale_account(user_id: Uuid) -> AccountIndexRow {
    let long_ago = OffsetDateTime::UNIX_EPOCH;
    AccountIndexRow {
        user_id,
        username: Some("stale".to_owned()),
        email: Some("stale@example.com".to_owned()),
        email_verified: true,
        display_name: Some("Stale".to_owned()),
        roles: vec!["stale".to_owned()],
        created_at: Some(long_ago),
        account_updated_at: Some(long_ago),
        deleted: true,
        idm_sequence: Some(1_000_000),
        profile_sequence: Some(1_000_000),
    }
}

fn stale_member(tenant: TenantId, user_id: Uuid) -> AdminUserIndexRow {
    let long_ago = OffsetDateTime::UNIX_EPOCH;
    AdminUserIndexRow {
        username: Some("stale".to_owned()),
        email: Some("stale@example.com".to_owned()),
        email_verified: true,
        display_name: Some("Stale".to_owned()),
        created_at: Some(long_ago),
        deleted: true,
        idm_sequence: Some(1_000_000),
        profile_sequence: Some(1_000_000),
        roles: vec!["stale".to_owned()],
        status: Some("inactive".to_owned()),
        added_at: Some(long_ago),
        removed: true,
        member_sequence: Some(1_000_000),
        ..AdminUserIndexRow::new(tenant, user_id)
    }
}

/// 契约唯一真相源:`index` 写、`reader` 读。
async fn rebuild_contract(index: &dyn SearchIndexRepo, reader: &dyn SearchIndexRepo) {
    let page = PAGE_LIMIT as usize;
    let scenarios: [(usize, &[usize]); 5] = [
        (0, &[]),
        (3, &[2, 0, 3]),
        (page, &[page]),
        (page + 1, &[page + 1, 1]),
        (page * 2, &[page * 2]),
    ];
    for (accounts, member_counts) in scenarios {
        let scenario = Scenario::new(accounts, member_counts).await;
        // 原有的旧行:第一个账号和它的成员行(要被覆写)、已删账号的(不动)。
        let gone = stale_account(scenario.gone);
        index.rebuild_account(gone.clone()).await.unwrap();
        if let (Some(account), Some(member)) =
            (scenario.accounts.first(), scenario.memberships.first())
        {
            index
                .rebuild_account(stale_account(account.user_id))
                .await
                .unwrap();
            index
                .rebuild_member(stale_member(member.tenant_id, member.user_id))
                .await
                .unwrap();
            index
                .rebuild_member(stale_member(member.tenant_id, scenario.gone))
                .await
                .unwrap();
        }

        // 跑两遍:重跑的结果一样。
        for round in 1..=2 {
            let counts = rebuild(
                IdmSources {
                    users: &scenario.users,
                    tenants: &scenario.tenants,
                    members: &scenario.members,
                },
                &ProfileDisplayNames::new(scenario.profiles.clone()),
                index,
                WATERMARKS,
            )
            .await
            .unwrap();
            assert_eq!(
                counts,
                RebuildCounts {
                    accounts,
                    members: member_counts.iter().sum(),
                },
                "{accounts} 个账号,第 {round} 遍"
            );
            for expected in &scenario.accounts {
                let mut actual = reader.get_account(expected.user_id).await.unwrap();
                let mut expected = expected.clone();
                for row in actual.iter_mut().chain(slice::from_mut(&mut expected)) {
                    row.created_at = row.created_at.map(to_micros);
                    row.account_updated_at = row.account_updated_at.map(to_micros);
                }
                assert_eq!(actual, Some(expected), "{accounts} 个账号,第 {round} 遍");
            }
            for expected in &scenario.memberships {
                let mut actual = reader
                    .get_member(expected.tenant_id, expected.user_id)
                    .await
                    .unwrap();
                let mut expected = expected.clone();
                for row in actual.iter_mut().chain(slice::from_mut(&mut expected)) {
                    row.created_at = row.created_at.map(to_micros);
                    row.added_at = row.added_at.map(to_micros);
                }
                assert_eq!(actual, Some(expected), "{accounts} 个账号,第 {round} 遍");
            }
        }
        assert_eq!(
            reader.get_account(scenario.gone).await.unwrap(),
            Some(gone),
            "快照之外的旧行不动"
        );
        if let Some(member) = scenario.memberships.first() {
            assert_eq!(
                reader
                    .get_member(member.tenant_id, scenario.gone)
                    .await
                    .unwrap(),
                Some(stale_member(member.tenant_id, scenario.gone)),
                "已删账号的成员关系不回填,旧行不动"
            );
        }
    }
}

#[tokio::test]
async fn memory_satisfies_rebuild_contract() {
    let repo = InMemorySearchIndexRepo::new();
    rebuild_contract(&repo, &repo).await;
}

#[cfg(feature = "pg-conformance")]
mod pg {
    use super::{rebuild_contract, stale_account, stale_member};
    use crate::index_events::{Random, World};
    use baserust::features::search::{
        AccountIndexRow, AdminUserIndexRow, PgSearchIndexRepo, SearchIndexRepo,
    };
    use sqlx::PgPool;
    use std::env;
    use std::time::Duration;
    use tokio::time;
    use uuid::Uuid;

    async fn connect(variable: &str, user: &str) -> PgPool {
        let url = env::var(variable).unwrap_or_else(|_| {
            format!("postgres://{user}:pwd@localhost:5821/baserust?sslmode=disable")
        });
        PgPool::connect(&url)
            .await
            .unwrap_or_else(|error| panic!("连 {user} 失败(先 `just db-ensure-roles`): {error}"))
    }

    /// 投影器的一批和回填的一页同时写同一批账号:轮流来,谁都不会因为互相等锁而被放弃。
    #[tokio::test(flavor = "multi_thread")]
    async fn pg_batches_and_rebuild_take_turns() {
        const ROUNDS: i64 = 30;
        let system = connect("SEARCH_SYSTEM_DATABASE_URL", "search_system").await;
        let world = World::new(50, 2);
        let accounts: Vec<AccountIndexRow> =
            world.users.iter().copied().map(stale_account).collect();
        let members: Vec<AdminUserIndexRow> = world
            .tenants
            .iter()
            .flat_map(|tenant| world.users.iter().map(|user| stale_member(*tenant, *user)))
            .collect();
        let mut events = world.random_events(&mut Random::new(11), 128);
        let projector = PgSearchIndexRepo::new(system.clone());
        let project = async {
            for _ in 0..ROUNDS {
                // 编号一轮比一轮大,盖过回填写的水位:每一轮都真的要改这些行
                for event in &mut events {
                    event.sequence += 10_000_000;
                }
                projector.apply_batch(&events).await.expect("投影器的一批");
            }
        };
        let repo = PgSearchIndexRepo::new(system.clone());
        let rebuild = async {
            for _ in 0..ROUNDS {
                repo.rebuild_accounts(&accounts).await.expect("回填账号");
                repo.rebuild_members(&members).await.expect("回填成员");
            }
        };
        tokio::join!(project, rebuild);
    }

    /// 不排队的写入(没有积压时一条一条写的投影器、升级期间旧版本的投影器)可能和回填的一页互相等。PG 约 1 秒后挑一个报
    /// 40P01;被挑中的是回填时它自己重来,不能让整个回填失败(部署脚本在等它)。
    #[tokio::test]
    async fn pg_rebuild_survives_a_deadlock() {
        let system = connect("SEARCH_SYSTEM_DATABASE_URL", "search_system").await;
        let mut ids = [Uuid::now_v7(), Uuid::now_v7()];
        ids.sort();
        let [first, last] = ids;
        let rows = ids.map(stale_account);
        let repo = PgSearchIndexRepo::new(system.clone());
        repo.rebuild_accounts(&rows).await.unwrap();

        const LOCK_ROW: &str = "update account_index set username = 'projected' where user_id = $1";
        let mut projector = system.begin().await.unwrap();
        sqlx::query(LOCK_ROW)
            .bind(last)
            .execute(&mut *projector)
            .await
            .unwrap();
        let rebuilt = rows.clone();
        let rebuild = tokio::spawn(async move { repo.rebuild_accounts(&rebuilt).await });
        // 等回填锁住第一行、停在最后一行上,再去锁第一行:互相等。回填先等的,先到 1 秒、先发现,被放弃的就是它。
        time::sleep(Duration::from_millis(400)).await;
        sqlx::query(LOCK_ROW)
            .bind(first)
            .execute(&mut *projector)
            .await
            .expect("被放弃的应是等得更久的回填");
        projector.commit().await.unwrap();

        rebuild.await.unwrap().expect("回填应自己重来");
        let reader = PgSearchIndexRepo::new(system);
        for row in rows {
            assert_eq!(
                reader.get_account(row.user_id).await.unwrap(),
                Some(row),
                "回填的值落了库"
            );
        }
    }

    #[tokio::test]
    async fn pg_satisfies_rebuild_contract() {
        let owner = connect("SEARCH_OWNER_DATABASE_URL", "search_owner").await;
        sqlx::migrate!("migrations/search")
            .run(&owner)
            .await
            .expect("跑 migrations/search 失败(幂等,应可重复跑)");
        owner.close().await;
        let system = connect("SEARCH_SYSTEM_DATABASE_URL", "search_system").await;
        let runtime = connect("SEARCH_DATABASE_URL", "search").await;
        rebuild_contract(
            &PgSearchIndexRepo::new(system),
            &PgSearchIndexRepo::new(runtime),
        )
        .await;
    }
}
