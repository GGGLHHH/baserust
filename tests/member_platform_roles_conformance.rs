//! 「一批账号各自持有的平台角色」([`MemberPlatformRoles`])的契约:同一份断言,内存版 idm 直接跑,PG 版 idm 在
//! `--features pg-conformance` 时再跑一遍。适配器换成 idm 自己的批量方法之后,这里不用改。

use std::collections::HashMap;
use std::sync::Arc;

use baserust::app::adapters::IdmMemberPlatformRoles;
use baserust::features::tenants::MemberPlatformRoles;
use idm::{
    InMemoryRoleRepo, InMemoryUserRepo, NewRole, NewUser, RoleGrant, RoleRepo, RoleScope, UserRepo,
};
use uuid::Uuid;

#[cfg(feature = "pg-conformance")]
use crate::support::IdmSchema;

async fn role(roles: &dyn RoleRepo, name: &str, scope: RoleScope) -> Uuid {
    let fields = NewRole {
        name,
        display_name: name,
        scope,
    };
    roles.upsert(fields, None).await.unwrap()
}

async fn account(users: &dyn UserRepo, username: &str, role_ids: &[Uuid]) -> Uuid {
    let fields = NewUser {
        username,
        email: None,
        password_hash: "hash",
        quick_signup: false,
    };
    users
        .create_with_roles(fields, role_ids, None)
        .await
        .unwrap()
        .id
}

/// 角色名按名排好再比(端口不承诺顺序)。
async fn batch(port: &dyn MemberPlatformRoles, ids: &[Uuid]) -> HashMap<Uuid, Vec<String>> {
    let mut found = port.batch(ids).await.unwrap();
    for names in found.values_mut() {
        names.sort();
    }
    found
}

async fn contract(users: Arc<dyn UserRepo>, roles: Arc<dyn RoleRepo>) {
    let port = IdmMemberPlatformRoles::new(users.clone(), roles.clone());
    let (users, roles) = (users.as_ref(), roles.as_ref());

    // 角色目录里一个平台角色都没有:谁都不持有(不是「不筛」)
    let tenant_role = role(roles, "user", RoleScope::Tenant).await;
    let alice = account(users, "alice", &[]).await;
    let grant = RoleGrant {
        user_id: alice,
        role_id: tenant_role,
    };
    roles.grant(grant, None).await.unwrap();
    assert_eq!(batch(&port, &[alice]).await, HashMap::new());

    let superadmin = role(roles, "superadmin", RoleScope::Platform).await;
    let platform_admin = role(roles, "platform_admin", RoleScope::Platform).await;
    // 代码闭集之外的角色名
    let editor = role(roles, "editor", RoleScope::Platform).await;
    let bob = account(users, "bob", &[superadmin]).await;
    let carol = account(users, "carol", &[platform_admin, editor]).await;
    let dave = account(users, "dave", &[tenant_role, platform_admin]).await;
    let erin = account(users, "erin", &[superadmin]).await;
    users.soft_delete(erin, None).await.unwrap();
    let frank = account(users, "frank", &[superadmin]).await;

    // 没要谁:空。要了的里面:不持有的(alice)、已删的(erin)、不存在的都不在;没要的持有者(frank)不混进来;
    // 组织角色不算,闭集外的名字原样给
    assert_eq!(batch(&port, &[]).await, HashMap::new());
    let names = |names: &[&str]| -> Vec<String> { names.iter().map(|n| n.to_string()).collect() };
    let everyone = [alice, bob, carol, dave, erin, Uuid::now_v7()];
    let expected = HashMap::from([
        (bob, names(&["superadmin"])),
        (carol, names(&["editor", "platform_admin"])),
        (dave, names(&["platform_admin"])),
    ]);
    assert_eq!(batch(&port, &everyone).await, expected);
    assert_eq!(batch(&port, &[alice, erin]).await, HashMap::new());
    assert_eq!(
        batch(&port, &[frank, frank]).await,
        HashMap::from([(frank, names(&["superadmin"]))]),
        "重复的 id 只算一个"
    );

    // 现读:刚授出 / 刚撤掉立刻看得见
    roles.set_roles(alice, &[editor], None).await.unwrap();
    roles.set_roles(bob, &[], None).await.unwrap();
    assert_eq!(
        batch(&port, &[alice, bob]).await,
        HashMap::from([(alice, names(&["editor"]))])
    );

    // 持有者很多:凑到刚好 200 个(实现一次取的条数),再多一个 —— 最早的、最后的都找得到
    let mut holders = vec![alice, carol, dave, frank];
    while holders.len() < 200 {
        let username = format!("holder-{}", holders.len());
        holders.push(account(users, &username, &[platform_admin]).await);
    }
    for _ in 0..2 {
        let found = batch(&port, &holders).await;
        assert_eq!(found.len(), holders.len());
        assert!(found.contains_key(holders.last().unwrap()));
        let username = format!("holder-{}", holders.len());
        holders.push(account(users, &username, &[platform_admin]).await);
    }
}

#[tokio::test]
async fn memory_idm_satisfies_the_contract() {
    let users = InMemoryUserRepo::new();
    let roles = InMemoryRoleRepo::new_shared_with(&users);
    contract(Arc::new(users), Arc::new(roles)).await;
}

/// 真 PG:在 idm 库里建一个自己的 schema 跑(见 [`IdmSchema`])。
#[cfg(feature = "pg-conformance")]
#[tokio::test]
async fn pg_idm_satisfies_the_contract() {
    let schema = IdmSchema::create("member_platform_roles_test").await;
    contract(
        Arc::new(idm::PgUserRepo::new(schema.pool.clone())),
        Arc::new(idm::PgRoleRepo::new(schema.pool.clone())),
    )
    .await;
    schema.drop().await;
}
