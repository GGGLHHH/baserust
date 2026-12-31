//! conformance 测试的 PG 侧辅助:在 #[sqlx::test] 给的干净临时库里复刻 prod 的建库。
//! (放 tests/support/ 子目录 → 不是独立 test target,由各 conformance `#[path]` 引入。)
//! idm 的 conformance + bootstrap 已随 idm 抽成独立库迁出(在 rust-idm 仓库的 `tests/`),此处是 app 侧的,外加一个给 idm 表
//! 用的临时 schema([`IdmSchema`])。
//!
//! 账号拆分(spec §4.4)之后的形状:`#[sqlx::test]` 用 `DATABASE_URL` = **app_owner** 建临时库、跑迁移
//! ([`bootstrap_app_schema`]);仓储用**运行时账号**(`APP_DB_USER`,非 owner、NOBYPASSRLS、只有 DML)
//! 连同一个临时库([`runtime_pool`])—— 和生产一样,RLS 对它真的生效。

use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Executor, PgPool};
use std::env;
use std::time::Duration;
use tokio::time::sleep;
use uuid::Uuid;

/// 编译期内嵌 migrations/app(相对 CARGO_MANIFEST_DIR)。唯一迁移真源,不复制 SQL。
static APP_MIGRATOR: Migrator = sqlx::migrate!("migrations/app");

/// 把 sqlx::test 的空临时库还原成 prod 形态:建 app schema + 跑 migrations/app(以 owner 账号)。
/// 无 schema 前缀的 SQL 靠连接 role 的 search_path=app 落位(10-tenancy-roles.sh `alter role app_owner set search_path`)。
pub async fn bootstrap_app_schema(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::query("create schema if not exists app")
        .execute(pool)
        .await?;
    APP_MIGRATOR.run(pool).await?;
    Ok(())
}

fn env_or(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

/// 给运行时账号授临时库里 app schema 的 USAGE + 全部表 DML + 序列,再以它连同一个临时库。
///
/// 生产库靠 `ALTER DEFAULT PRIVILEGES` 自动授权,但默认权限是**按库**存的,临时库里没有 ——
/// 所以迁移之后照 10-tenancy-roles.sh 第 4 步显式授一遍。账号是集群级的(运行时账号由建库脚本建好)。
/// 用完 `close().await`,免得 sqlx 删临时库时还有连接挂着。
pub async fn runtime_pool(owner: &PgPool) -> anyhow::Result<PgPool> {
    let user = env_or("APP_DB_USER", "app");
    let password = env_or("APP_DB_PASSWORD", "pwd");
    let quoted_user = format!("\"{}\"", user.replace('"', "\"\""));
    owner
        .execute(AssertSqlSafe(format!(
            "grant usage on schema app to {quoted_user};
             grant select, insert, update, delete on all tables in schema app to {quoted_user};
             grant usage, select on all sequences in schema app to {quoted_user};"
        )))
        .await?;
    let options = owner
        .connect_options()
        .as_ref()
        .clone()
        .username(&user)
        .password(&password);
    let runtime_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await?;
    // 防呆:连上的必须是非 owner、不能绕过 RLS 的账号,否则这套 conformance 测的不是生产形状。
    let (is_owner, bypass): (bool, bool) = sqlx::query_as(
        "select exists (select 1 from pg_class c join pg_namespace n on n.oid = c.relnamespace
                         where n.nspname = 'app' and c.relowner = (select oid from pg_roles where rolname = current_user)),
                (select rolbypassrls or rolsuper from pg_roles where rolname = current_user)",
    )
    .fetch_one(&runtime_pool)
    .await?;
    anyhow::ensure!(
        !is_owner && !bypass,
        "运行时账号 {user} 不该拥有表 / 绕过 RLS(owner={is_owner} bypass={bypass})"
    );
    Ok(runtime_pool)
}

/// 测试库里一个跑过 idm 迁移的临时 schema,连接池的 search_path 指着它。给要真 PG 的 idm、又会动到全表的测试用:
/// 各建各的,和共享的 idm schema 互不影响。用完调 [`Self::drop`] 整个删掉。
pub struct IdmSchema {
    name: String,
    pub pool: PgPool,
}

impl IdmSchema {
    /// 用 idm 账号(`IDM_DATABASE_URL`)建,schema 名是 `prefix` 加随机后缀。
    pub async fn create(prefix: &str) -> Self {
        let url = env_or(
            "IDM_DATABASE_URL",
            "postgres://idm:pwd@localhost:5821/baserust?sslmode=disable",
        );
        let name = format!("{prefix}_{}", Uuid::now_v7().simple());
        let options: PgConnectOptions = url.parse().expect("IDM_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options.options([("search_path", name.as_str())]))
            .await
            .expect("连 idm 账号(先 just up + just migrate)");
        sqlx::query(AssertSqlSafe(format!("create schema {name}")))
            .execute(&pool)
            .await
            .expect("建测试 schema(要 just pg-test-grant 授的 CREATE)");
        sqlx::migrate!("migrations/idm")
            .run(&pool)
            .await
            .expect("在测试 schema 里跑 idm 迁移");
        Self { name, pool }
    }

    pub async fn drop(self) {
        sqlx::query(AssertSqlSafe(format!("drop schema {} cascade", self.name)))
            .execute(&self.pool)
            .await
            .expect("删测试 schema");
        self.pool.close().await;
    }
}

/// 临时库里建一个 schema、跑它的迁移,返回以 owner 身份、search_path 落在这个 schema 的池。
pub async fn migrated_schema(database: &PgPool, schema: &str, migrations: &Migrator) -> PgPool {
    database
        .execute(AssertSqlSafe(format!("create schema {schema}")))
        .await
        .unwrap();
    let options = database
        .connect_options()
        .as_ref()
        .clone()
        .options([("search_path", schema)]);
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    migrations.run(&owner).await.unwrap();
    owner
}

/// 收集统计、标好「整页可见」(只在索引里走的前提)。别的测试同时在建库、自动 vacuum 也在跑时,一遍不一定标得全,标全为止。
pub async fn vacuum(owner: &PgPool, table: &str) {
    for _ in 0..50 {
        owner
            .execute(AssertSqlSafe(format!("vacuum analyze {table}")))
            .await
            .unwrap();
        let ready: bool = sqlx::query_scalar(
            "select relallvisible >= relpages from pg_class where oid = $1::regclass",
        )
        .bind(table)
        .fetch_one(owner)
        .await
        .unwrap();
        if ready {
            return;
        }
        sleep(Duration::from_millis(200)).await;
    }
    panic!("{table} 一直有页没标成整页可见");
}
