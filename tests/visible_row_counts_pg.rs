//! 「看得见的行数」计数设施(`migrations/app/0011` 的触发器 + `infra::pg::visible_row_count`)打真 PG。
//!
//! 这里用一张临时的 `orders` 表,走的就是新模块接入的那一步:`select track_visible_rows('orders')`。钉的是设施自己的性质 ——
//! 接入时已有的行和正在写的行都不漏、写入者互不等待、计数行受租户隔离、换个 search_path 写也算数。各种写法之后总数对不对,
//! 在 `widget_repo_conformance` 里和现数一遍的结果比。
//!
//! 仅 `--features pg-conformance`(`just test-pg`)。
#![cfg(feature = "pg-conformance")]

use std::time::Duration;

use baserust::infra::pg;
use baserust::kernel::tenant_id::TenantId;
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

use crate::support;

fn fresh_tenant() -> TenantId {
    TenantId::try_new(Uuid::now_v7()).unwrap()
}

/// 建好 app schema,再加一张带基础字段的 `orders`(还没接入计数)。
async fn create_orders(pool: &PgPool) {
    support::bootstrap_app_schema(pool)
        .await
        .expect("bootstrap app schema + 跑 migrations/app");
    sqlx::query(
        "create table orders (tenant_id uuid not null, id uuid primary key default gen_random_uuid(), \
                              note text, deleted_at timestamptz)",
    )
    .execute(pool)
    .await
    .unwrap();
}

async fn track_orders(pool: &PgPool) {
    sqlx::query("select track_visible_rows('orders')")
        .execute(pool)
        .await
        .expect("接入计数");
}

async fn insert(connection: &mut PgConnection, tenant: TenantId, rows: i32) {
    sqlx::query("insert into orders (tenant_id) select $1 from generate_series(1, $2)")
        .bind(tenant.as_uuid())
        .bind(rows)
        .execute(connection)
        .await
        .unwrap();
}

/// 计数表给的数。
async fn counted(pool: &PgPool, tenant: TenantId) -> u64 {
    let mut connection = pool.acquire().await.unwrap();
    pg::visible_row_count(&mut connection, tenant, "orders")
        .await
        .unwrap()
}

/// 这个组织的计数占了几行(片)。
async fn shards(pool: &PgPool, tenant: TenantId) -> i64 {
    sqlx::query_scalar(
        "select count(*) from visible_row_counts where tenant_id = $1 and table_name = 'orders'",
    )
    .bind(tenant.as_uuid())
    .fetch_one(pool)
    .await
    .unwrap()
}

/// 接入一张已经有数据的表:原有的行算进去,软删的不算,之后的写跟着变。没接入、没数据的恒为 0。
/// 再接入一次等于重新数一遍 —— 计数被弄坏了用它修。
#[sqlx::test(migrations = false)]
async fn tracking_starts_from_the_existing_rows_and_can_be_repeated(pool: PgPool) {
    create_orders(&pool).await;
    let (busy, quiet) = (fresh_tenant(), fresh_tenant());
    insert(&mut pool.acquire().await.unwrap(), busy, 30).await;
    sqlx::query("update orders set deleted_at = now() where id in (select id from orders limit 4)")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(counted(&pool, busy).await, 0, "还没接入");

    track_orders(&pool).await;
    assert_eq!(counted(&pool, busy).await, 26);
    assert_eq!(counted(&pool, quiet).await, 0, "没有行的组织");
    insert(&mut pool.acquire().await.unwrap(), busy, 5).await;
    insert(&mut pool.acquire().await.unwrap(), quiet, 1).await;
    assert_eq!(counted(&pool, busy).await, 31);
    assert_eq!(counted(&pool, quiet).await, 1);

    sqlx::query("update visible_row_counts set row_count = row_count + 1000")
        .execute(&pool)
        .await
        .unwrap();
    track_orders(&pool).await;
    assert_eq!(counted(&pool, busy).await, 31, "重新数一遍");
    assert_eq!(shards(&pool, busy).await, 1, "旧的分片清掉了");
    insert(&mut pool.acquire().await.unwrap(), busy, 1).await;
    assert_eq!(
        counted(&pool, busy).await,
        32,
        "触发器只挂了一份,不会加两次"
    );
}

/// 迁移本身:库里已经有数据时上 0010 / 0011,已有的行都数进去;退回不动数据、不留触发器,再上一次照样对。
#[sqlx::test(migrations = false)]
async fn migration_counts_existing_rows_and_can_be_reverted(pool: PgPool) {
    const BEFORE_COUNTERS: i64 = 9;
    let migrator = sqlx::migrate!("migrations/app");
    support::bootstrap_app_schema(&pool).await.unwrap();
    migrator.undo(&pool, BEFORE_COUNTERS).await.unwrap();
    let tenants = [fresh_tenant(), fresh_tenant()];
    sqlx::query(
        "insert into widgets (tenant_id, id, name, deleted_at) \
         select t, gen_random_uuid(), 'w-' || n, case when n % 4 = 0 then now() end \
           from unnest($1::uuid[]) t, generate_series(1, 20) n",
    )
    .bind(tenants.map(|tenant| tenant.as_uuid()).as_slice())
    .execute(&pool)
    .await
    .unwrap();

    for _ in 0..2 {
        migrator.run(&pool).await.unwrap();
        for tenant in tenants {
            let mut connection = pool.acquire().await.unwrap();
            let count = pg::visible_row_count(&mut connection, tenant, "widgets")
                .await
                .unwrap();
            assert_eq!(count, 15);
        }
        migrator.undo(&pool, BEFORE_COUNTERS).await.unwrap();
        // 退回之后照常能写(没有留下指向已删函数的触发器),数据一行不少。
        sqlx::query("update widgets set name = name || '!'")
            .execute(&pool)
            .await
            .unwrap();
        let rows: i64 = sqlx::query_scalar("select count(*) from widgets")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 40);
    }
}

/// 接入和正在进行的写入撞上:先等没提交的写完再数,数的过程中挡住新的写 —— 哪边的行都不漏、不重。
#[sqlx::test(migrations = false)]
async fn tracking_does_not_miss_concurrent_writes(pool: PgPool) {
    create_orders(&pool).await;
    let tenant = fresh_tenant();
    let mut earlier = pool.begin().await.unwrap();
    insert(&mut earlier, tenant, 10).await;

    let mut migration = pool.begin().await.unwrap();
    let tracking = tokio::spawn(async move {
        sqlx::query("select track_visible_rows('orders')")
            .execute(&mut *migration)
            .await
            .unwrap();
        migration
    });
    sleep(Duration::from_millis(200)).await;
    assert!(!tracking.is_finished(), "有没提交的写入时要等着");
    earlier.commit().await.unwrap();
    let migration = tracking.await.unwrap();

    // 触发器已经挂上但迁移还没提交:这时候来的写入要等,不能趁空隙溜进去。
    let later = {
        let pool = pool.clone();
        tokio::spawn(async move { insert(&mut pool.acquire().await.unwrap(), tenant, 7).await })
    };
    sleep(Duration::from_millis(200)).await;
    assert!(!later.is_finished(), "迁移提交之前要挡住新的写入");
    migration.commit().await.unwrap();
    later.await.unwrap();
    assert_eq!(counted(&pool, tenant).await, 17);
}

/// 写入者互不等待:别人没提交时各记各的一片;都提交之后,后来的人接着用现成的片,片数不会一直涨。
#[sqlx::test(migrations = false)]
async fn writers_never_wait_for_each_other(pool: PgPool) {
    create_orders(&pool).await;
    track_orders(&pool).await;
    let tenant = fresh_tenant();
    let mut open = Vec::new();
    for _ in 0..3 {
        let mut transaction = pool.begin().await.unwrap();
        timeout(Duration::from_secs(5), insert(&mut transaction, tenant, 2))
            .await
            .expect("别人没提交,不该等 TA");
        open.push(transaction);
    }
    assert_eq!(counted(&pool, tenant).await, 0, "没提交的不算");
    // 一个提交、一个回滚:只有提交的算数。
    let last = open.pop().unwrap();
    open.pop().unwrap().commit().await.unwrap();
    open.pop().unwrap().rollback().await.unwrap();
    assert_eq!(counted(&pool, tenant).await, 2);
    last.commit().await.unwrap();
    assert_eq!(counted(&pool, tenant).await, 4);

    let mut connection = pool.acquire().await.unwrap();
    for _ in 0..50 {
        insert(&mut connection, tenant, 1).await;
    }
    drop(connection);
    assert_eq!(counted(&pool, tenant).await, 54);
    assert!(
        shards(&pool, tenant).await <= 3,
        "片数只跟同时写的人数走,不跟写了多少次走"
    );
}

/// 活着的行数没变的语句不碰计数行(改名、改备注是最常见的写,不该去争它)。
#[sqlx::test(migrations = false)]
async fn statements_that_keep_the_count_leave_the_counter_alone(pool: PgPool) {
    create_orders(&pool).await;
    track_orders(&pool).await;
    let tenant = fresh_tenant();
    insert(&mut pool.acquire().await.unwrap(), tenant, 5).await;
    // 行的版本:计数行只要被写过,xmin / ctid 就会变。
    let version =
        "select xmin::text || ctid::text from visible_row_counts where table_name = 'orders'";
    let before: Vec<String> = sqlx::query_scalar(version).fetch_all(&pool).await.unwrap();
    for sql in [
        "update orders set note = '改了备注'",
        "insert into orders (tenant_id, deleted_at) select tenant_id, now() from orders",
        "update orders set note = '改了已删的' where deleted_at is not null",
        "delete from orders where deleted_at is not null",
        "delete from orders where note = '没有这行'",
        "insert into orders (tenant_id) select tenant_id from orders where false",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
        let after: Vec<String> = sqlx::query_scalar(version).fetch_all(&pool).await.unwrap();
        assert_eq!(after, before, "{sql}");
    }
    assert_eq!(counted(&pool, tenant).await, 5);
}

/// 计数行和数据一样按租户隔离:运行时账号看不到、也改不了别的组织的;不设租户什么都看不到。
#[sqlx::test(migrations = false)]
async fn counters_are_tenant_isolated(pool: PgPool) {
    create_orders(&pool).await;
    track_orders(&pool).await;
    let (mine, theirs) = (fresh_tenant(), fresh_tenant());
    insert(&mut pool.acquire().await.unwrap(), mine, 3).await;
    insert(&mut pool.acquire().await.unwrap(), theirs, 8).await;
    let runtime_pool = support::runtime_pool(&pool)
        .await
        .expect("运行时账号连临时库");

    assert_eq!(counted(&runtime_pool, mine).await, 0, "不设租户看不到");
    let mut transaction = pg::tenant_transaction(&runtime_pool, mine).await.unwrap();
    for (tenant, expected) in [(mine, 3), (theirs, 0)] {
        let seen = pg::visible_row_count(&mut transaction, tenant, "orders")
            .await
            .unwrap();
        assert_eq!(seen, expected);
    }
    let touched = sqlx::query("update visible_row_counts set row_count = 0 where tenant_id = $1")
        .bind(theirs.as_uuid())
        .execute(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(touched.rows_affected(), 0, "改不到别的组织的计数");
    let error = sqlx::query(
        "insert into visible_row_counts (tenant_id, table_name, row_count) values ($1, 'orders', 1)",
    )
    .bind(theirs.as_uuid())
    .execute(&mut *transaction)
    .await
    .expect_err("写不进别的组织的计数");
    let code = error.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("42501"), "{error}");
    drop(transaction);
    runtime_pool.close().await;
}

/// 换个 search_path 写也算数:超级用户、别的 schema 的账号手工修数据时,search_path 里没有 app。
#[sqlx::test(migrations = false)]
async fn writes_under_another_search_path_are_counted(pool: PgPool) {
    create_orders(&pool).await;
    track_orders(&pool).await;
    let tenant = fresh_tenant();
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("set search_path to pg_catalog")
        .execute(&mut *connection)
        .await
        .unwrap();
    for sql in [
        "insert into app.orders (tenant_id) select '{tenant}' from generate_series(1, 6)",
        "update app.orders set deleted_at = now() where id in (select id from app.orders limit 2)",
        "delete from app.orders where id in (select id from app.orders where deleted_at is null limit 1)",
    ] {
        let sql = sql.replace("{tenant}", &tenant.to_string());
        sqlx::query(AssertSqlSafe(sql))
            .execute(&mut *connection)
            .await
            .unwrap();
    }
    connection.close().await.unwrap(); // 会话级的 search_path 不还回池里
    assert_eq!(counted(&pool, tenant).await, 3);
}
