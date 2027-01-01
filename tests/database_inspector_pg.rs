//! 监控页查数据库状况的语句,在真的 Postgres 上跑:等锁的看得见、说得出被谁挡住;没开语句统计时不报错。
//!
//! 语句统计要数据库启动时加载 `pg_stat_statements`,compose 里的 pg 都带;`statements_are_ranked` 用 ops 账号连它自己的库。

#![cfg(feature = "pg-conformance")]

use std::env;
use std::time::Duration;

use baserust::infra::monitor::database_report::DatabaseInspector;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use tokio::time as tokio_time;

#[sqlx::test(migrations = false)]
async fn a_blocked_statement_is_reported_with_its_blocker(database: PgPool) {
    database
        .execute(
            "create schema app; create table app.item (id int primary key, name text); insert into app.item values (1, 'a')",
        )
        .await
        .unwrap();
    let inspector = DatabaseInspector::new(database.clone());
    let quiet = inspector.inspect().await.unwrap();
    assert_eq!(quiet.lock_waiters, 0);
    assert_eq!(quiet.waiting, []);
    assert!(quiet.statements.is_none(), "临时库里没装扩展");
    assert!(quiet.size_bytes > 0 && quiet.max_connections >= quiet.connections);
    assert!(
        quiet
            .largest_tables
            .iter()
            .any(|table| table.name == "app.item" && table.rows.is_none()),
        "没统计过的行数是空,不是 -1:{quiet:?}"
    );

    let options = database.connect_options();
    let mut holder = PgConnection::connect_with(&options).await.unwrap();
    holder
        .execute("begin; update app.item set name = 'holder' where id = 1")
        .await
        .unwrap();
    let mut blocked = PgConnection::connect_with(&options).await.unwrap();
    let waiting = tokio::spawn(async move {
        sqlx::query("update app.item set name = $1 where id = 1")
            .bind("secret")
            .execute(&mut blocked)
            .await
            .unwrap();
    });

    let mut busy = inspector.inspect().await.unwrap();
    for _ in 0..50 {
        if busy.lock_waiters > 0 {
            break;
        }
        tokio_time::sleep(Duration::from_millis(100)).await;
        busy = inspector.inspect().await.unwrap();
    }
    assert_eq!(busy.lock_waiters, 1);
    let wait = &busy.waiting[0];
    assert_eq!(
        wait.query, "update app.item set name = $1 where id = 1",
        "只有语句的样子,没有参数的值"
    );
    assert!(
        wait.blocked_by
            .as_deref()
            .is_some_and(|query| query.contains("'holder'")),
        "{wait:?}"
    );
    assert!(wait.blocker_transaction_seconds.is_some());
    assert!(busy.longest_transaction_seconds.is_some());
    holder.execute("rollback").await.unwrap();
    waiting.await.unwrap();
}

/// 整张表被锁住(正是要看监控的时候):照样很快给出结果,表的大小沿用上次的。
#[sqlx::test(migrations = false)]
async fn a_locked_table_does_not_hold_up_the_report(database: PgPool) {
    database
        .execute("create schema app; create table app.item (id int primary key)")
        .await
        .unwrap();
    let inspector =
        DatabaseInspector::new_with_details_every(database.clone(), time::Duration::ZERO);
    let before = inspector.inspect().await.unwrap().largest_tables;
    assert!(before.iter().any(|table| table.name == "app.item"));
    let mut holder = PgConnection::connect_with(&database.connect_options())
        .await
        .unwrap();
    holder
        .execute("begin; lock table app.item in access exclusive mode")
        .await
        .unwrap();

    let report = tokio_time::timeout(Duration::from_secs(5), inspector.inspect())
        .await
        .expect("不能跟着等锁")
        .unwrap();
    assert_eq!(report.largest_tables, before);
}

/// ops 账号:看得到别的账号的会话;语句按耗时排,占比加起来不超过 1。
#[tokio::test]
async fn statements_are_ranked() {
    let url = env::var("OPS_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://ops:pwd@localhost:5821/baserust?sslmode=disable".into());
    let pool = PgPool::connect(&url).await.unwrap();
    let inspector = DatabaseInspector::new_with_details_every(pool.clone(), time::Duration::ZERO);
    let first = inspector.inspect().await.unwrap();
    assert!(
        first.sees_all_sessions,
        "先 just db-ensure-roles(给 ops 授 pg_read_all_stats)"
    );
    let baseline = first.statements.expect("pg 没加载 pg_stat_statements");
    assert_eq!(baseline.statements, [], "第一次只当起点");
    for _ in 0..3 {
        sqlx::query("select pg_sleep($1), 'inspector-test'")
            .bind(0.05)
            .execute(&pool)
            .await
            .unwrap();
    }
    let report = inspector.inspect().await.unwrap().statements.unwrap();
    let slow = report
        .statements
        .iter()
        .find(|statement| statement.query.starts_with("select pg_sleep($1)"))
        .expect("刚跑过的慢语句要在榜上");
    assert!(slow.calls >= 3 && slow.mean_ms >= 50.0, "{slow:?}");
    let shares: Vec<f64> = report.statements.iter().map(|one| one.share).collect();
    assert!(shares.is_sorted_by(|a, b| a >= b), "{shares:?}");
    assert!(shares.iter().sum::<f64>() + report.monitoring.share <= 1.0001);
    // 监控自己的(刚才那几次检查)合在一起,不和别的语句抢位置。
    assert!(report.monitoring.calls > 0 && report.monitoring.share > 0.0);
    assert!(
        report
            .statements
            .iter()
            .all(|one| !one.query.contains("pg_stat_")),
        "{report:?}"
    );
}
