//! 计数表、汇总表「重新算一遍」的函数(`migrations/search/0009`、`0010`,`migrations/ops/0013`、`0014`)打真 PG。
//!
//! 平时这些表由触发器一路维护,只有数坏了才用得上重算:最常见的是只导数据的恢复,触发器数一遍、表自己的行又导进来一遍。钉两件事 ——
//! 重算出来的和触发器一路维护下来的一模一样;一边有人写一边重算,也不漏不重。
//!
//! 仅 `--features pg-conformance`(`just test-pg`)。
#![cfg(feature = "pg-conformance")]

use std::env;

use sqlx::migrate::Migrator;
use sqlx::{AssertSqlSafe, Connection, Executor, PgConnection, PgPool};
use tokio::sync::oneshot;

use crate::support;

/// 一个 schema 里要重算的:原表怎么写,哪几张表是算出来的,用哪个函数重算。
struct Rollups {
    schema: &'static str,
    migrations: Migrator,
    /// 往原表里写一批、改一批、删一批。`$round` 每次不一样。
    write: &'static str,
    /// 算出来的表,和怎么把它们弄坏。
    derived: &'static [(&'static str, &'static str)],
    recount: &'static [&'static str],
}

fn search() -> Rollups {
    Rollups {
        schema: "search",
        migrations: sqlx::migrate!("migrations/search"),
        write: "insert into account_index (user_id, username, deleted)
                select md5('$round/' || n)::uuid, case when n % 7 <> 0 then 'u' || n end, n % 11 = 0
                from generate_series(1, 60) n;
                insert into admin_user_index (tenant_id, user_id, username, deleted, removed, roles)
                select md5('tenant' || n % 3)::uuid, user_id, username, deleted, n % 5 = 0, '{}'
                from (select row_number() over () as n, * from account_index where user_id = any(
                    array(select md5('$round/' || n)::uuid from generate_series(1, 60) n))) fresh;
                update account_index set deleted = not deleted where user_id = md5('$round/1')::uuid;
                delete from admin_user_index where user_id = md5('$round/2')::uuid;
                insert into auth_event (id, event_type, occurred_at, channel, auth_method, outcome, failure_reason, ip, event_seq)
                select md5('$round/' || n)::uuid, case when n % 3 = 0 then 'auth.login_failed' else 'auth.refreshed' end,
                       timestamptz '2026-01-01' + n * interval '40 minutes', 'public', 'password',
                       case when n % 3 = 0 then 'failure' else 'success' end, case when n % 3 = 0 then 'bad_password' end,
                       case when n % 4 <> 0 then ('10.0.0.' || n % 5)::inet end, 1000 * $round + n
                from generate_series(1, 90) n;
                delete from auth_event where event_seq % 1000 between 10 and 20",
        derived: &[
            ("account_index_tally", "visible = visible * 2"),
            ("admin_user_index_tally", "visible = visible * 2"),
            ("auth_event_hour", "events = events * 2"),
            ("auth_event_ip_day", "events = events * 2, failures = failures * 2"),
        ],
        recount: &["recount_account_tallies()", "recount_auth_events()"],
    }
}

fn ops() -> Rollups {
    Rollups {
        schema: "ops",
        migrations: sqlx::migrate!("migrations/ops"),
        write: "insert into route_hour (instance, bucket, method, route, requests, errors_4xx, errors_5xx, latency_buckets)
                select 'app', timestamptz '2026-01-01' + n * interval '1 hour', 'GET', '/r$round', n, 1, 0, array[n, 1, 2]
                from generate_series(1, 60) n;
                insert into db_op_hour (instance, bucket, operation, calls, latency_buckets)
                select 'app', timestamptz '2026-01-01' + n * interval '1 hour', 'op$round', n, array[n, 1]
                from generate_series(1, 60) n;
                delete from route_hour where route = '/r$round' and requests < 5;
                insert into log_record (ts, instance, service, severity, target, body, attributes)
                select timestamptz '2026-01-01' + n * interval '25 minutes', 'app', 'app',
                       case when n % 4 = 0 then 'ERROR' else 'WARN' end, 't', 'body $round', '{}'
                from generate_series(1, 90) n;
                delete from log_record where body = 'body $round' and severity = 'ERROR'",
        derived: &[
            ("route_day", "requests = requests * 2"),
            ("db_op_day", "calls = calls * 2"),
            ("log_record_hour", "records = records * 2"),
        ],
        recount: &["recount_day_rollups()", "recount_log_hours()"],
    }
}

impl Rollups {
    async fn migrate(&self, database: &PgPool) -> PgPool {
        support::migrated_schema(database, self.schema, &self.migrations).await
    }

    async fn write(&self, owner: &PgPool, round: i64) {
        let sql = self.write.replace("$round", &round.to_string());
        owner.execute(AssertSqlSafe(sql)).await.unwrap();
    }

    /// 算出来的表现在的全部内容。数到 0 的格子留不留都行(触发器会留着「这个组织 0 人」),不比。
    async fn derived(&self, owner: &PgPool) -> Vec<String> {
        let mut rows = Vec::new();
        for (table, _) in self.derived {
            let zero = if table.ends_with("_tally") {
                "where visible <> 0"
            } else {
                ""
            };
            let sql = format!("select '{table} ' || t::text from {table} t {zero} order by 1");
            let table_rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(sql))
                .fetch_all(owner)
                .await
                .unwrap();
            assert!(!table_rows.is_empty(), "{table} 是空的,没比到东西");
            rows.extend(table_rows);
        }
        rows
    }

    async fn recount(&self, owner: &PgPool) {
        for function in self.recount {
            owner
                .execute(AssertSqlSafe(format!("select {function}")))
                .await
                .unwrap();
        }
    }
}

/// 数坏了(全部翻倍,就是只导数据的恢复那样)之后重算,和触发器维护下来的逐行相同;再写,照样接着维护。
async fn recounting_repairs_what_the_triggers_kept(database: PgPool, rollups: Rollups) {
    let owner = rollups.migrate(&database).await;
    for round in 0..3 {
        rollups.write(&owner, round).await;
    }
    let kept = rollups.derived(&owner).await;
    for (table, doubled) in rollups.derived {
        owner
            .execute(AssertSqlSafe(format!("update {table} set {doubled}")))
            .await
            .unwrap();
    }
    assert_ne!(rollups.derived(&owner).await, kept);
    rollups.recount(&owner).await;
    assert_eq!(rollups.derived(&owner).await, kept);

    rollups.write(&owner, 3).await;
    let kept = rollups.derived(&owner).await;
    rollups.recount(&owner).await;
    assert_eq!(
        rollups.derived(&owner).await,
        kept,
        "重算之后触发器照常维护"
    );
    owner.close().await;
}

/// 一边有人不停地写,一边重算:最后的数和安静下来再算一遍的相同。
async fn recounting_does_not_miss_concurrent_writes(database: PgPool, rollups: Rollups) {
    let owner = rollups.migrate(&database).await;
    rollups.write(&owner, 0).await;
    let (stop, mut stopped) = oneshot::channel::<()>();
    let writing = async {
        let mut round = 1;
        while stopped.try_recv().is_err() {
            rollups.write(&owner, round).await;
            round += 1;
        }
        round
    };
    let recounting = async {
        for _ in 0..15 {
            rollups.recount(&owner).await;
        }
        stop.send(()).unwrap();
    };
    let (rounds, ()) = tokio::join!(writing, recounting);
    assert!(rounds > 5, "重算期间只写了 {rounds} 轮,没撞上");
    let kept = rollups.derived(&owner).await;
    rollups.recount(&owner).await;
    assert_eq!(rollups.derived(&owner).await, kept);
    owner.close().await;
}

#[sqlx::test(migrations = false)]
async fn recounting_repairs_the_search_rollups(database: PgPool) {
    recounting_repairs_what_the_triggers_kept(database, search()).await;
}

#[sqlx::test(migrations = false)]
async fn recounting_repairs_the_ops_rollups(database: PgPool) {
    recounting_repairs_what_the_triggers_kept(database, ops()).await;
}

#[sqlx::test(migrations = false)]
async fn recounting_search_does_not_miss_concurrent_writes(database: PgPool) {
    recounting_does_not_miss_concurrent_writes(database, search()).await;
}

#[sqlx::test(migrations = false)]
async fn recounting_ops_does_not_miss_concurrent_writes(database: PgPool) {
    recounting_does_not_miss_concurrent_writes(database, ops()).await;
}

/// 受行级安全约束的账号看不见成员,让它算就是全部归零:直接拦下,计数不动。
#[sqlx::test(migrations = false)]
async fn an_account_that_cannot_see_every_tenant_may_not_recount(database: PgPool) {
    let rollups = search();
    let owner = rollups.migrate(&database).await;
    rollups.write(&owner, 0).await;
    let kept = rollups.derived(&owner).await;
    let role = env::var("SEARCH_DB_USER").unwrap_or_else(|_| "search".to_owned());
    let password = env::var("SEARCH_DB_PASSWORD").unwrap_or_else(|_| "pwd".to_owned());
    owner
        .execute(AssertSqlSafe(format!(
            "grant usage on schema search to {role}; grant all on all tables in schema search to {role}"
        )))
        .await
        .unwrap();
    let options = owner.connect_options().as_ref().clone();
    let mut runtime = PgConnection::connect_with(&options.username(&role).password(&password))
        .await
        .unwrap();
    let refused = runtime
        .execute("select recount_account_tallies()")
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("行级安全"), "{refused}");
    runtime.close().await.unwrap();
    assert_eq!(rollups.derived(&owner).await, kept);
    owner.close().await;
}
