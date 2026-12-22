//! 发件箱 / 会话的保留期清理(`infra::table_retention`)打真 PG:该删的删、该留的留,积压很多时分批删完。
//!
//! 仅 `--features pg-conformance`(`just test-pg`)。每个测试用 idm 账号在测试库里建一个自己的 schema 跑 idm 迁移
//! (连接的 search_path 指过去),结束时整个删掉 —— 清理是对全表的,不能在共享的 schema 上跑。
#![cfg(feature = "pg-conformance")]

use std::env;

use baserust::infra::table_retention::{RetainedTable, TableRetention};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;
use uuid::Uuid;

struct TestSchema {
    name: String,
    pool: PgPool,
}

impl TestSchema {
    async fn create() -> Self {
        let url = env::var("IDM_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| {
                "postgres://idm:pwd@localhost:5821/baserust?sslmode=disable".to_owned()
            });
        let name = format!("retention_test_{}", Uuid::now_v7().simple());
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

    async fn purge(&self, table: RetainedTable) -> u64 {
        let (_sender, receiver) = watch::channel(false);
        TableRetention::new(table, self.pool.clone())
            .purge(OffsetDateTime::now_utc(), &receiver)
            .await
            .expect("清理")
    }

    async fn drop(self) {
        sqlx::query(AssertSqlSafe(format!("drop schema {} cascade", self.name)))
            .execute(&self.pool)
            .await
            .expect("删测试 schema");
        self.pool.close().await;
    }
}

fn days_ago(days: i64) -> OffsetDateTime {
    OffsetDateTime::now_utc() - Duration::days(days)
}

/// 发布满 7 天的删;没发布的再旧也留(还没投递);最新的一行永远留 —— `rebuild_search` 用 `max(id)` 当水位。
#[tokio::test]
async fn outbox_keeps_unpublished_recent_and_the_newest_row() {
    let schema = TestSchema::create().await;
    let published = [
        Some(days_ago(10)),
        Some(days_ago(8)),
        None,
        Some(days_ago(1)),
        Some(days_ago(9)),
    ];
    for published_at in published {
        sqlx::query(
            "insert into outbox (event_type, aggregate_id, payload, published_at) \
             values ('user.updated', $1, '{}', $2)",
        )
        .bind(Uuid::now_v7())
        .bind(published_at)
        .execute(&schema.pool)
        .await
        .unwrap();
    }

    assert_eq!(schema.purge(RetainedTable::IdmOutbox).await, 2);
    let left: Vec<i64> = sqlx::query_scalar("select id from outbox order by id")
        .fetch_all(&schema.pool)
        .await
        .unwrap();
    assert_eq!(left, [3, 4, 5]);
    assert_eq!(
        schema.purge(RetainedTable::IdmOutbox).await,
        0,
        "再清一遍没有可删的"
    );
    schema.drop().await;
}

/// 第一次上线时可能有很多积压:一批删不完就接着删,一次清完。
#[tokio::test]
async fn a_large_backlog_is_purged_in_one_run() {
    let schema = TestSchema::create().await;
    sqlx::query(
        "insert into outbox (event_type, aggregate_id, payload, published_at) \
         select 'user.updated', gen_random_uuid(), '{}', now() - interval '30 days' \
         from generate_series(1, 12000)",
    )
    .execute(&schema.pool)
    .await
    .unwrap();
    assert_eq!(schema.purge(RetainedTable::IdmOutbox).await, 11_999);
    schema.drop().await;
}

/// 最旧的一头夹着没发布的行:跳过它,后面的积压照样一次清完。
#[tokio::test]
async fn an_unpublished_row_at_the_head_does_not_stall_the_backlog() {
    let schema = TestSchema::create().await;
    sqlx::query(
        "insert into outbox (event_type, aggregate_id, payload, published_at) \
         select 'user.updated', gen_random_uuid(), '{}', \
                case when n > 1 then now() - interval '30 days' end \
         from generate_series(1, 12000) n order by n",
    )
    .execute(&schema.pool)
    .await
    .unwrap();
    assert_eq!(schema.purge(RetainedTable::IdmOutbox).await, 11_998);
    let left: Vec<i64> = sqlx::query_scalar("select id from outbox order by id")
        .fetch_all(&schema.pool)
        .await
        .unwrap();
    assert_eq!(left, [1, 12_000]);
    schema.drop().await;
}

/// 会话:失效(撤销或过期,取早的)满 7 天的删,还有效的和刚失效的留。
#[tokio::test]
async fn sessions_are_purged_seven_days_after_they_stop_working() {
    let schema = TestSchema::create().await;
    let user = Uuid::now_v7();
    sqlx::query("insert into users (id, username) values ($1, 'retention')")
        .bind(user)
        .execute(&schema.pool)
        .await
        .unwrap();
    let future = OffsetDateTime::now_utc() + Duration::days(7);
    let sessions = [
        ("active", future, None),
        ("just_revoked", future, Some(days_ago(5))),
        ("just_expired", days_ago(5), None),
        ("long_revoked", future, Some(days_ago(10))),
        ("long_expired", days_ago(8), None),
    ];
    for (token_hash, expires_at, revoked_at) in sessions {
        sqlx::query(
            "insert into sessions (id, user_id, token_hash, expires_at, revoked_at) \
             values ($1, $2, $3, $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(user)
        .bind(token_hash)
        .bind(expires_at)
        .bind(revoked_at)
        .execute(&schema.pool)
        .await
        .unwrap();
    }

    assert_eq!(schema.purge(RetainedTable::IdmSessions).await, 2);
    let left: Vec<String> = sqlx::query_scalar("select token_hash from sessions order by 1")
        .fetch_all(&schema.pool)
        .await
        .unwrap();
    assert_eq!(left, ["active", "just_expired", "just_revoked"]);
    schema.drop().await;
}
