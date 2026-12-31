//! **读放大守卫**:翻一页、数一次总数、搜一个少见的词,从表里读的行数不能跟着表一起变大。
//!
//! 「走计数表 / 汇总表 / 部分索引」和「老老实实数一遍」返回的结果一样,对拍测试分不出来;写法不小心退回去,只有数据多了
//! 才显出来。这里在临时库里灌两万行,直接看 Postgres 自己记的读行数(`pg_stat_user_tables`),超出预算就红 ——
//! 不量时间,所以机器忙不忙都一样。
//!
//! 单跑:`cargo test --features pg-conformance --test conformance read_amplification::`(环境变量同 `just test-pg`)。
#![cfg(feature = "pg-conformance")]

use crate::support;
use baserust::app::app_state::{Schema, pool_tuning};
use baserust::features::auth_audit::PgAuthEventRepo;
use baserust::features::auth_audit::auth_event_repo::AuthEventRepo;
use baserust::features::auth_audit::model::{
    AuthEventExclusion, AuthEventQuery, AuthEventType, AuthOutcome,
};
use baserust::features::search::{IndexQuery, IndexSort, PgSearchIndexRepo, SearchIndexRepo};
use baserust::infra::monitor::pg_ops_store::PgOpsStore;
use baserust::infra::monitor::store::{LogQuery, OpsStore, Severity};
use baserust::infra::pg::{self, PoolUsage};
use baserust::kernel::pagination::PageParams;
use baserust::kernel::sort_order::SortOrder;
use baserust::kernel::tenant_id::TenantId;
use baserust::kernel::time_range::TimeRange;
use sqlx::{AssertSqlSafe, Executor, PgPool};
use std::env;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// 灌多少行。下面的预算都和它无关。
const ROWS: i64 = 20_000;
/// 小组织有多少成员。
const SMALL_TENANT: i64 = 300;
/// 一页。
const PAGE: u64 = 20;
/// 走二字组索引的搜索,抽样之外读多少行:候选行一遍 + 取整行的一页。搜「123」命中 111 行(超过一页,总数不能从「没取满」推出来),
/// 二字组圈出的候选比命中的略宽,约 150~190 行。
const SEARCH_BUDGET: i64 = 300;
/// 按列表顺序试着取第一页最多看多少行(`infra::page_gathering`)。
const LOOK_BUDGET: i64 = 1_000;

/// 被测的仓储用的池:连接参数和生产一样([`pool_tuning`]),但只有一条连接,读行数才能在它上面催着落账。`role` 给了就换成
/// 那个账号(只读授权)。
async fn single_connection(owner: &PgPool, schema: Schema, role: Option<&str>) -> PgPool {
    // 两个 schema 在临时库里就叫这两个名字([`support::migrated_schema`])。
    let name = if schema == Schema::Search {
        "search"
    } else {
        "ops"
    };
    let mut options = owner.connect_options().as_ref().clone();
    if let Some(role) = role {
        owner
            .execute(AssertSqlSafe(format!(
                "grant usage on schema {name} to {role}; grant select on all tables in schema {name} to {role}"
            )))
            .await
            .unwrap();
        let password = env::var("SEARCH_DB_PASSWORD").unwrap_or_else(|_| "pwd".to_owned());
        options = options.username(role).password(&password);
    }
    pg::connect_pool_with(options, 1, pool_tuning(schema, PoolUsage::Request))
        .await
        .unwrap()
}

/// 读了多少:`heap` = 从表里取出的行(顺序扫 + 按索引回表),`index` = 读过的索引条目。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reads {
    heap: i64,
    index: i64,
}

async fn total_reads(owner: &PgPool, table: &str) -> Reads {
    let mut connection = owner.acquire().await.unwrap();
    connection
        .execute("select pg_stat_clear_snapshot()")
        .await
        .unwrap();
    let (heap, index): (i64, i64) = sqlx::query_as(
        "select (select seq_tup_read + coalesce(idx_tup_fetch, 0) from pg_stat_user_tables
                  where relid = $1::regclass)::bigint,
                (select coalesce(sum(idx_tup_read), 0) from pg_stat_user_indexes where relid = $1::regclass)::bigint",
    )
    .bind(table)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    Reads { heap, index }
}

/// 统计默认攒着、最多一秒落一次账;催它在这条语句结束时就落。
async fn flush_reads(reader: &PgPool) {
    reader
        .execute("select pg_stat_force_next_flush()")
        .await
        .unwrap();
}

/// 跑 `action`,返回它从 `table` 读了多少。先跑 6 遍不算:预编译语句跑过 5 次之后 Postgres 可能换成不看参数值的通用计划,
/// 量的要是换过之后的样子 —— 线上的连接绝大多数时候都处在这个状态。
async fn reads_of<T>(
    owner: &PgPool,
    reader: &PgPool,
    table: &str,
    mut action: impl AsyncFnMut() -> T,
) -> Reads {
    for _ in 0..6 {
        action().await;
    }
    flush_reads(reader).await;
    let before = total_reads(owner, table).await;
    action().await;
    flush_reads(reader).await;
    let after = total_reads(owner, table).await;
    Reads {
        heap: after.heap - before.heap,
        index: after.index - before.index,
    }
}

/// 搜索前随机抽样读的行数,最多这么多:平均抽 20 个数据页,碰上 45 页以上的机会不到百万分之一。
async fn sample_budget(owner: &PgPool, table: &str) -> i64 {
    let rows_per_page: i64 = sqlx::query_scalar(
        "select ceil(reltuples / greatest(relpages, 1))::bigint from pg_class where oid = $1::regclass",
    )
    .bind(table)
    .fetch_one(owner)
    .await
    .unwrap();
    45 * rows_per_page
}

fn page(number: u64) -> PageParams {
    PageParams::Offset {
        page: number,
        size: PAGE,
        with_total: true,
    }
}

const LAST_PAGE: u64 = ROWS as u64 / PAGE;

#[sqlx::test(migrations = false)]
async fn account_and_member_lists_read_one_page(database: PgPool) {
    let owner =
        support::migrated_schema(&database, "search", &sqlx::migrate!("migrations/search")).await;
    let tenant = TenantId::try_new(Uuid::now_v7()).expect("v7 非 nil");
    let small_tenant = TenantId::try_new(Uuid::now_v7()).expect("v7 非 nil");
    owner
        .execute(AssertSqlSafe(format!(
            "insert into account_index (user_id, username, display_name, email, created_at, account_updated_at, roles)
             select gen_random_uuid(), 'user' || number, '张三' || number, number || '@x', now() - number * interval '1 min',
                    now() - number * interval '1 min', case when number <= 3 then '{{owner}}'::text[] else '{{}}' end
             from generate_series(1, {ROWS}) number;
             insert into admin_user_index (tenant_id, user_id, username, display_name, created_at, added_at, roles, status)
             select '{0}', user_id, username, display_name, created_at, created_at, '{{user}}', 'active' from account_index;
             insert into admin_user_index (tenant_id, user_id, username, display_name, created_at, added_at, roles, status)
             select '{1}', user_id, username, display_name, created_at, created_at, '{{user}}', 'active'
             from account_index limit {SMALL_TENANT};",
            tenant.as_uuid(),
            small_tenant.as_uuid(),
        )))
        .await
        .unwrap();
    for table in ["account_index", "admin_user_index"] {
        support::vacuum(&owner, table).await;
    }
    let role = env::var("SEARCH_DB_USER").unwrap_or_else(|_| "search".to_owned());
    let reader = single_connection(&owner, Schema::Search, Some(&role)).await;
    let repo = PgSearchIndexRepo::new(reader.clone());
    let hidden = IndexQuery {
        exclude_platform_roles: vec!["owner".to_owned()],
        ..IndexQuery::default()
    };

    for (sort, order) in [
        (IndexSort::CreatedAt, SortOrder::Desc),
        (IndexSort::CreatedAt, SortOrder::Asc),
        (IndexSort::Username, SortOrder::Desc),
        (IndexSort::Username, SortOrder::Asc),
        (IndexSort::Email, SortOrder::Desc),
        (IndexSort::Email, SortOrder::Asc),
        (IndexSort::DisplayName, SortOrder::Desc),
        (IndexSort::DisplayName, SortOrder::Asc),
        (IndexSort::UpdatedAt, SortOrder::Desc),
        (IndexSort::UpdatedAt, SortOrder::Asc),
    ] {
        for (label, number, index_budget) in [
            ("第一页", 1, 200),
            ("最后一页", LAST_PAGE, 200),
            // 中间的页要跳过前面的行,但只在索引里跳,不回表。
            ("四分之一处", LAST_PAGE / 4, ROWS / 4 + 200),
        ] {
            let reads = reads_of(&owner, &reader, "account_index", async || {
                repo.query_accounts(&hidden, sort, order, &page(number))
                    .await
                    .unwrap()
            })
            .await;
            assert!(
                reads.heap <= 100 && reads.index <= index_budget,
                "账号列表 {sort:?} {order:?} {label}:{reads:?}"
            );
        }
    }
    for (sort, order) in [
        (IndexSort::CreatedAt, SortOrder::Desc),
        (IndexSort::CreatedAt, SortOrder::Asc),
        (IndexSort::AddedAt, SortOrder::Desc),
        (IndexSort::AddedAt, SortOrder::Asc),
    ] {
        for (label, number) in [("第一页", 1), ("最后一页", LAST_PAGE)] {
            let reads = reads_of(&owner, &reader, "admin_user_index", async || {
                repo.query(tenant, &hidden, sort, order, &page(number))
                    .await
                    .unwrap()
            })
            .await;
            assert!(
                reads.heap <= 100 && reads.index <= 200,
                "成员列表 {sort:?} {order:?} {label}:{reads:?}"
            );
        }
    }

    let sampled = sample_budget(&owner, "account_index").await;
    // 过滤条件很稀疏、又不按它的列排序:先找全再排,不能顺着排序索引一行行回表去碰。
    let recent = IndexQuery {
        created_from: Some(OffsetDateTime::now_utc() - Duration::hours(1)),
        ..hidden.clone()
    };
    let reads = reads_of(&owner, &reader, "account_index", async || {
        repo.query_accounts(&recent, IndexSort::UpdatedAt, SortOrder::Asc, &page(1))
            .await
            .unwrap()
    })
    .await;
    assert!(
        reads.heap <= sampled + 200,
        "最近一小时、按更新时间升序(抽样最多 {sampled}):{reads:?}"
    );
    let nowhere = IndexQuery {
        query: Some("_".to_owned()),
        ..hidden.clone()
    };
    let reads = reads_of(&owner, &reader, "account_index", async || {
        repo.query_accounts(&nowhere, IndexSort::Username, SortOrder::Asc, &page(1))
            .await
            .unwrap()
    })
    .await;
    // 没有索引可用的词只能把表扫一遍 —— 但只扫一遍,而且除了先看一眼列表最前面,不经过排序索引。
    assert!(
        reads.heap <= ROWS + sampled + LOOK_BUDGET + 100 && reads.index <= LOOK_BUDGET + 200,
        "搜一个哪都没有的符号(抽样最多 {sampled}):{reads:?}"
    );

    // 时间 cursor 翻到后面也直接定位。
    let mut after = None;
    for step in 0..30 {
        let cursor = PageParams::Cursor { after, limit: 100 };
        let mut next = None;
        let reads = reads_of(&owner, &reader, "admin_user_index", async || {
            next = repo
                .query(
                    tenant,
                    &hidden,
                    IndexSort::AddedAt,
                    SortOrder::Desc,
                    &cursor,
                )
                .await
                .unwrap()
                .next_after;
        })
        .await;
        assert!(reads.heap <= 300, "cursor 第 {step} 页:{reads:?}");
        after = next;
        assert!(after.is_some());
    }

    // 少见的词:抽样之外只取命中的(命中行一次找全,不再为总数找第二遍)。
    for term in ["user12345", "user123", "三123"] {
        let filter = IndexQuery {
            query: Some(term.to_owned()),
            ..hidden.clone()
        };
        let reads = reads_of(&owner, &reader, "account_index", async || {
            repo.query_accounts(&filter, IndexSort::CreatedAt, SortOrder::Desc, &page(1))
                .await
                .unwrap()
        })
        .await;
        assert!(
            reads.heap <= sampled + SEARCH_BUDGET,
            "搜账号 {term}(抽样最多 {sampled}):{reads:?}"
        );
        // 成员表开了 RLS,用不了二字组索引,只能把本组织走一遍:组织多大读多少,和全站有多少人无关;而且只走一遍。
        for (searched, budget) in [
            (tenant, ROWS + SMALL_TENANT + 100),
            (small_tenant, SMALL_TENANT + 100),
        ] {
            let reads = reads_of(&owner, &reader, "admin_user_index", async || {
                repo.query(
                    searched,
                    &filter,
                    IndexSort::CreatedAt,
                    SortOrder::Desc,
                    &page(1),
                )
                .await
                .unwrap()
            })
            .await;
            assert!(
                reads.heap <= budget && reads.index <= budget,
                "搜成员 {term}(预算 {budget}):{reads:?}"
            );
        }
    }
    reader.close().await;
    owner.close().await;
}

/// 搜常见的词,符合条件的行全挤在列表的另一头(搜「zhang」又按用户名升序排),散在每个数据页上。不能因为词常见就顺着列表一路找过去;
/// 也不能因为表里大半是删掉的账号,抽样就把整张表读一遍。
#[sqlx::test(migrations = false)]
async fn matches_at_the_far_end_of_the_list_are_not_walked_to(database: PgPool) {
    const MATCHES: i64 = ROWS / 10;
    let owner =
        support::migrated_schema(&database, "search", &sqlx::migrate!("migrations/search")).await;
    owner
        .execute(AssertSqlSafe(format!(
            "insert into account_index (user_id, username, email, created_at, account_updated_at)
             select gen_random_uuid(), name || number, name || number || '@x', now() - number * interval '1 min',
                    now() - number * interval '1 min'
             from (select number, case when number % 10 = 0 then 'zhang' else 'li' end as name
                   from generate_series(1, {ROWS}) number) accounts"
        )))
        .await
        .unwrap();
    support::vacuum(&owner, "account_index").await;
    let role = env::var("SEARCH_DB_USER").unwrap_or_else(|_| "search".to_owned());
    let reader = single_connection(&owner, Schema::Search, Some(&role)).await;
    let repo = PgSearchIndexRepo::new(reader.clone());
    let zhang = IndexQuery {
        query: Some("zhang".to_owned()),
        ..IndexQuery::default()
    };
    let without_total = PageParams::Offset {
        page: 1,
        size: PAGE,
        with_total: false,
    };
    let sampled = sample_budget(&owner, "account_index").await;
    let gathered = sampled + LOOK_BUDGET + MATCHES + 100;

    for (label, sort, order, wanted, budget) in [
        (
            "挤在最后",
            IndexSort::Username,
            SortOrder::Asc,
            page(1),
            gathered,
        ),
        (
            "挤在最后",
            IndexSort::Email,
            SortOrder::Asc,
            page(1),
            gathered,
        ),
        (
            "挤在最前",
            IndexSort::Username,
            SortOrder::Desc,
            page(1),
            gathered,
        ),
        // 不要总数:先看最前面 1000 行。
        (
            "不要总数、挤在最后",
            IndexSort::Username,
            SortOrder::Asc,
            without_total.clone(),
            1_000 + gathered,
        ),
        (
            "不要总数、挤在最前",
            IndexSort::Username,
            SortOrder::Desc,
            without_total.clone(),
            100,
        ),
        (
            "不要总数、散在各处",
            IndexSort::CreatedAt,
            SortOrder::Desc,
            without_total.clone(),
            400,
        ),
    ] {
        let reads = reads_of(&owner, &reader, "account_index", async || {
            repo.query_accounts(&zhang, sort, order, &wanted)
                .await
                .unwrap()
        })
        .await;
        assert!(
            reads.heap <= budget,
            "{label},按 {sort:?} {order:?}(预算 {budget}):{reads:?}"
        );
    }

    owner
        .execute("update account_index set deleted = true where username not like 'zhang%0'")
        .await
        .unwrap();
    support::vacuum(&owner, "account_index").await;
    let reads = reads_of(&owner, &reader, "account_index", async || {
        repo.query_accounts(
            &IndexQuery {
                query: Some("zhang1230".to_owned()),
                ..IndexQuery::default()
            },
            IndexSort::Username,
            SortOrder::Asc,
            &page(1),
        )
        .await
        .unwrap()
    })
    .await;
    let budget = 2 * sampled + SEARCH_BUDGET;
    assert!(
        reads.heap <= budget,
        "九成账号已删(预算 {budget}):{reads:?}"
    );
    reader.close().await;
    owner.close().await;
}

/// 2026-01-01 零点(UTC)起每分钟一条,约 14 天。
fn log_start() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_767_225_600).expect("有效时间戳")
}

/// 刚导入的组织还不在统计信息里,规划器以为它只有一行。翻它的成员列表照样只读一页:取主键的子查询不能反复跑,也不能为每个主键
/// 把整个组织扫一遍。
#[sqlx::test(migrations = false)]
async fn a_freshly_imported_tenant_reads_one_page(database: PgPool) {
    const IMPORTED: i64 = 5_000;
    let owner =
        support::migrated_schema(&database, "search", &sqlx::migrate!("migrations/search")).await;
    // 组织不多时个个都在统计信息的常见值里,没见过的组织就估成一行。
    owner
        .execute(
            "alter table admin_user_index set (autovacuum_enabled = false);
             insert into admin_user_index (tenant_id, user_id, username, display_name, created_at, added_at, roles, status)
             select md5(tenant::text)::uuid, gen_random_uuid(), 'user' || number, '张三' || number,
                    now() - number * interval '1 min', now() - number * interval '1 min', '{user}', 'active'
             from generate_series(1, 20) tenant, generate_series(1, 500) number",
        )
        .await
        .unwrap();
    support::vacuum(&owner, "admin_user_index").await;
    let imported = TenantId::try_new(Uuid::now_v7()).expect("v7 非 nil");
    sqlx::query(
        "insert into admin_user_index (tenant_id, user_id, username, display_name, created_at, added_at, roles, status)
         select $1, gen_random_uuid(), 'user' || number, '李四' || number,
                now() - number * interval '1 min', now() - number * interval '1 min', '{user}', 'active'
         from generate_series(1, $2::bigint) number",
    )
    .bind(imported.as_uuid())
    .bind(IMPORTED)
    .execute(&owner)
    .await
    .unwrap();
    let role = env::var("SEARCH_DB_USER").unwrap_or_else(|_| "search".to_owned());
    let reader = single_connection(&owner, Schema::Search, Some(&role)).await;
    let repo = PgSearchIndexRepo::new(reader.clone());
    let everyone = IndexQuery::default();
    let searched = IndexQuery {
        query: Some("user12".to_owned()),
        ..IndexQuery::default()
    };

    // 刚写进去的行还没标成「整页可见」,在索引里跳过它们也要看一眼表。
    let middle = IMPORTED as u64 / PAGE / 2;
    for (label, filter, number, budget) in [
        ("第一页", &everyone, 1, 100),
        ("正中间", &everyone, middle, IMPORTED / 2 + 100),
        ("搜索", &searched, 1, IMPORTED + 100),
    ] {
        for order in [SortOrder::Desc, SortOrder::Asc] {
            let reads = reads_of(&owner, &reader, "admin_user_index", async || {
                repo.query(imported, filter, IndexSort::AddedAt, order, &page(number))
                    .await
                    .unwrap()
            })
            .await;
            assert!(
                reads.heap <= budget && reads.index <= budget,
                "刚导入的组织 {label} {order:?}(预算 {budget}):{reads:?}"
            );
        }
    }
    reader.close().await;
    owner.close().await;
}

#[sqlx::test(migrations = false)]
async fn login_log_reads_one_page_and_stats_read_rollups(database: PgPool) {
    let owner =
        support::migrated_schema(&database, "search", &sqlx::migrate!("migrations/search")).await;
    let hidden_user = Uuid::now_v7();
    sqlx::query(AssertSqlSafe(format!(
        "insert into auth_event (id, event_type, occurred_at, channel, auth_method, outcome, failure_reason, user_id, actor,
                                 identifier_attempted, ip, event_seq)
         select ('00000000-0000-7000-8000-' || lpad(to_hex(number), 12, '0'))::uuid,
                case when number % 5000 = 0 then 'auth.password_changed' when number % 7 = 0 then 'auth.login_failed'
                     else 'auth.refreshed' end,
                $1 + number * interval '1 minute', 'public', 'password',
                case when number % 7 = 0 and number % 5000 <> 0 then 'failure' else 'success' end,
                case when number % 7 = 0 and number % 5000 <> 0 then 'bad_password' end,
                case when number % 1000 = 1 then $2 else gen_random_uuid() end,
                case when number > {ROWS} - 90 then 'mallory' else 'user' || number end, 'user' || number,
                ('10.0.' || number % 200 || '.1')::inet, number
         from generate_series(1, {ROWS}) number"
    )))
    .bind(log_start())
    .bind(hidden_user)
    .execute(&owner)
    .await
    .unwrap();
    support::vacuum(&owner, "auth_event").await;
    let role = env::var("SEARCH_DB_USER").unwrap_or_else(|_| "search".to_owned());
    let reader = single_connection(&owner, Schema::Search, Some(&role)).await;
    let repo = PgAuthEventRepo::new(reader.clone());
    let exclude = || AuthEventExclusion::new(vec![hidden_user], ["owner".to_owned()]);
    let filter = || AuthEventQuery {
        exclude: exclude(),
        ..AuthEventQuery::default()
    };

    let day = |number: i64| Some(log_start() + Duration::days(number));
    for (label, filter, number) in [
        ("第一页", filter(), 1),
        ("最后一页", filter(), LAST_PAGE),
        // 跳过上千行:隐藏账号按 id 剔除,跳过的行不回表。
        ("四分之一处", filter(), LAST_PAGE / 4),
        (
            "少见的类型",
            AuthEventQuery {
                event_type: Some(AuthEventType::PasswordChanged),
                ..filter()
            },
            1,
        ),
        (
            "只看失败",
            AuthEventQuery {
                outcome: Some(AuthOutcome::Failure),
                ..filter()
            },
            1,
        ),
        // 较早的一段日期:不用从最新一条一路跳过去。
        (
            "较早的一天",
            AuthEventQuery {
                from: day(2),
                to: day(3),
                ..filter()
            },
            1,
        ),
    ] {
        let reads = reads_of(&owner, &reader, "auth_event", async || {
            repo.list(&filter, page(number)).await.unwrap()
        })
        .await;
        assert!(reads.heap <= 300, "登录日志 {label}:{reads:?}");
    }

    let sampled = sample_budget(&owner, "auth_event").await;
    // mallory 只在最新的 90 条里(刚被撞库):最前面全是他,再往后一条都没有。翻到最后一页也不能为凑满它走完整张表。
    for (term, number) in [
        ("user12345", 1),
        ("user123", 1),
        ("mallory", 1),
        ("mallory", 5),
    ] {
        let rare = AuthEventQuery {
            query: Some(term.to_owned()),
            ..filter()
        };
        let reads = reads_of(&owner, &reader, "auth_event", async || {
            repo.list(&rare, page(number)).await.unwrap()
        })
        .await;
        assert!(
            reads.heap <= sampled + LOOK_BUDGET + SEARCH_BUDGET,
            "搜登录日志 {term} 第 {number} 页(抽样最多 {sampled}):{reads:?}"
        );
    }
    // 单个字母没有索引可查,数一遍省不掉;除此之外,常见的只多读一页,一条都没有的不再找第二遍。
    // "y" 只在 mallory 里,全挤在最新的 90 条:看一眼最前面就凑满一页,也只数一遍。
    for letter in ["u", "z", "y"] {
        let one_letter = AuthEventQuery {
            query: Some(letter.to_owned()),
            ..filter()
        };
        let reads = reads_of(&owner, &reader, "auth_event", async || {
            repo.list(&one_letter, page(1)).await.unwrap()
        })
        .await;
        assert!(
            reads.heap <= ROWS + sampled + LOOK_BUDGET + 100,
            "搜登录日志 {letter}(抽样最多 {sampled}):{reads:?}"
        );
    }

    // 整天对齐的范围:原始行只读隐藏账号的(统计减它、环比再减一次)。
    let range = TimeRange {
        from: log_start() + Duration::days(7),
        to: log_start() + Duration::days(13),
    };
    let reads = reads_of(&owner, &reader, "auth_event", async || {
        repo.stats(range, &exclude()).await.unwrap()
    })
    .await;
    assert!(reads.heap <= 100, "统计(整天对齐):{reads:?}");
    // 不对齐的范围多读两头的零头:ip 统计最多两天(每天 1440 条)。
    let range = TimeRange {
        from: range.from + Duration::minutes(90),
        to: range.to - Duration::minutes(90),
    };
    let reads = reads_of(&owner, &reader, "auth_event", async || {
        repo.stats(range, &exclude()).await.unwrap()
    })
    .await;
    assert!(reads.heap <= 2 * 1_440 + 300, "统计(两头有零头):{reads:?}");
    reader.close().await;
    owner.close().await;
}

#[sqlx::test(migrations = false)]
async fn monitoring_reads_rollups(database: PgPool) {
    let owner = support::migrated_schema(&database, "ops", &sqlx::migrate!("migrations/ops")).await;
    sqlx::query(AssertSqlSafe(format!(
        "insert into log_record (ts, instance, service, severity, target, body, attributes)
         select $1 + number * interval '1 minute', 'app', 'app', case when number % 10 = 0 then 'ERROR' else 'WARN' end,
                'baserust::x', 'body' || number, '{{}}' from generate_series(1, {ROWS}) number"
    )))
    .bind(log_start())
    .execute(&owner)
    .await
    .unwrap();
    // 20 天 × 24 小时 × 40 个接口。
    sqlx::query(
        "insert into route_hour (instance, bucket, method, route, requests, errors_4xx, errors_5xx, latency_buckets)
         select 'app', $1 + hour * interval '1 hour', 'GET', '/r' || route, 1, 0, 0, '{1,2,3}'
         from generate_series(0, 479) hour, generate_series(1, 40) route",
    )
    .bind(log_start())
    .execute(&owner)
    .await
    .unwrap();
    for table in ["log_record", "route_hour", "route_day"] {
        support::vacuum(&owner, table).await;
    }
    let reader = single_connection(&owner, Schema::Ops, None).await;
    let store = PgOpsStore::new(reader.clone());

    let query = |number: u64| LogQuery {
        page: number,
        size: PAGE,
        ..LogQuery::default()
    };
    for (label, query) in [
        ("第一页", query(1)),
        ("最后一页", query(LAST_PAGE)),
        (
            "只看 ERROR",
            LogQuery {
                min_severity: Some(Severity::Error),
                ..query(1)
            },
        ),
    ] {
        let reads = reads_of(&owner, &reader, "log_record", async || {
            store.logs(&query).await.unwrap()
        })
        .await;
        assert!(reads.heap <= 100, "日志 {label}:{reads:?}");
    }
    let sampled = sample_budget(&owner, "log_record").await;
    // 日志没建二字组索引(见迁移 ops/0014):扫一遍,只留最新的几行。没取满一页,总数推得出来;取满了再数一遍 —— 两遍都是几个进程
    // 一起扫,比让一个进程边找边数快。
    for (term, scans) in [("body12345", 1), ("body123", 2)] {
        let rare = LogQuery {
            query: Some(term.to_owned()),
            ..query(1)
        };
        let reads = reads_of(&owner, &reader, "log_record", async || {
            store.logs(&rare).await.unwrap()
        })
        .await;
        assert!(
            reads.heap <= scans * ROWS + sampled + LOOK_BUDGET + 100,
            "搜日志 {term}(抽样最多 {sampled}):{reads:?}"
        );
    }

    let range = TimeRange {
        from: log_start() + Duration::hours(5),
        to: log_start() + Duration::days(18) + Duration::hours(3),
    };
    let reads = reads_of(&owner, &reader, "route_hour", async || {
        store.route_totals(range).await.unwrap()
    })
    .await;
    // 头上 19 小时 + 尾上 3 小时,每小时 40 行。
    assert!(reads.heap <= 22 * 40, "接口明细:{reads:?}");
    reader.close().await;
    owner.close().await;
}
