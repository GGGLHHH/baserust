//! OpsStore 契约一致性:同一批断言对 `MemoryOpsStore` 与 `PgOpsStore` 各跑一遍,钉死两实现的口径
//! (分钟写入 → 分钟 / 小时两层读、接口与数据库明细合计、日志过滤与分页、保留期清理)。
//!
//! 内存入口:默认 `cargo test` 就跑。
//! PG 入口:`cargo test --features pg-conformance --test ops_store_conformance`,连 ops role
//! (`OPS_DATABASE_URL`,默认 `postgres://ops:pwd@localhost:5821/baserust`;先 `just db-ensure-roles`)。
//! 测试开头自己跑一遍 `migrations/ops`(幂等),新库也能直接跑。
//! 每次运行用随机的实例名和 1990 年代的随机时间窗,与真实数据、别的运行互不干扰;结束时删掉本次造的行。

use baserust::infra::monitor::active_users::{ActiveUser, Audience, OnlineUsers};
use baserust::infra::monitor::gauge::{Gauge, GaugeReading};
use baserust::infra::monitor::histogram::Histogram;
use baserust::infra::monitor::marker::{Marker, MarkerKind};
use baserust::infra::monitor::store::{
    DbOperationTotals, LogEntry, LogPage, LogQuery, MemoryOpsStore, MinuteRecord, OpsStore,
    PageActivity, PeriodTotals, PurgeCounts, Retention, RouteTotals, SeriesRow, Service, Severity,
    Tier, hour_start,
};
use baserust::kernel::time_range::TimeRange;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

struct Fixture {
    instance: String,
    /// 整点。数据落在 [hour, hour+2h)。
    hour: OffsetDateTime,
    tag: String,
}

fn fixture() -> Fixture {
    let seed = Uuid::now_v7().as_u128();
    let start = OffsetDateTime::from_unix_timestamp(631_152_000).unwrap()
        + Duration::hours((seed % 90_000) as i64);
    Fixture {
        instance: format!("t{:x}", seed % 0xffff_ffff),
        hour: hour_start(start),
        tag: format!("tag{:x}", (seed >> 32) % 0xffff_ffff),
    }
}

fn histogram_of(count: u64, ms: f64) -> Histogram {
    let mut histogram = Histogram::default();
    for _ in 0..count {
        histogram.record(ms);
    }
    histogram
}

fn minute_record(fixture: &Fixture, minute: i64, requests: u64, pool_in_use: u64) -> MinuteRecord {
    MinuteRecord {
        instance: fixture.instance.clone(),
        bucket: fixture.hour + Duration::minutes(minute),
        totals: PeriodTotals {
            requests,
            errors_5xx: 1,
            latency: histogram_of(requests, 8.0),
            db_calls: 2,
            db_latency: histogram_of(2, 3.0),
            pool_in_use_max: pool_in_use,
            pool_max: 10,
            rss_bytes_max: Some(1000 + pool_in_use),
            cpu_percent_max: Some(pool_in_use as f64),
            ..Default::default()
        },
        routes: vec![RouteTotals {
            method: "GET".into(),
            route: "/x".into(),
            requests,
            errors_5xx: 1,
            latency: histogram_of(requests, 8.0),
            ..Default::default()
        }],
        db_operations: vec![DbOperationTotals {
            operation: "pg.x.list".into(),
            latency: histogram_of(2, 3.0),
        }],
    }
}

fn log(
    fixture: &Fixture,
    minute: i64,
    severity: Severity,
    body: &str,
    request_id: Option<&str>,
) -> LogEntry {
    LogEntry {
        timestamp: fixture.hour + Duration::minutes(minute),
        instance: fixture.instance.clone(),
        service: if request_id == Some("r2") {
            Service::Idm
        } else {
            Service::App
        },
        severity,
        target: "conformance".into(),
        body: format!("{} {body}", fixture.tag),
        request_id: request_id.map(str::to_owned),
        method: Some("GET".into()),
        route: Some("/x".into()),
        status: Some(500),
        duration_ms: Some(12.5),
        attributes: serde_json::json!({ "k": "v" }).as_object().unwrap().clone(),
    }
}

async fn contract(store: &dyn OpsStore, fixture: &Fixture) {
    // 小时 0 的第 0、1 分钟 + 小时 1 的第 0 分钟
    store
        .record_minute(&minute_record(fixture, 0, 4, 3))
        .await
        .unwrap();
    store
        .record_minute(&minute_record(fixture, 1, 6, 7))
        .await
        .unwrap();
    store
        .record_minute(&minute_record(fixture, 60, 5, 2))
        .await
        .unwrap();
    let to = fixture.hour + Duration::hours(2);
    let range = TimeRange {
        from: fixture.hour,
        to,
    };
    let mine = |rows: Vec<SeriesRow>| {
        rows.into_iter()
            .filter(|r| r.instance == fixture.instance)
            .collect::<Vec<_>>()
    };

    let minutes = mine(
        store
            .series(Tier::Minute, range, Duration::MINUTE)
            .await
            .unwrap(),
    );
    assert_eq!(minutes.len(), 3);
    assert_eq!(minutes[1].totals.requests, 6);
    assert_eq!(
        minutes[1].totals.latency,
        histogram_of(6, 8.0),
        "直方图原样存取"
    );
    assert_eq!(minutes[0].totals.rss_bytes_max, Some(1003));

    let hours = mine(
        store
            .series(Tier::Hour, range, Duration::HOUR)
            .await
            .unwrap(),
    );
    assert_eq!(hours.len(), 2, "两个小时");
    let first_hour = &hours[0].totals;
    assert_eq!(first_hour.requests, 10, "小时 = 分钟相加");
    assert_eq!(first_hour.errors_5xx, 2);
    assert_eq!(first_hour.latency, histogram_of(10, 8.0), "直方图逐桶相加");
    assert_eq!(first_hour.db_calls, 4);
    assert_eq!(first_hour.pool_in_use_max, 7, "读数取最大");
    assert_eq!(first_hour.cpu_percent_max, Some(7.0));

    let routes: Vec<_> = store
        .route_totals(range)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.instance == fixture.instance)
        .collect();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].totals.requests, 15);
    assert_eq!(routes[0].totals.errors_5xx, 3);
    let databases: Vec<_> = store
        .db_operation_totals(range)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.instance == fixture.instance)
        .collect();
    assert_eq!(databases[0].totals.latency.total(), 6);

    // 日志
    store.insert_logs(&[]).await.unwrap();
    store
        .insert_logs(&[
            log(fixture, 1, Severity::Warn, "first", Some("r1")),
            log(fixture, 2, Severity::Error, "second_100%", Some("r2")),
            log(fixture, 3, Severity::Warn, "third", None),
        ])
        .await
        .unwrap();
    let base = LogQuery {
        instance: Some(fixture.instance.clone()),
        page: 1,
        size: 10,
        ..Default::default()
    };
    let LogPage { logs: items, total } = store.logs(&base).await.unwrap();
    assert_eq!(total, 3);
    assert!(items[0].entry.body.ends_with("third"), "时间倒序");
    assert_eq!(items[2].entry.attributes["k"], "v");
    assert_eq!(items[1].entry.status, Some(500));

    // 一批里有空字段的也各归各位;同一时刻的按写入先后,后写的在前
    let bare = LogEntry {
        request_id: None,
        method: None,
        route: None,
        status: None,
        duration_ms: None,
        attributes: Default::default(),
        ..log(fixture, 70, Severity::Warn, "bare, {\"quoted\"}", None)
    };
    let full = log(fixture, 70, Severity::Warn, "full", Some("r3"));
    store
        .insert_logs(&[bare.clone(), full.clone()])
        .await
        .unwrap();
    let same_moment = LogQuery {
        from: Some(bare.timestamp),
        ..base.clone()
    };
    let newest: Vec<LogEntry> = store
        .logs(&same_moment)
        .await
        .unwrap()
        .logs
        .into_iter()
        .map(|stored| stored.entry)
        .collect();
    assert_eq!(newest, [full, bare]);
    let base = LogQuery {
        to: Some(fixture.hour + Duration::minutes(60)),
        ..base
    };

    let errors = LogQuery {
        min_severity: Some(Severity::Error),
        ..base.clone()
    };
    assert_eq!(store.logs(&errors).await.unwrap().total, 1);
    let warn_up = LogQuery {
        min_severity: Some(Severity::Warn),
        ..base.clone()
    };
    assert_eq!(store.logs(&warn_up).await.unwrap().total, 3);
    let idm_only = LogQuery {
        service: Some(Service::Idm),
        ..base.clone()
    };
    let LogPage { logs: items, total } = store.logs(&idm_only).await.unwrap();
    assert_eq!(total, 1);
    assert_eq!(items[0].entry.service, Service::Idm, "service 原样存取");
    let by_request_id = LogQuery {
        request_id: Some("r1".into()),
        ..base.clone()
    };
    assert_eq!(store.logs(&by_request_id).await.unwrap().total, 1);
    let by_query = LogQuery {
        query: Some("SECOND_100%".into()),
        ..base.clone()
    };
    assert_eq!(
        store.logs(&by_query).await.unwrap().total,
        1,
        "LIKE 元字符按字面匹配、不区分大小写"
    );
    let literal = LogQuery {
        query: Some("_10".into()),
        ..base.clone()
    };
    assert_eq!(store.logs(&literal).await.unwrap().total, 1);
    let window = LogQuery {
        from: Some(fixture.hour + Duration::minutes(2)),
        to: Some(fixture.hour + Duration::minutes(3)),
        ..base.clone()
    };
    assert_eq!(store.logs(&window).await.unwrap().total, 1, "[from, to)");
    let page2 = LogQuery {
        page: 2,
        size: 2,
        ..base.clone()
    };
    let LogPage { logs: items, total } = store.logs(&page2).await.unwrap();
    assert_eq!((items.len(), total), (1, 3));

    // 保留期:1990 年代的数据全都过期
    let purged = store.purge(OffsetDateTime::now_utc()).await.unwrap();
    assert!(purged.minutes >= 3 && purged.logs >= 3, "{purged:?}");
    assert!(
        mine(
            store
                .series(Tier::Minute, range, Duration::MINUTE)
                .await
                .unwrap()
        )
        .is_empty()
    );
    assert_eq!(store.logs(&base).await.unwrap().total, 0);
}

/// 读数:同一格取大、按步长合并、只给要的那几种、`[from, to)`;分钟和小时两层都有。
async fn gauge_contract(store: &dyn OpsStore, fixture: &Fixture) {
    let reading = |gauge, value| GaugeReading { gauge, value };
    for (minute, second, cpu) in [(0, 0, 10.0), (0, 45, 30.0), (1, 0, 20.0), (3, 0, 5.0)] {
        store
            .record_gauges(
                fixture.hour + Duration::minutes(minute) + Duration::seconds(second),
                &[
                    reading(Gauge::HostCpuPercent, cpu),
                    reading(Gauge::HostMemoryPercent, 50.0),
                ],
            )
            .await
            .unwrap();
    }
    store.record_gauges(fixture.hour, &[]).await.unwrap();
    let range = TimeRange {
        from: fixture.hour,
        to: fixture.hour + Duration::minutes(3),
    };
    let read = async |tier, step, gauges: &[Gauge]| -> Vec<(Gauge, i64, f64)> {
        store
            .gauge_series(tier, range, step, gauges)
            .await
            .unwrap()
            .iter()
            .map(|row| {
                let minute = (row.bucket - fixture.hour).whole_minutes();
                (row.gauge, minute, row.value)
            })
            .collect()
    };
    let cpu = Gauge::HostCpuPercent;
    assert_eq!(
        read(Tier::Minute, Duration::MINUTE, &[cpu]).await,
        [(cpu, 0, 30.0), (cpu, 1, 20.0)]
    );
    assert_eq!(
        read(Tier::Minute, Duration::minutes(2), &[cpu]).await,
        [(cpu, 0, 30.0)]
    );
    assert_eq!(
        read(
            Tier::Hour,
            Duration::HOUR,
            &[Gauge::HostMemoryPercent, cpu, Gauge::DatabaseBytes]
        )
        .await,
        [(cpu, 0, 30.0), (Gauge::HostMemoryPercent, 0, 50.0)],
        "没有数据的不出现;按名字排"
    );
    assert_eq!(read(Tier::Minute, Duration::MINUTE, &[]).await, []);

    let marker = |minute, kind, label: &str| Marker {
        at: fixture.hour + Duration::minutes(minute),
        kind,
        label: label.into(),
    };
    let release = marker(1, MarkerKind::Release, &fixture.tag);
    let started = marker(1, MarkerKind::ProcessStarted, "app");
    let outside = marker(3, MarkerKind::Rollback, &fixture.tag);
    store
        .record_markers(&[release.clone(), outside])
        .await
        .unwrap();
    store
        .record_markers(&[started.clone(), release.clone()])
        .await
        .unwrap();
    store.record_markers(&[]).await.unwrap();
    assert_eq!(
        store.markers(range).await.unwrap(),
        [started, release],
        "重复的只留一条;同一时刻按种类排"
    );
    // 1990 年代的,全都过期
    let purged = store.purge(OffsetDateTime::now_utc()).await.unwrap();
    assert!(purged.gauges >= 6 && purged.markers >= 3, "{purged:?}");
    assert_eq!(store.markers(range).await.unwrap(), []);
}

/// 页面访问:同一格相加,全部页面合起来的曲线、各页面的合计都对;分钟和小时两层都有。
async fn page_contract(store: &dyn OpsStore, fixture: &Fixture) {
    let visited = |page: &str, visits, errors| PageActivity {
        page: page.into(),
        load: histogram_of(visits, 800.0),
        errors,
    };
    for (minute, pages) in [
        (0, vec![visited("/b", 2, 0), visited("/a", 1, 3)]),
        (0, vec![visited("/b", 1, 1)]),
        (2, vec![visited("/b", 5, 0)]),
        (4, vec![visited("/admin/b", 2, 0), visited("other", 1, 0)]),
        (60, vec![visited("/c", 7, 0)]),
    ] {
        store
            .record_pages(fixture.hour + Duration::minutes(minute), &pages)
            .await
            .unwrap();
    }
    let hour = TimeRange {
        from: fixture.hour,
        to: fixture.hour + Duration::HOUR,
    };
    let (frontend, admin) = (Some(Audience::Frontend), Some(Audience::Admin));
    let whole = [(0, None, 1, 0), (0, frontend, 9, 4), (0, admin, 2, 0)];
    let series = async |tier, step| -> Vec<(i64, Option<Audience>, u64, u64)> {
        store
            .page_series(tier, hour, step)
            .await
            .unwrap()
            .iter()
            .map(|row| {
                let minute = (row.bucket - fixture.hour).whole_minutes();
                (minute, row.audience, row.load.total(), row.errors)
            })
            .collect()
    };
    assert_eq!(
        series(Tier::Minute, Duration::MINUTE).await,
        [
            (0, frontend, 4, 4),
            (2, frontend, 5, 0),
            (4, None, 1, 0),
            (4, admin, 2, 0)
        ]
    );
    assert_eq!(series(Tier::Minute, Duration::minutes(5)).await, whole);
    assert_eq!(series(Tier::Hour, Duration::HOUR).await, whole);
    for tier in [Tier::Minute, Tier::Hour] {
        assert_eq!(
            store.page_totals(tier, hour).await.unwrap(),
            [
                visited("/a", 1, 3),
                visited("/admin/b", 2, 0),
                visited("/b", 8, 1),
                visited("other", 1, 0)
            ],
            "{tier:?}"
        );
    }
    let purged = store.purge(OffsetDateTime::now_utc()).await.unwrap();
    assert!(purged.pages >= 4, "{purged:?}");
    assert_eq!(store.page_totals(Tier::Minute, hour).await.unwrap(), []);
}

/// 在线人数:前台后台分开数、一个人一边只算一次、窗口边界算在内、不数排除的人;晚到的旧时间不把人往回拨。
async fn active_user_contract(store: &dyn OpsStore, fixture: &Fixture) {
    let [both, admin_only, hidden, gone] = [(); 4].map(|()| Uuid::now_v7());
    let seen = |audience, user_id, minutes| ActiveUser {
        audience,
        user_id,
        last_seen_at: fixture.hour + Duration::minutes(minutes),
    };
    store
        .record_active_users(&[
            seen(Audience::Frontend, both, 3),
            seen(Audience::Admin, both, 5),
            seen(Audience::Admin, admin_only, 9),
            seen(Audience::Admin, hidden, 9),
            seen(Audience::Frontend, gone, 4),
        ])
        .await
        .unwrap();
    store
        .record_active_users(&[
            seen(Audience::Frontend, both, 8),
            seen(Audience::Admin, admin_only, 1),
        ])
        .await
        .unwrap();
    store.record_active_users(&[]).await.unwrap();

    // 库里可能有别的(更新的)数据,只看这几个人:先数全部,再把他们排除掉,差就是他们。
    let counted = async |excluded: &[Uuid]| -> OnlineUsers {
        let since = fixture.hour + Duration::minutes(5);
        store.online_users(since, excluded).await.unwrap()
    };
    let with = counted(&[hidden]).await;
    let without = counted(&[hidden, both, admin_only, gone]).await;
    assert_eq!(with.frontend - without.frontend, 1);
    assert_eq!(with.admin - without.admin, 2);

    let purged = store.purge(OffsetDateTime::now_utc()).await.unwrap();
    assert!(purged.active_users >= 5, "{purged:?}");
    assert_eq!(
        counted(&[hidden]).await,
        counted(&[hidden, both, admin_only, gone]).await
    );
}

/// 写进去的各分钟:距 `now` 多久、多少次请求。请求数是 2 的幂,从合计就看得出留下了哪几行。
const AGES: [(Duration, u64); 6] = [
    (Retention::MINUTE, 1),
    (Retention::MINUTE.saturating_add(Duration::MINUTE), 2),
    (Retention::DETAIL, 4),
    (Retention::DETAIL.saturating_add(Duration::HOUR), 8),
    (Retention::HOUR, 16),
    (Retention::HOUR.saturating_add(Duration::HOUR), 32),
];

/// 保留期的边界:刚满期的留着,再早一格的才删。库里不能有别的数据。
async fn purge_contract(store: &dyn OpsStore, now: OffsetDateTime) -> PurgeCounts {
    let fixture = Fixture {
        instance: "retention".into(),
        hour: now,
        tag: "retention".into(),
    };
    for (age, requests) in AGES {
        let record = minute_record(&fixture, -age.whole_minutes(), requests, 1);
        store.record_minute(&record).await.unwrap();
    }
    let expiring = -Retention::LOGS.whole_minutes();
    store
        .insert_logs(&[
            log(&fixture, expiring, Severity::Warn, "kept", None),
            log(&fixture, expiring - 1, Severity::Warn, "expired", None),
        ])
        .await
        .unwrap();

    let purged = store.purge(now).await.unwrap();

    let minutes = store
        .series(Tier::Minute, since_the_oldest(now), Duration::MINUTE)
        .await
        .unwrap();
    assert_eq!(requests_of(&minutes), [1]);
    assert_eq!(purged.minutes, 5);
    let LogPage { logs, total } = store
        .logs(&LogQuery {
            page: 1,
            size: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!((logs[0].entry.body.as_str(), total), ("retention kept", 1));
    assert_eq!(purged.logs, 1);
    purged
}

fn since_the_oldest(now: OffsetDateTime) -> TimeRange {
    TimeRange {
        from: now - Retention::HOUR - Duration::DAY,
        to: now,
    }
}

fn requests_of(series: &[SeriesRow]) -> Vec<u64> {
    series.iter().map(|row| row.totals.requests).collect()
}

#[tokio::test]
async fn memory_store_conforms() {
    let store = MemoryOpsStore::new();
    contract(&store, &fixture()).await;
    gauge_contract(&store, &fixture()).await;
    page_contract(&store, &fixture()).await;
    active_user_contract(&store, &fixture()).await;
}

#[tokio::test]
async fn memory_store_keeps_rows_until_they_expire() {
    let store = MemoryOpsStore::new();
    purge_contract(&store, hour_start(OffsetDateTime::now_utc())).await;
}

#[cfg(feature = "pg-conformance")]
mod pg {
    use super::*;
    use crate::support;
    use baserust::infra::monitor::pg_ops_store::PgOpsStore;
    use baserust::infra::monitor::store::Retention;
    use sqlx::PgPool;
    use std::env;

    /// 小时数据和接口 / 数据库明细在 PG 里单独存,各有各的期限;明细按天的汇总跟着一起减。
    #[sqlx::test(migrations = false)]
    async fn pg_store_keeps_rows_until_they_expire(database: PgPool) {
        let pool =
            support::migrated_schema(&database, "ops", &sqlx::migrate!("migrations/ops")).await;
        let store = PgOpsStore::new(pool.clone());
        let now = hour_start(OffsetDateTime::now_utc());

        let purged = purge_contract(&store, now).await;

        let range = since_the_oldest(now);
        let hours = store
            .series(Tier::Hour, range, Duration::HOUR)
            .await
            .unwrap();
        assert_eq!(requests_of(&hours), [16, 8, 4, 2, 1]);
        assert_eq!(purged.hours, 1);
        let routes = store.route_totals(range).await.unwrap();
        assert_eq!(routes[0].totals.requests, 1 + 2 + 4);
        let operations = store.db_operation_totals(range).await.unwrap();
        assert_eq!(operations[0].totals.latency.total(), 3 * 2);
        assert_eq!(purged.details, 3 + 3);
        pool.close().await;
    }

    #[tokio::test]
    async fn pg_store_conforms() {
        let url = env::var("OPS_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://ops:pwd@localhost:5821/baserust?sslmode=disable".into()
        });
        let pool = PgPool::connect(&url)
            .await
            .expect("连 ops 库(先 just db-ensure-roles)");
        sqlx::migrate!("migrations/ops")
            .run(&pool)
            .await
            .expect("跑 migrations/ops 失败(幂等,应可重复跑)");
        let fixture = fixture();
        let store = PgOpsStore::new(pool.clone());
        contract(&store, &fixture).await;
        gauge_contract(&store, &fixture).await;
        page_contract(&store, &fixture).await;
        active_user_contract(&store, &fixture).await;
        // 和上面的契约放在同一个用例里先后跑:两处都数「这次清掉多少条」,并发跑会互相抢。
        large_backlog_is_purged_in_one_run(&store, &fixture).await;
        // 兜底清理(正常已被 purge 删掉;小时表 / 明细表的 1990 年数据也一并清)
        for sql in [
            "delete from metric_minute where instance = $1",
            "delete from metric_hour where instance = $1",
            "delete from route_hour where instance = $1",
            "delete from db_op_hour where instance = $1",
            "delete from log_record where instance = $1",
        ] {
            sqlx::query(sql)
                .bind(&fixture.instance)
                .execute(&pool)
                .await
                .unwrap();
        }
    }

    /// 日志风暴之后 / 停了很多天再启动:过期的一次清完、条数算对,没过期的一条不少。
    /// (内存实现只留最近 2000 条,没有这种积压。)
    async fn large_backlog_is_purged_in_one_run(store: &PgOpsStore, fixture: &Fixture) {
        const EXPIRED: usize = 12_001;
        let now = OffsetDateTime::now_utc();
        let expired: Vec<LogEntry> = (0..EXPIRED)
            .map(|nth| log(fixture, nth as i64 % 60, Severity::Warn, "expired", None))
            .collect();
        for chunk in expired.chunks(3000) {
            store.insert_logs(chunk).await.unwrap();
        }
        let fresh = |age: Duration| LogEntry {
            timestamp: now - age,
            ..log(fixture, 0, Severity::Warn, "fresh", None)
        };
        // 差一分钟到期 / 刚过期一分钟
        let kept = [
            fresh(Duration::minutes(1)),
            fresh(Retention::LOGS - Duration::minutes(1)),
        ];
        store.insert_logs(&kept).await.unwrap();
        store
            .insert_logs(&[fresh(Retention::LOGS + Duration::minutes(1))])
            .await
            .unwrap();

        let purged = store.purge(now).await.unwrap();
        assert!(purged.logs > EXPIRED as u64, "{purged:?}");
        let mine = LogQuery {
            instance: Some(fixture.instance.clone()),
            page: 1,
            size: 10,
            ..Default::default()
        };
        assert_eq!(store.logs(&mine).await.unwrap().total, kept.len() as u64);
        assert_eq!(store.purge(now).await.unwrap().logs, 0, "没有过期的了");
    }
}
