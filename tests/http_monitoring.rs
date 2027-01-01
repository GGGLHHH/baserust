//! 后台系统监控的**黑盒 HTTP 验收测试**:鉴权、报告形状、请求统计,以及分进程拓扑下 app 汇总 idm。
//!
//! 监控数据是进程全局的(同一测试二进制里的测试共享),断言只用"至少"/"包含",不卡精确计数。
//!
//! covers: GET /api/v1/admin/monitoring
//! covers: GET /api/v1/admin/monitoring/history
//! covers: GET /api/v1/admin/monitoring/gauges
//! covers: GET /api/v1/admin/monitoring/pages
//! covers: GET /api/v1/admin/monitoring/server
//! covers: GET /api/v1/admin/monitoring/dependencies
//! covers: GET /api/v1/admin/monitoring/logs
//! covers: POST /api/v1/public/client-errors
//! covers: POST /api/v1/public/page-timings

use crate::http_support;

use std::sync::Arc;
use std::{env, fs};
use uuid::Uuid;

use baserust::app::Mount;
use baserust::app::monitoring::MonitoringSetup;
use baserust::app::monitoring_watch::MonitoringWatch;
use baserust::app::probes::Probes;
use baserust::infra::config::Config;
use baserust::infra::monitor::gauge::{Gauge, GaugeReading};
use baserust::infra::monitor::histogram::Histogram;
use baserust::infra::monitor::marker::{Marker, MarkerKind};
use baserust::infra::monitor::store::{
    LogEntry, MemoryOpsStore, MinuteRecord, OpsStore, PeriodTotals, RouteTotals, Service, Severity,
    minute_start,
};
use http_support::{
    ADMIN, OWNER, PASSWORD, SUPERADMIN, TestServer, USER, expect, expect_json, mint,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

const MONITORING: &str = "/api/v1/admin/monitoring";

/// 监控报告里的一行按路由统计。
#[derive(Debug)]
struct RouteStat {
    method: String,
    route: String,
    requests: u64,
}

fn routes(instance: &Value) -> Vec<RouteStat> {
    instance["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| RouteStat {
            method: row["method"].as_str().unwrap().to_owned(),
            route: row["route"].as_str().unwrap().to_owned(),
            requests: row["requests"].as_u64().unwrap(),
        })
        .collect()
}

/// 这几部分有哪些要处理的事。只看指定的部分:请求统计是整个测试进程共用的,别的测试造的 5xx 也在里面。
fn issue_codes<'report>(report: &'report Value, parts: &[&str]) -> Vec<&'report str> {
    report["assessment"]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|issue| parts.contains(&issue["part"].as_str().unwrap()))
        .map(|issue| issue["code"].as_str().unwrap())
        .collect()
}

/// 只有 `ops:read`(系统所有者独占)能看:未登录 401、租户 admin 403、平台管理员(有 users:admin)403、超管也 403。
#[tokio::test]
async fn monitoring_requires_ops_read() {
    let server = TestServer::start().await;
    expect(
        server.anonymous().get(MONITORING).await,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let admin = server.login_admin(ADMIN, PASSWORD).await;
    expect(admin.get(MONITORING).await, StatusCode::FORBIDDEN).await;
    expect(
        platform_admin(&server).get(MONITORING).await,
        StatusCode::FORBIDDEN,
    )
    .await;
    let superadmin = server.login_admin(SUPERADMIN, PASSWORD).await;
    expect(superadmin.get(MONITORING).await, StatusCode::FORBIDDEN).await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    expect(owner.get(MONITORING).await, StatusCode::OK).await;
}

/// 平台管理员令牌(平台上下文,平台角色 platform_admin)。
fn platform_admin(server: &TestServer) -> http_support::Client {
    server.bearer(&mint(
        Uuid::now_v7(),
        "pa",
        &["platform_admin"],
        None,
        &[],
        vec![],
    ))
}

/// 单进程:一个 combined 实例;请求按路由模板计数,未匹配的路径归 `unmatched`,
/// 监控接口自己的轮询不计入。
#[tokio::test]
async fn single_process_report_counts_requests_by_route() {
    let server = TestServer::start().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    for _ in 0..3 {
        expect(
            owner.get("/api/v1/frontend/widgets/stats").await,
            StatusCode::OK,
        )
        .await;
    }
    expect(owner.get("/no/such/path").await, StatusCode::NOT_FOUND).await;
    expect(owner.get(MONITORING).await, StatusCode::OK).await;

    let report = expect_json(owner.get(MONITORING).await, StatusCode::OK).await;
    let instances = report["instances"].as_array().unwrap();
    assert_eq!(instances.len(), 1, "{report}");
    let me = &instances[0];
    assert_eq!(me["role"], "combined");
    assert_eq!(me["reachable"], true);
    assert_eq!(me["checks"], serde_json::json!([]), "内存模式无外部依赖");
    assert_eq!(me["sample_interval_secs"], 15);
    assert!(me["traffic"]["requests"].as_u64().unwrap() >= 4, "{me}");
    assert!(me["traffic"]["errors_4xx"].as_u64().unwrap() >= 1, "{me}");

    let route_stats = routes(me);
    let stats = route_stats
        .iter()
        .find(|r| r.method == "GET" && r.route == "/api/v1/frontend/widgets/stats")
        .unwrap_or_else(|| panic!("缺 widgets/stats: {route_stats:?}"));
    assert!(stats.requests >= 3, "{route_stats:?}");
    assert!(
        route_stats.iter().any(|r| r.route == "unmatched"),
        "{route_stats:?}"
    );
    assert!(
        route_stats.iter().all(|r| r.route != MONITORING),
        "监控轮询不计入: {route_stats:?}"
    );
    assert!(
        route_stats.iter().all(|r| !r.route.contains("/no/such")),
        "未匹配路径不能原样成为一行: {route_stats:?}"
    );
}

/// 分进程:app 经 `IDM_INTERNAL_URL` 拉 idm 的内部端点,两份报告并进同一个响应。
#[tokio::test]
async fn app_aggregates_idm_instance() {
    let idm = TestServer::start_mounted(Mount::Idm, |_| {}).await;
    // idm 进程上没有 admin 监控接口,只有内部端点
    expect(idm.anonymous().get(MONITORING).await, StatusCode::NOT_FOUND).await;
    let internal = expect_json(
        idm.anonymous().get("/internal/monitoring").await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(internal["role"], "idm");

    let config = Config {
        idm_internal_url: Some(idm.base.clone()),
        ..Config::default()
    };
    let app = TestServer::start_with(|state| {
        state.monitoring = MonitoringSetup::new(&config, Mount::App)
    })
    .await;
    let owner = app.login_admin(OWNER, PASSWORD).await;
    let report = expect_json(owner.get(MONITORING).await, StatusCode::OK).await;
    let roles: Vec<&str> = report["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["app", "idm"], "{report}");
    assert!(
        !issue_codes(&report, &["app", "idm"]).contains(&"instance_unreachable"),
        "{report}"
    );
    assert_eq!(report["instances"][1]["reachable"], true, "{report}");
}

/// idm 拉不到:页面照常出,只把那个实例标成不可达(原因是概括性的,不带原始错误)。
#[tokio::test]
async fn unreachable_idm_is_reported_not_fatal() {
    let config = Config {
        // 保留端口 9(discard),没人监听 → 连接失败
        idm_internal_url: Some("http://127.0.0.1:9".to_owned()),
        ..Config::default()
    };
    let app = TestServer::start_with(|state| {
        state.monitoring = MonitoringSetup::new(&config, Mount::App)
    })
    .await;
    let owner = app.login_admin(OWNER, PASSWORD).await;
    let report = expect_json(owner.get(MONITORING).await, StatusCode::OK).await;
    let idm = &report["instances"][1];
    assert_eq!(idm["role"], "idm", "{report}");
    assert_eq!(idm["reachable"], false, "{report}");
    assert!(
        idm["error"].as_str().is_some_and(|e| !e.is_empty()),
        "{report}"
    );
    assert_eq!(report["instances"][0]["reachable"], true);
    let assessment = &report["assessment"];
    assert_eq!(assessment["status"], "critical", "{assessment}");
    assert_eq!(issue_codes(&report, &["idm"]), ["instance_unreachable"]);
}

const HISTORY: &str = "/api/v1/admin/monitoring/history";
const LOGS: &str = "/api/v1/admin/monitoring/logs";
const GAUGES: &str = "/api/v1/admin/monitoring/gauges";
const PAGES: &str = "/api/v1/admin/monitoring/pages";
const PAGE_TIMINGS: &str = "/api/v1/public/page-timings";
const SERVER: &str = "/api/v1/admin/monitoring/server";
const DEPENDENCIES: &str = "/api/v1/admin/monitoring/dependencies";

fn minute(instance: &str, at: OffsetDateTime, requests: u64, errors_5xx: u64) -> MinuteRecord {
    let mut latency = Histogram::default();
    for _ in 0..requests {
        latency.record(12.0);
    }
    MinuteRecord {
        instance: instance.to_owned(),
        bucket: at,
        totals: PeriodTotals {
            requests,
            errors_5xx,
            latency,
            ..Default::default()
        },
        routes: vec![RouteTotals {
            method: "GET".into(),
            route: "/api/v1/frontend/widgets".into(),
            requests,
            errors_5xx,
            latency,
            ..Default::default()
        }],
        db_operations: vec![],
    }
}

fn log(severity: Severity, body: &str, request_id: Option<&str>, ago: Duration) -> LogEntry {
    LogEntry {
        timestamp: OffsetDateTime::now_utc() - ago,
        instance: "combined".into(),
        service: if body.contains("projector") {
            Service::Idm
        } else {
            Service::App
        },
        severity,
        target: "baserust::test".into(),
        body: body.into(),
        request_id: request_id.map(str::to_owned),
        method: None,
        route: None,
        status: None,
        duration_ms: None,
        attributes: Default::default(),
    }
}

async fn server_with(store: Arc<MemoryOpsStore>) -> TestServer {
    TestServer::start_with(|state| {
        state.monitoring = MonitoringSetup::default().with_store(store);
    })
    .await
}

/// 历史与日志同样只给 ops:read。
#[tokio::test]
async fn history_and_logs_require_ops_read() {
    let server = TestServer::start().await;
    let admin = server.login_admin(ADMIN, PASSWORD).await;
    let platform_admin_client = platform_admin(&server);
    for path in [HISTORY, GAUGES, PAGES, SERVER, DEPENDENCIES, LOGS] {
        expect(server.anonymous().get(path).await, StatusCode::UNAUTHORIZED).await;
        expect(admin.get(path).await, StatusCode::FORBIDDEN).await;
        expect(platform_admin_client.get(path).await, StatusCode::FORBIDDEN).await;
    }
}

/// 历史:按范围重新分桶(24h = 5 分钟一点),合计与接口明细来自存储;内存存储标 persistent=false。
#[tokio::test]
async fn history_aggregates_stored_minutes() {
    let store = Arc::new(MemoryOpsStore::new());
    let base = minute_start(OffsetDateTime::now_utc()) - Duration::minutes(20);
    for minute_offset in 0..10 {
        store
            .record_minute(&minute(
                "combined",
                base + Duration::minutes(minute_offset),
                3,
                u64::from(minute_offset == 4),
            ))
            .await
            .unwrap();
    }
    let server = server_with(store).await;
    let owner = server.login_admin(OWNER, PASSWORD).await;

    let history = expect_json(owner.get(HISTORY).await, StatusCode::OK).await;
    assert_eq!(history["range"], "24h", "默认 24 小时");
    assert_eq!(history["step_secs"], 300);
    assert_eq!(history["persistent"], false);
    let me = &history["instances"][0];
    assert_eq!(me["role"], "combined");
    assert_eq!(me["traffic"]["requests"], 30);
    assert_eq!(me["traffic"]["errors_5xx"], 1);
    let sum: u64 = me["points"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["requests"].as_u64().unwrap())
        .sum();
    assert_eq!(sum, 30, "各点相加 = 合计");
    assert_eq!(me["routes"][0]["requests"], 30);

    let history = expect_json(
        owner.get(&format!("{HISTORY}?range=7d")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(history["step_secs"], 1800);
    expect(
        owner.get(&format!("{HISTORY}?range=2d")).await,
        StatusCode::BAD_REQUEST,
    )
    .await;
}

/// 一小时:一分钟一个点;对比的是前一天的同一小时,时间挪到和现在对齐。发版带来的进程启动不另外标。
#[tokio::test]
async fn the_last_hour_is_compared_with_yesterday() {
    let store = Arc::new(MemoryOpsStore::new());
    let base = minute_start(OffsetDateTime::now_utc()) - Duration::minutes(10);
    for (at, requests) in [(base, 5), (base - Duration::DAY, 7)] {
        store
            .record_minute(&minute("combined", at, requests, 0))
            .await
            .unwrap();
        store
            .record_gauges(
                at,
                &[GaugeReading {
                    gauge: Gauge::HostCpuPercent,
                    value: requests as f64,
                }],
            )
            .await
            .unwrap();
    }
    let marker = |minutes, kind| Marker {
        at: base + Duration::minutes(minutes),
        kind,
        label: "x".into(),
    };
    store
        .record_markers(&[
            marker(1, MarkerKind::Release),
            marker(2, MarkerKind::ProcessStarted),
        ])
        .await
        .unwrap();
    let server = server_with(store).await;
    let owner = server.login_admin(OWNER, PASSWORD).await;

    let history = expect_json(
        owner.get(&format!("{HISTORY}?range=1h")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(history["step_secs"], 60);
    let me = &history["instances"][0];
    assert_eq!(me["points"][0]["requests"], 5);
    assert_eq!(me["previous"][0]["requests"], 7);
    assert_eq!(me["points"][0]["at"], me["previous"][0]["at"]);
    assert_eq!(me["traffic"]["requests"], 5, "合计不含对比的那段");
    assert_eq!(history["markers"].as_array().unwrap().len(), 1);
    assert_eq!(history["markers"][0]["kind"], "release");

    let gauges = expect_json(
        owner.get(&format!("{GAUGES}?range=1h&group=server")).await,
        StatusCode::OK,
    )
    .await;
    let cpu = gauges["series"]
        .as_array()
        .unwrap()
        .iter()
        .find(|series| series["gauge"] == "host_cpu_percent")
        .unwrap();
    assert_eq!(cpu["points"].as_array().unwrap().len(), 1, "{cpu}");
    assert_eq!(cpu["points"][0]["value"], 5.0);
    assert_eq!(cpu["previous"][0]["value"], 7.0);
    assert_eq!(gauges["markers"].as_array().unwrap().len(), 1);
}

/// 服务器页:没配目录时说明没有;配了就把报告、备份原样带出来,并据此下结论。
#[tokio::test]
async fn server_report_comes_from_the_host_directory() {
    let server = TestServer::start().await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let report = expect_json(owner.get(SERVER).await, StatusCode::OK).await;
    assert_eq!(report["configured"], false);
    let dependencies = expect_json(owner.get(DEPENDENCIES).await, StatusCode::OK).await;
    assert!(dependencies["database"].is_null(), "内存模式没有数据库");

    let directory = env::temp_dir().join(format!("http-host-{}", Uuid::now_v7()));
    fs::create_dir_all(&directory).unwrap();
    let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
    fs::write(
        directory.join("host.json"),
        serde_json::json!({
            "at": now, "booted_at": now, "cpu_count": 4, "cpu_percent": 3.0,
            "memory_total_bytes": 100, "memory_used_bytes": 50,
            "network_received_bytes": 1, "network_sent_bytes": 2,
            "disk": { "total_bytes": 100, "used_bytes": 86, "available_bytes": 14 },
            "disk_usage": [{ "kind": "backups", "bytes": 38 }],
            "containers": [{
                "name": "pg", "state": "stopped", "started_at": now, "restarts": 0, "out_of_memory": false,
                "cpu_percent": null, "memory_bytes": null, "memory_limit_bytes": null
            }],
            "backup_time": "03:30"
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        directory.join("backups.jsonl"),
        format!(r#"{{"at":"{now}","scope":"full","succeeded":false,"duration_secs":7,"error":"no space"}}"#),
    )
    .unwrap();
    let watch = MonitoringWatch::new(Some(directory), None);
    watch
        .refresh(
            &MemoryOpsStore::new(),
            &Probes::default(),
            OffsetDateTime::now_utc(),
        )
        .await;
    let server = TestServer::start_with(|state| {
        state.monitoring = MonitoringSetup::default().with_watch(watch);
    })
    .await;
    let owner = server.login_admin(OWNER, PASSWORD).await;

    let report = expect_json(owner.get(SERVER).await, StatusCode::OK).await;
    assert_eq!(report["report"]["containers"][0]["state"], "stopped");
    assert_eq!(report["backups"][0]["error"], "no space");
    let monitoring = expect_json(owner.get(MONITORING).await, StatusCode::OK).await;
    let codes = issue_codes(&monitoring, &["server", "containers", "backups"]);
    assert_eq!(
        codes,
        ["container_down", "disk_nearly_full", "backup_failed"],
        "重的在前"
    );
    assert_eq!(monitoring["assessment"]["tightest"][0]["kind"], "disk");
}

/// 请求算在发出它的页面那一边:公共接口从后台页面调,记在后台。历史里两边各一条曲线、各一张接口表。
#[tokio::test]
async fn requests_are_split_by_the_page_that_sent_them() {
    let store = Arc::new(MemoryOpsStore::new());
    let at = minute_start(OffsetDateTime::now_utc()) - Duration::minutes(10);
    for (instance, requests, errors) in [
        ("combined", 12, 2),
        ("combined/frontend", 10, 0),
        ("combined/admin", 2, 2),
    ] {
        store
            .record_minute(&minute(instance, at, requests, errors))
            .await
            .unwrap();
    }
    let server = server_with(store).await;
    let owner = server.login_admin(OWNER, PASSWORD).await;
    expect(owner.get("/api/v1/frontend/auth/me").await, StatusCode::OK).await;
    let visitor = server.login(USER, PASSWORD).await;
    expect(
        visitor.get("/api/v1/frontend/auth/me").await,
        StatusCode::OK,
    )
    .await;

    let report = expect_json(owner.get(MONITORING).await, StatusCode::OK).await;
    for side in report["instances"][0]["sides"].as_array().unwrap() {
        let seen = routes(side);
        let of = |route: &str| seen.iter().any(|row| row.route == route);
        assert!(of("/api/v1/frontend/auth/me"), "{side}");
        assert_eq!(
            of("/api/v1/admin/auth/login"),
            side["audience"] == "admin",
            "{side}"
        );
    }

    let history = expect_json(
        owner.get(&format!("{HISTORY}?range=1h")).await,
        StatusCode::OK,
    )
    .await;
    let instances = history["instances"].as_array().unwrap();
    assert_eq!(instances.len(), 1, "两边的那份不算进程:{history}");
    assert_eq!(instances[0]["points"][0]["requests"], 12);
    let sides: Vec<Value> = instances[0]["sides"]
        .as_array()
        .unwrap()
        .iter()
        .map(|side| {
            json!([
                side["audience"],
                side["points"][0]["requests"],
                side["points"][0]["errors_5xx"],
                side["routes"][0]["requests"]
            ])
        })
        .collect();
    assert_eq!(
        sides,
        [json!(["frontend", 10, 0, 10]), json!(["admin", 2, 2, 2])]
    );
}

/// 在线人数:登录用户按前台、后台分开数,没登录的、系统所有者不算;读数能画成曲线。
#[tokio::test]
async fn online_users_are_counted_per_side_without_the_owner() {
    let mut setup = None;
    let server = TestServer::start_with(|state| {
        state.monitoring = MonitoringSetup::default().with_watch(
            MonitoringWatch::new(None, None).with_online_users(state.hidden_accounts.clone()),
        );
        setup = Some(state.monitoring.clone());
    })
    .await;
    let setup = setup.unwrap();
    let owner = server.login_admin(OWNER, PASSWORD).await;
    let report = expect_json(owner.get(MONITORING).await, StatusCode::OK).await;
    assert_eq!(report["online"], Value::Null, "还没数过");

    for identifier in [USER, ADMIN] {
        let visitor = server.login(identifier, PASSWORD).await;
        for _ in 0..2 {
            expect(
                visitor.get("/api/v1/frontend/auth/me").await,
                StatusCode::OK,
            )
            .await;
        }
    }
    let admin = server.login_admin(ADMIN, PASSWORD).await;
    expect(admin.get("/api/v1/admin/auth/me").await, StatusCode::OK).await;
    server.anonymous().get("/api/v1/frontend/auth/me").await;
    setup.store_active_users().await;
    let now = OffsetDateTime::now_utc();
    let refresh = async |at| {
        let watch = setup.watch().unwrap();
        watch.refresh(setup.store(), &Probes::default(), at).await;
        expect_json(owner.get(MONITORING).await, StatusCode::OK).await["online"].clone()
    };
    assert_eq!(refresh(now).await, json!({ "frontend": 2, "admin": 1 }));

    let gauges = expect_json(
        owner.get(&format!("{GAUGES}?group=users&range=1h")).await,
        StatusCode::OK,
    )
    .await;
    let latest = |nth: usize| gauges["series"][nth]["points"][0]["value"].clone();
    assert_eq!((latest(0), latest(1)), (json!(2.0), json!(1.0)));

    let later = now + Duration::minutes(6);
    assert_eq!(
        refresh(later).await,
        json!({ "frontend": 0, "admin": 0 }),
        "5 分钟没有请求就不算"
    );
}

/// 日志:时间倒序、级别 / 关键字 / 请求 id 过滤、offset 分页带总数;参数越界 422。
#[tokio::test]
async fn logs_filter_and_paginate() {
    let store = Arc::new(MemoryOpsStore::new());
    store
        .insert_logs(&[
            log(
                Severity::Warn,
                "慢请求:GET /a",
                Some("req-1"),
                Duration::minutes(3),
            ),
            log(
                Severity::Error,
                "数据库连接失败",
                Some("req-2"),
                Duration::minutes(2),
            ),
            log(Severity::Warn, "projector 重试", None, Duration::minutes(1)),
        ])
        .await
        .unwrap();
    let server = server_with(store).await;
    let owner = server.login_admin(OWNER, PASSWORD).await;

    let logs = expect_json(owner.get(LOGS).await, StatusCode::OK).await;
    assert_eq!(logs["page_info"]["total"], 3);
    let bodies: Vec<&str> = logs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["body"].as_str().unwrap())
        .collect();
    assert_eq!(
        bodies,
        ["projector 重试", "数据库连接失败", "慢请求:GET /a"],
        "新的在前"
    );

    let logs = expect_json(
        owner.get(&format!("{LOGS}?level=ERROR")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(logs["page_info"]["total"], 1);
    assert_eq!(logs["items"][0]["severity"], "ERROR");

    let logs = expect_json(
        owner.get(&format!("{LOGS}?request_id=req-1")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(logs["items"][0]["request_id"], "req-1");

    let logs = expect_json(
        owner.get(&format!("{LOGS}?q=PROJECTOR")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(logs["page_info"]["total"], 1, "关键字不区分大小写");

    let logs = expect_json(
        owner.get(&format!("{LOGS}?service=idm")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(logs["page_info"]["total"], 1);
    assert_eq!(logs["items"][0]["service"], "idm");
    let logs = expect_json(
        owner.get(&format!("{LOGS}?service=app")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(logs["page_info"]["total"], 2);

    let logs = expect_json(
        owner.get(&format!("{LOGS}?page=2&size=2")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(logs["items"].as_array().unwrap().len(), 1);
    assert_eq!(logs["page_info"]["total_pages"], 2);

    expect(
        owner.get(&format!("{LOGS}?size=0")).await,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    expect(
        owner.get(&format!("{LOGS}?size=500")).await,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
}

const CLIENT_ERRORS: &str = "/api/v1/public/client-errors";

/// 前端错误上报:免登录可报,进日志库归「web」;页面地址去掉 query;条数越界 422,kind 不认识 400。
#[tokio::test]
async fn client_errors_land_in_logs_as_web() {
    let store = Arc::new(MemoryOpsStore::new());
    let server = server_with(store).await;
    let body = serde_json::json!({
        "errors": [{
            "kind": "render",
            "message": "Cannot read properties of undefined (reading 'name')",
            "stack": "TypeError: ...\n    at UserRow (users.tsx:12:7)",
            "page": "/admin/users?token=secret",
            "release": "test-build"
        }]
    });
    expect(
        server.anonymous().post_json(CLIENT_ERRORS, &body).await,
        StatusCode::NO_CONTENT,
    )
    .await;

    let owner = server.login_admin(OWNER, PASSWORD).await;
    let logs = expect_json(
        owner.get(&format!("{LOGS}?service=web")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(logs["page_info"]["total"], 1);
    let item = &logs["items"][0];
    assert_eq!(item["service"], "web");
    assert_eq!(item["severity"], "ERROR");
    assert_eq!(item["route"], "/admin/users", "query 去掉了");
    assert_eq!(item["attributes"]["kind"], "render");
    assert_eq!(item["attributes"]["release"], "test-build");
    assert!(item["body"].as_str().unwrap().contains("reading 'name'"));
    let logs = expect_json(
        owner.get(&format!("{LOGS}?service=app")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(logs["page_info"]["total"], 0, "前端错误不混进 app");

    let one = serde_json::json!({"kind": "error", "message": "boom"});
    for count in [0, 11] {
        let batch = serde_json::json!({ "errors": vec![one.clone(); count] });
        expect(
            server.anonymous().post_json(CLIENT_ERRORS, &batch).await,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    }
    expect(
        server
            .anonymous()
            .post_json(
                CLIENT_ERRORS,
                &serde_json::json!({"errors": [{"kind": "nope", "message": "x"}]}),
            )
            .await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    // 请求体超过 64 KB:和别的接口一样回 400(统一错误体),不进日志
    expect(
        server.anonymous()
            .post_json(
                CLIENT_ERRORS,
                &serde_json::json!({"errors": [{"kind": "error", "message": "x".repeat(70 * 1024)}]}),
            )
            .await,
        StatusCode::BAD_REQUEST,
    )
    .await;
}

/// 页面打开时间:免登录可报,按页面汇总;报错按路由记在同一个页面下;不像路由模板的名字归「other」,越界的时间 422。
#[tokio::test]
async fn page_timings_and_errors_are_counted_by_page() {
    let server = server_with(Arc::new(MemoryOpsStore::new())).await;
    let visitor = server.anonymous();
    for (page, load_ms) in [
        ("/admin/users/$userId", 900.0),
        ("/admin/users/$userId", 900.0),
        ("/admin/users/<script>", 100.0),
    ] {
        let timing = serde_json::json!({ "page": page, "load_ms": load_ms });
        expect(
            visitor.post_json(PAGE_TIMINGS, &timing).await,
            StatusCode::NO_CONTENT,
        )
        .await;
    }
    for load_ms in [-1.0, 120_001.0] {
        let timing = serde_json::json!({ "page": "/", "load_ms": load_ms });
        expect(
            visitor.post_json(PAGE_TIMINGS, &timing).await,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    }
    let errors = serde_json::json!({
        "errors": [
            { "kind": "render", "message": "a", "route": "/admin/users/$userId" },
            { "kind": "error", "message": "b" }
        ]
    });
    expect(
        visitor.post_json(CLIENT_ERRORS, &errors).await,
        StatusCode::NO_CONTENT,
    )
    .await;

    let owner = server.login_admin(OWNER, PASSWORD).await;
    let report = expect_json(
        owner.get(&format!("{PAGES}?range=1h")).await,
        StatusCode::OK,
    )
    .await;
    let pages: Vec<(&str, u64, u64)> = report["pages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|page| {
            (
                page["page"].as_str().unwrap(),
                page["visits"].as_u64().unwrap(),
                page["errors"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(pages, [("/admin/users/$userId", 2, 1), ("other", 1, 0)]);
    let slowest = report["pages"][0]["p75_ms"].as_f64().unwrap();
    assert!((500.0..=1000.0).contains(&slowest), "{slowest}");
    assert_eq!(report["points"].as_array().unwrap().len(), 1, "{report}");
}
