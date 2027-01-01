use super::super::database_report::LockWait;
use super::super::host_report::{ContainerStatus, DiskSpace};
use super::super::report::{
    DependencyCheck, OutboxStatus, PoolStatus, ProjectorStatus, RecentTraffic, RouteStats,
    TaskStatus, TrafficSummary,
};
use super::*;

const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

fn instance(role: InstanceRole) -> InstanceReport {
    InstanceReport {
        reachable: true,
        error: None,
        ..InstanceReport::new_unreachable(role, String::new())
    }
}

fn report() -> HostReport {
    HostReport {
        at: NOW - Duration::seconds(30),
        booted_at: NOW - Duration::days(3),
        cpu_count: 4,
        cpu_percent: Some(10.0),
        memory_total_bytes: 100,
        memory_used_bytes: 50,
        network_received_bytes: None,
        network_sent_bytes: None,
        disk: DiskSpace {
            total_bytes: 100,
            used_bytes: 60,
            available_bytes: 40,
        },
        backup_disk: None,
        disk_usage: Vec::new(),
        containers: vec![container("pg")],
        backup_time: Some("03:30".into()),
    }
}

fn container(name: &str) -> ContainerStatus {
    ContainerStatus {
        name: name.into(),
        state: ContainerState::Running,
        started_at: NOW - Duration::days(3),
        restarts: 0,
        out_of_memory: false,
        cpu_percent: None,
        memory_bytes: None,
        memory_limit_bytes: None,
    }
}

fn backup(hours_ago: i64, succeeded: bool) -> BackupRun {
    BackupRun {
        at: NOW - Duration::hours(hours_ago),
        scope: BackupScope::Full,
        succeeded,
        duration_seconds: 60,
        bytes: succeeded.then_some(1),
        error: (!succeeded).then(|| "no space".into()),
    }
}

fn records(report: HostReport) -> HostRecords {
    HostRecords {
        report: Some(report),
        backups: vec![backup(5, true)],
        releases: Vec::new(),
    }
}

fn assess(instances: &[InstanceReport], host: Option<&HostRecords>) -> Assessment {
    Assessment::new(&Evidence {
        now: NOW,
        instances,
        host,
        database: None,
        pages: &BTreeMap::new(),
        recent_cpu: &[],
        disk_days_left: None,
    })
}

fn codes(assessment: &Assessment) -> Vec<(IssueCode, HealthStatus)> {
    assessment
        .issues
        .iter()
        .map(|issue| (issue.code, issue.status))
        .collect()
}

fn host_codes(report: HostReport) -> Vec<(IssueCode, HealthStatus)> {
    codes(&assess(&[], Some(&records(report))))
}

fn side(audience: Audience, traffic: TrafficSummary) -> SideTraffic {
    SideTraffic {
        audience,
        recent: RecentTraffic {
            traffic,
            ..Default::default()
        },
        routes: Vec::new(),
        failing_since: None,
        unanswered_since: None,
        slow_since: None,
    }
}

fn with_errors(requests: u64, errors_5xx: u64) -> InstanceReport {
    let mut failing = instance(InstanceRole::App);
    let traffic = TrafficSummary {
        requests,
        errors_5xx,
        ..Default::default()
    };
    failing.sides = vec![side(Audience::Frontend, traffic)];
    failing
}

#[test]
fn all_quiet() {
    let healthy = records(report());
    let assessment = assess(
        &[instance(InstanceRole::App), instance(InstanceRole::Idm)],
        Some(&healthy),
    );
    assert_eq!(assessment.status, HealthStatus::Ok);
    assert_eq!(assessment.issues, []);
    let parts: Vec<Part> = assessment.parts.iter().map(|part| part.part).collect();
    assert_eq!(
        parts,
        [
            Part::App,
            Part::Idm,
            Part::Server,
            Part::Containers,
            Part::Tasks,
            Part::Backups
        ],
        "没用上的依赖不列"
    );
    assert_eq!(assessment.tightest[0].kind, ResourceKind::Disk);
}

#[test]
fn without_a_host_directory_the_server_is_not_judged() {
    let assessment = assess(&[instance(InstanceRole::Combined)], None);
    let parts: Vec<Part> = assessment.parts.iter().map(|part| part.part).collect();
    assert_eq!(parts, [Part::App, Part::Tasks]);
    assert_eq!(assessment.status, HealthStatus::Ok);
}

#[test]
fn error_rate_needs_enough_errors() {
    let of = |requests, errors| codes(&assess(&[with_errors(requests, errors)], None));
    assert_eq!(of(4, 2), [], "一两次出错不下结论");
    assert_eq!(of(300, 3), [], "刚好 1% 不算");
    assert_eq!(
        of(299, 3),
        [(IssueCode::ErrorRateHigh, HealthStatus::Warning)]
    );
    assert_eq!(
        of(60, 3),
        [(IssueCode::ErrorRateHigh, HealthStatus::Warning)],
        "刚好 5% 还不算异常"
    );
    assert_eq!(
        of(59, 3),
        [(IssueCode::ErrorRateHigh, HealthStatus::Critical)]
    );
}

#[test]
fn an_error_issue_says_where_and_since_when() {
    let mut failing = with_errors(10, 5);
    failing.sides[0].recent.most_failing = Some(RouteStats {
        method: "POST".into(),
        route: "/x".into(),
        requests: 5,
        errors_4xx: 0,
        errors_5xx: 5,
        p50_ms: None,
        p95_ms: None,
    });
    failing.sides[0].failing_since = Some(NOW - Duration::seconds(600));
    let assessment = assess(&[failing], None);
    let issue = &assessment.issues[0];
    assert_eq!(issue.detail.as_deref(), Some("POST /x"));
    assert_eq!(issue.since, Some(NOW - Duration::seconds(600)));
    assert_eq!(issue.value, Some(0.5));
    assert_eq!(issue.audience, Some(Audience::Frontend));
}

/// 一个页面卡死、别的都很快:错误率和响应时间正常,但有人等不到结果。
#[test]
fn a_stuck_page_is_noticed_while_everything_else_is_fast() {
    let of = |requests, unanswered| {
        let mut app = instance(InstanceRole::App);
        let traffic = TrafficSummary {
            requests,
            p95_ms: Some(10.0),
            ..Default::default()
        };
        let mut admin = side(Audience::Admin, traffic);
        admin.recent.unanswered = unanswered;
        app.sides = vec![admin];
        codes(&assess(&[app], None))
    };
    assert_eq!(of(100, 4), [], "总有人自己关页面");
    assert_eq!(
        of(100, 5),
        [(IssueCode::RequestsUnanswered, HealthStatus::Warning)]
    );
    assert_eq!(
        of(99, 5),
        [(IssueCode::RequestsUnanswered, HealthStatus::Critical)]
    );
}

/// 后台请求少:和前台混在一起算,它全挂了也才 1%。
#[test]
fn a_broken_admin_is_not_hidden_by_the_frontend() {
    let mut app = with_errors(990, 0);
    let broken = TrafficSummary {
        requests: 10,
        errors_5xx: 10,
        ..Default::default()
    };
    app.sides.push(side(Audience::Admin, broken));
    let assessment = assess(&[app], None);
    let [issue] = assessment.issues.as_slice() else {
        panic!("{:?}", assessment.issues);
    };
    assert_eq!(
        (issue.code, issue.status, issue.audience),
        (
            IssueCode::ErrorRateHigh,
            HealthStatus::Critical,
            Some(Audience::Admin)
        )
    );
}

#[test]
fn slow_responses_need_enough_requests() {
    let of = |requests, p95| {
        let mut slow = instance(InstanceRole::App);
        let traffic = TrafficSummary {
            requests,
            p95_ms: Some(p95),
            ..Default::default()
        };
        slow.sides = vec![side(Audience::Admin, traffic)];
        codes(&assess(&[slow], None))
    };
    assert_eq!(of(19, 5000.0), []);
    assert_eq!(of(20, 1000.0), []);
    assert_eq!(
        of(20, 1000.1),
        [(IssueCode::ResponseSlow, HealthStatus::Warning)]
    );
    assert_eq!(
        of(20, 5000.1),
        [(IssueCode::ResponseSlow, HealthStatus::Critical)]
    );
}

#[test]
fn one_broken_dependency_is_reported_once() {
    let check = |name: &str, required| DependencyCheck {
        name: name.into(),
        ok: false,
        required,
        latency_ms: 0,
        error: Some("超时".into()),
    };
    let mut app = instance(InstanceRole::App);
    app.checks = vec![check("redis", false), check("db_app", true)];
    let mut idm = instance(InstanceRole::Idm);
    idm.checks = vec![check("redis", false)];
    let assessment = assess(&[app, idm], None);
    assert_eq!(
        codes(&assessment),
        [
            (IssueCode::DependencyDown, HealthStatus::Critical),
            (IssueCode::DependencyDown, HealthStatus::Warning)
        ],
        "重的在前"
    );
    let of = |wanted| {
        assessment
            .parts
            .iter()
            .find(|part| part.part == wanted)
            .unwrap()
            .status
    };
    assert_eq!(of(Part::Redis), HealthStatus::Warning);
    assert_eq!(of(Part::Database), HealthStatus::Critical);
    assert_eq!(of(Part::App), HealthStatus::Ok);
}

#[test]
fn an_unreachable_process_is_critical() {
    let gone = InstanceReport::new_unreachable(InstanceRole::Idm, "超时".into());
    let assessment = assess(&[gone], None);
    assert_eq!(
        codes(&assessment),
        [(IssueCode::InstanceUnreachable, HealthStatus::Critical)]
    );
    assert_eq!(assessment.issues[0].part, Part::Idm);
}

#[test]
fn pools_backlogs_and_the_outbox() {
    let of = |in_use, pending, silent_seconds| {
        let mut busy = instance(InstanceRole::App);
        busy.pools = vec![PoolStatus {
            name: "app".into(),
            size: 20,
            idle: 20 - in_use,
            in_use,
            max: 20,
        }];
        busy.projectors = vec![ProjectorStatus {
            name: "search".into(),
            processed: 0,
            failed: 0,
            last_lag_ms: None,
            pending: Some(pending),
            ack_pending: None,
        }];
        busy.outbox = vec![OutboxStatus {
            source: "app".into(),
            published: 0,
            failures: 0,
            last_batch: 0,
            last_poll_at: Some(NOW - Duration::seconds(silent_seconds)),
        }];
        codes(&assess(&[busy], None))
    };
    assert_eq!(of(15, 1000, 60), []);
    assert_eq!(
        of(16, 1001, 61),
        [
            (IssueCode::OutboxStalled, HealthStatus::Critical),
            (IssueCode::PoolNearlyFull, HealthStatus::Warning),
            (IssueCode::BacklogHigh, HealthStatus::Warning)
        ]
    );
}

#[test]
fn tasks_that_stopped_or_restarted() {
    let of = |running, restarts| {
        let mut worker = instance(InstanceRole::App);
        worker.tasks = vec![TaskStatus {
            name: "table_retention".into(),
            running,
            restarts,
            last_restart_at: None,
            last_run_at: None,
            last_count: None,
        }];
        codes(&assess(&[worker], None))
    };
    assert_eq!(of(true, 0), []);
    assert_eq!(
        of(true, 1),
        [(IssueCode::TaskRestarted, HealthStatus::Warning)]
    );
    assert_eq!(
        of(false, 3),
        [(IssueCode::TaskStopped, HealthStatus::Critical)]
    );
}

#[test]
fn disk_thresholds_and_forecast() {
    let of = |used_bytes: u64, days_left| {
        let mut full = report();
        full.disk = DiskSpace {
            total_bytes: 1000,
            used_bytes,
            available_bytes: 1000 - used_bytes,
        };
        let host = records(full);
        codes(&Assessment::new(&Evidence {
            now: NOW,
            instances: &[],
            host: Some(&host),
            database: None,
            pages: &BTreeMap::new(),
            recent_cpu: &[],
            disk_days_left: days_left,
        }))
    };
    assert_eq!(of(799, None), []);
    assert_eq!(of(799, Some(14.0)), []);
    assert_eq!(
        of(500, Some(13.9)),
        [(IssueCode::DiskFillingUp, HealthStatus::Warning)]
    );
    assert_eq!(
        of(800, None),
        [(IssueCode::DiskNearlyFull, HealthStatus::Warning)]
    );
    assert_eq!(
        of(920, Some(1.0)),
        [(IssueCode::DiskNearlyFull, HealthStatus::Critical)]
    );
}

#[test]
fn memory_and_cpu() {
    let with_memory = |used| HostReport {
        memory_used_bytes: used,
        ..report()
    };
    assert_eq!(host_codes(with_memory(84)), []);
    assert_eq!(
        host_codes(with_memory(85)),
        [(IssueCode::MemoryHigh, HealthStatus::Warning)]
    );
    assert_eq!(
        host_codes(with_memory(95)),
        [(IssueCode::MemoryHigh, HealthStatus::Critical)]
    );
    let host = records(report());
    let busy = |recent_cpu: &[f64]| {
        codes(&Assessment::new(&Evidence {
            now: NOW,
            instances: &[],
            host: Some(&host),
            database: None,
            pages: &BTreeMap::new(),
            recent_cpu,
            disk_days_left: None,
        }))
    };
    assert_eq!(busy(&[99.0; 4]), [], "还不够久");
    assert_eq!(busy(&[99.0, 99.0, 84.0, 99.0, 99.0]), [], "中间歇过");
    assert_eq!(
        busy(&[85.0; 5]),
        [(IssueCode::CpuHigh, HealthStatus::Warning)]
    );
}

#[test]
fn a_silent_host_is_not_judged_by_old_numbers() {
    let mut old = report();
    old.at = NOW - Duration::seconds(301);
    old.memory_used_bytes = 99;
    assert_eq!(
        host_codes(old),
        [(IssueCode::HostReportStale, HealthStatus::Warning)]
    );
    let nothing = HostRecords::default();
    assert_eq!(
        codes(&assess(&[], Some(&nothing))),
        [(IssueCode::HostReportStale, HealthStatus::Warning)]
    );
}

#[test]
fn containers() {
    let of = |change: fn(&mut ContainerStatus)| {
        let mut changed = report();
        change(&mut changed.containers[0]);
        host_codes(changed)
    };
    assert_eq!(
        of(|pg| pg.state = ContainerState::Unhealthy),
        [(IssueCode::ContainerDown, HealthStatus::Critical)]
    );
    assert_eq!(of(|pg| pg.restarts = 2), [], "三天前的事");
    assert_eq!(
        of(|pg| {
            pg.restarts = 2;
            pg.started_at = NOW - Duration::hours(23);
        }),
        [(IssueCode::ContainerRestarted, HealthStatus::Warning)]
    );
    assert_eq!(
        of(|pg| {
            pg.restarts = 1;
            pg.out_of_memory = true;
            pg.started_at = NOW - Duration::hours(1);
        }),
        [(IssueCode::ContainerOutOfMemory, HealthStatus::Warning)]
    );
}

#[test]
fn backups() {
    let of = |runs: Vec<BackupRun>, scheduled: bool| {
        let mut current = report();
        if !scheduled {
            current.backup_time = None;
        }
        codes(&assess(
            &[],
            Some(&HostRecords {
                backups: runs,
                ..records(current)
            }),
        ))
    };
    assert_eq!(of(vec![], true), [], "刚装上");
    assert_eq!(of(vec![backup(26, true)], true), []);
    assert_eq!(
        of(vec![backup(27, true)], true),
        [(IssueCode::BackupOverdue, HealthStatus::Warning)]
    );
    assert_eq!(of(vec![backup(27, true)], false), [], "没开定时备份");
    assert_eq!(
        of(vec![backup(2, false), backup(26, true)], true),
        [(IssueCode::BackupFailed, HealthStatus::Warning)]
    );
    let before_deploy = BackupRun {
        scope: BackupScope::DatabaseOnly,
        ..backup(1, true)
    };
    assert_eq!(
        of(vec![before_deploy, backup(30, true)], true),
        [(IssueCode::BackupOverdue, HealthStatus::Warning)],
        "部署前那份不含文件,不能顶替每日备份"
    );
}

#[test]
fn days_until_full_follows_the_trend() {
    let of = |days: i64, used: fn(f64) -> f64| {
        let samples: Vec<(OffsetDateTime, f64)> = (0..=days)
            .map(|day| (NOW + Duration::days(day), used(day as f64)))
            .collect();
        days_until_full(&samples, 100.0)
    };
    assert_eq!(of(1, |day| 10.0 * day), None, "数据不够");
    assert_eq!(of(7, |day| 50.0 + 10.0 * day), Some(10.0));
    assert_eq!(of(7, |_| 50.0), None, "没在涨");
    assert_eq!(of(7, |day| 50.0 - day), None);
    assert_eq!(days_until_full(&[], 100.0), None);
}

#[test]
fn the_database() {
    let of = |connections, waited: Option<f64>, transaction| {
        let report = DatabaseReport {
            at: NOW,
            sees_all_sessions: true,
            connections,
            max_connections: 100,
            lock_waiters: 14,
            longest_transaction_seconds: Some(transaction),
            cache_hit_ratio: None,
            size_bytes: 0,
            waiting: waited
                .map(|waited_seconds| LockWait {
                    query: "update a".into(),
                    waited_seconds,
                    blocked_by: Some("update b".into()),
                    blocker_transaction_seconds: None,
                })
                .into_iter()
                .collect(),
            largest_tables: Vec::new(),
            statements: None,
        };
        Assessment::new(&Evidence {
            now: NOW,
            instances: &[],
            host: None,
            database: Some(&report),
            pages: &BTreeMap::new(),
            recent_cpu: &[],
            disk_days_left: None,
        })
    };
    assert_eq!(codes(&of(79, Some(4.9), 299.0)), []);
    assert_eq!(
        codes(&of(80, Some(5.0), 300.0)),
        [
            (IssueCode::ConnectionsHigh, HealthStatus::Warning),
            (IssueCode::LockWaiting, HealthStatus::Warning),
            (IssueCode::TransactionTooLong, HealthStatus::Warning)
        ]
    );
    let stuck = of(1, Some(48.0), 49.0);
    assert_eq!(stuck.status, HealthStatus::Critical);
    assert_eq!(stuck.issues[0].since, Some(NOW - Duration::seconds(48)));
    assert_eq!(stuck.issues[0].detail.as_deref(), Some("update b"));
    assert_eq!(stuck.issues[0].value, Some(14.0));
}

#[test]
fn slow_pages_need_enough_visits() {
    let of = |visits: u64, millis: f64| {
        let mut load = Histogram::default();
        for _ in 0..visits {
            load.record(millis);
        }
        Assessment::new(&Evidence {
            now: NOW,
            instances: &[],
            host: None,
            database: None,
            pages: &BTreeMap::from([(Audience::Frontend, load)]),
            recent_cpu: &[],
            disk_days_left: None,
        })
    };
    assert_eq!(codes(&of(19, 9000.0)), []);
    assert_eq!(codes(&of(20, 2500.0)), []);
    let slow = of(20, 4000.0);
    assert_eq!(
        codes(&slow),
        [(IssueCode::PagesSlow, HealthStatus::Warning)]
    );
    assert_eq!(slow.parts[0].part, Part::Web);
}
