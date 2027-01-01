//! 从监控数据得出结论:现在正不正常、有哪几件事要处理、各部分什么状态、哪样资源最紧张。
//!
//! 全是纯函数,门槛都在这个文件里。页面只管显示,不自己判断;以后做告警用的也是同一份结论。
//!
//! 「异常」= 用户已经受影响,或者马上会;「要注意」= 现在没事,放着不管会出事。

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::iter;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;

use super::active_users::Audience;
use super::database_report::DatabaseReport;
use super::histogram::Histogram;
use super::host_report::{BackupRun, BackupScope, ContainerState, HostRecords, HostReport};
use super::report::{InstanceReport, InstanceRole, RouteStats, SideTraffic};

/// 5xx 比例:超过就要注意 / 算异常。
const ERROR_RATE_WARNING: f64 = 0.01;
const ERROR_RATE_CRITICAL: f64 = 0.05;
/// 几分钟里的 5xx 不到这么多次,不下结论:请求少的时候一次出错比例就很高。
const ERRORS_NEEDED: u64 = 3;
/// 几分钟里没等到结果的请求不到这么多个,不下结论:总有人自己关页面。
const UNANSWERED_NEEDED: u64 = 5;
/// 95% 的请求快于它才算正常(毫秒)。
pub(super) const SLOW_MS: f64 = 1000.0;
/// 慢到这个程度,多数人已经不等了。
const SLOW_CRITICAL_MS: f64 = 5000.0;
/// 请求不到这么多,不判断快慢。
const REQUESTS_NEEDED: u64 = 20;
/// 页面打开:75% 的访问快于它才算正常(毫秒)。
const PAGE_SLOW_MS: f64 = 2500.0;
/// 最近一小时打开页面不到这么多次,不判断快慢。
const VISITS_NEEDED: u64 = 20;
/// 连接池用到几成要注意。
const POOL_WARNING: f64 = 0.8;
/// 事件积压多少条要注意。
const BACKLOG_WARNING: u64 = 1000;
/// 发件箱每秒轮询一次,这么久没动就是停了。
const OUTBOX_STALLED: Duration = Duration::minutes(1);
/// 服务器报告一分钟一份,这么久没有新的就是收集脚本停了。
const HOST_REPORT_STALE: Duration = Duration::minutes(5);
const DISK_WARNING: f64 = 0.8;
const DISK_CRITICAL: f64 = 0.92;
/// 照现在的速度,多少天之内写满要注意。
const DISK_DAYS_WARNING: f64 = 14.0;
const MEMORY_WARNING: f64 = 0.85;
const MEMORY_CRITICAL: f64 = 0.95;
/// CPU 连着几份报告都超过它才提:短时间跑满很正常(部署、备份)。
const CPU_WARNING_PERCENT: f64 = 85.0;
pub const CPU_REPORTS_NEEDED: usize = 5;
/// 容器异常重启过,这么久以内要注意。
const RESTART_REMEMBERED: Duration = Duration::hours(24);
/// 数据库连接数用到几成要注意。
const CONNECTIONS_WARNING: f64 = 0.8;
/// 等锁等了这么久才提(秒):一闪而过的等待很正常。
const LOCK_WAIT_WARNING: f64 = 5.0;
/// 等这么久,请求多半已经超时了。
const LOCK_WAIT_CRITICAL: f64 = 30.0;
/// 事务开着这么久不结束(秒):它占着的锁、挡着的清理都放不掉。
const TRANSACTION_WARNING: f64 = 300.0;
/// 每天备份一次,多给两小时。
const BACKUP_OVERDUE: Duration = Duration::hours(26);

/// 结论。从轻到重。
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    #[default]
    Ok,
    /// 要注意。
    Warning,
    /// 异常。
    Critical,
}

/// 系统的各个部分。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    /// 用户在浏览器里看到的。
    Web,
    /// 业务进程(单进程部署时就是整个后端)。
    App,
    /// 认证进程。
    Idm,
    Database,
    Redis,
    Nats,
    ObjectStorage,
    Server,
    Containers,
    Tasks,
    Backups,
}

/// 是件什么事。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IssueCode {
    /// 拉不到这个进程的数据。`subject` = 进程。
    InstanceUnreachable,
    /// 依赖连不上。`subject` = 依赖名,`detail` = 原因。
    DependencyDown,
    /// 5xx 太多。`subject` = 进程,`value` / `limit` = 比例,`detail` = 出错最多的接口。
    ErrorRateHigh,
    /// 响应慢。`subject` = 进程,`value` / `limit` = 毫秒。
    ResponseSlow,
    /// 有人等不到结果。`subject` = 进程,`value` = 几个请求,`detail` = 最多的接口。一个页面卡死时,别的请求都很快,
    /// 错误率和响应时间都看不出来。
    RequestsUnanswered,
    /// 页面打开慢。`value` / `limit` = 毫秒。
    PagesSlow,
    /// 连接池快满。`subject` = 库,`value` / `limit` = 连接数。
    PoolNearlyFull,
    /// 数据库连接数快到上限。`value` / `limit` = 连接数。
    ConnectionsHigh,
    /// 有请求在等锁。`value` = 几个,`since` = 最久的从什么时候开始等,`detail` = 被哪条语句挡住。
    LockWaiting,
    /// 有事务开了很久没结束。`value` / `limit` = 秒。
    TransactionTooLong,
    /// 事件积压。`subject` = 投影器,`value` / `limit` = 条数。
    BacklogHigh,
    /// 发件箱停了。`subject` = 来源,`value` / `limit` = 秒。
    OutboxStalled,
    /// 后台任务停着。`subject` = 任务。
    TaskStopped,
    /// 后台任务出错重启过。`subject` = 任务,`value` = 24 小时内几次。
    TaskRestarted,
    /// 服务器数据停了。`value` / `limit` = 秒;一次都没有过时 `value` 为空。
    HostReportStale,
    /// 磁盘快满。`value` / `limit` = 比例,`days_left` = 照现在的速度还有几天写满。
    DiskNearlyFull,
    /// 磁盘现在还够,但涨得快。字段同上。
    DiskFillingUp,
    /// 内存快满。`value` / `limit` = 比例。
    MemoryHigh,
    /// CPU 一直很忙。`value` / `limit` = 比例。
    CpuHigh,
    /// 容器没在正常跑。`subject` = 容器。
    ContainerDown,
    /// 容器异常重启过。`subject` = 容器,`value` = 次数。
    ContainerRestarted,
    /// 容器因为内存超限被杀过。`subject` = 容器。
    ContainerOutOfMemory,
    /// 最近一次备份失败了。`since` = 那次的时间,`detail` = 原因。
    BackupFailed,
    /// 太久没有成功的备份。`since` = 最近一次成功的时间。
    BackupOverdue,
}

/// 一件要处理的事。文案由前端按 `code` 拼。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Issue {
    pub code: IssueCode,
    pub status: HealthStatus,
    pub part: Part,
    /// 前台还是后台的事;和哪边无关的为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<Audience>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_left: Option<f64>,
    /// 从什么时候开始的。
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub since: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Issue {
    fn new(code: IssueCode, status: HealthStatus, part: Part) -> Self {
        Self {
            code,
            status,
            part,
            audience: None,
            subject: None,
            value: None,
            limit: None,
            days_left: None,
            since: None,
            detail: None,
        }
    }

    fn on(mut self, audience: Audience) -> Self {
        self.audience = Some(audience);
        self
    }

    fn about(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    fn measured(mut self, value: f64, limit: f64) -> Self {
        self.value = Some(value);
        self.limit = Some(limit);
        self
    }

    fn since(mut self, since: Option<OffsetDateTime>) -> Self {
        self.since = since;
        self
    }

    fn because(mut self, detail: Option<String>) -> Self {
        self.detail = detail;
        self
    }
}

/// 某一部分的状态 = 它名下最重的那件事。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PartStatus {
    pub part: Part,
    pub status: HealthStatus,
}

/// 哪种资源。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Disk,
    Memory,
    Cpu,
    ConnectionPool,
    DatabaseConnections,
}

/// 一种资源用了多少。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ResourceUse {
    pub kind: ResourceKind,
    /// 连接池:哪个库。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// 用掉的比例(0~1)。
    pub ratio: f64,
    /// 到几成要注意(0~1)。
    pub limit: f64,
}

/// 下结论要看的东西。
#[derive(Clone, Debug)]
pub struct Evidence<'a> {
    pub now: OffsetDateTime,
    pub instances: &'a [InstanceReport],
    /// 空 = 没配服务器报告的目录(本地开发),不评服务器和备份。
    pub host: Option<&'a HostRecords>,
    /// 空 = 没配 ops 数据库,或者还没查到。
    pub database: Option<&'a DatabaseReport>,
    /// 最近一小时打开页面用的时间,前台后台分开。空 = 没有人访问,或者前端没上报。
    pub pages: &'a BTreeMap<Audience, Histogram>,
    /// 最近几份服务器报告里的 CPU 占用,新的在后。
    pub recent_cpu: &'a [f64],
    /// 照最近几天的速度,磁盘还有几天写满。空 = 没在涨,或者数据还不够。
    pub disk_days_left: Option<f64>,
}

/// 结论。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Assessment {
    pub status: HealthStatus,
    /// 重的在前。
    pub issues: Vec<Issue>,
    pub parts: Vec<PartStatus>,
    /// 离各自的提醒线最近的资源,近的在前,最多两个。
    pub tightest: Vec<ResourceUse>,
}

impl Assessment {
    #[must_use]
    pub fn new(evidence: &Evidence<'_>) -> Self {
        let mut issues = Vec::new();
        for instance in evidence.instances {
            push_instance_issues(&mut issues, instance, evidence.now);
        }
        for (audience, load) in evidence.pages {
            if load.total() >= VISITS_NEEDED
                && let Some(p75) = load.quantile(0.75)
                && p75 > PAGE_SLOW_MS
            {
                issues.push(
                    Issue::new(IssueCode::PagesSlow, HealthStatus::Warning, Part::Web)
                        .on(*audience)
                        .measured(p75, PAGE_SLOW_MS),
                );
            }
        }
        if let Some(database) = evidence.database {
            push_database_issues(&mut issues, database);
        }
        if let Some(records) = evidence.host {
            push_host_issues(&mut issues, records, evidence);
            push_backup_issues(&mut issues, records, evidence.now);
        }
        // 稳定排序:同样重的保持上面的先后。
        issues.sort_by_key(|issue| Reverse(issue.status));
        let parts = parts_of(evidence)
            .into_iter()
            .map(|part| PartStatus {
                part,
                status: issues
                    .iter()
                    .filter(|issue| issue.part == part)
                    .map(|issue| issue.status)
                    .max()
                    .unwrap_or_default(),
            })
            .collect();
        Self {
            status: issues
                .iter()
                .map(|issue| issue.status)
                .max()
                .unwrap_or_default(),
            issues,
            parts,
            tightest: tightest(evidence),
        }
    }
}

/// 进程归在哪一部分。单进程部署时认证也在里面,都算业务进程。
fn part_of(role: InstanceRole) -> Part {
    match role {
        InstanceRole::App | InstanceRole::Combined => Part::App,
        InstanceRole::Idm => Part::Idm,
    }
}

/// 依赖检查的名字 → 哪一部分。
fn part_of_dependency(name: &str) -> Part {
    match name {
        "redis" => Part::Redis,
        "nats" => Part::Nats,
        "object_storage" => Part::ObjectStorage,
        _ => Part::Database,
    }
}

/// 这套部署里有哪些部分(没用上的不列)。
fn parts_of(evidence: &Evidence<'_>) -> Vec<Part> {
    let mut parts = Vec::new();
    let mut add = |part| {
        if !parts.contains(&part) {
            parts.push(part);
        }
    };
    if !evidence.pages.is_empty() {
        add(Part::Web);
    }
    for instance in evidence.instances {
        add(part_of(instance.role));
    }
    for wanted in [Part::Database, Part::Redis, Part::Nats, Part::ObjectStorage] {
        let used = evidence
            .instances
            .iter()
            .flat_map(|instance| &instance.checks)
            .any(|check| part_of_dependency(&check.name) == wanted);
        if used {
            add(wanted);
        }
    }
    if evidence.host.is_some() {
        add(Part::Server);
        add(Part::Containers);
    }
    add(Part::Tasks);
    if evidence.host.is_some() {
        add(Part::Backups);
    }
    parts
}

fn push_instance_issues(issues: &mut Vec<Issue>, instance: &InstanceReport, now: OffsetDateTime) {
    let part = part_of(instance.role);
    let role = instance.role.as_str();
    if !instance.reachable {
        issues.push(
            Issue::new(IssueCode::InstanceUnreachable, HealthStatus::Critical, part)
                .about(role)
                .because(instance.error.clone()),
        );
        return;
    }
    for check in instance.checks.iter().filter(|check| !check.ok) {
        let status = if check.required {
            HealthStatus::Critical
        } else {
            HealthStatus::Warning
        };
        // 两个进程连的是同一个 Redis / NATS:一处断了只说一次。
        let known = issues.iter().any(|issue| {
            issue.code == IssueCode::DependencyDown
                && issue.subject.as_deref() == Some(check.name.as_str())
        });
        if !known {
            issues.push(
                Issue::new(
                    IssueCode::DependencyDown,
                    status,
                    part_of_dependency(&check.name),
                )
                .about(check.name.as_str())
                .because(check.error.clone()),
            );
        }
    }
    // 前台后台分开看:后台请求少,和前台混在一起,它全挂了也显不出来。
    for side in &instance.sides {
        push_traffic_issues(issues, instance.role, side);
    }
    for pool in &instance.pools {
        let limit = f64::from(pool.max) * POOL_WARNING;
        if pool.max > 0 && f64::from(pool.in_use) >= limit {
            issues.push(
                Issue::new(
                    IssueCode::PoolNearlyFull,
                    HealthStatus::Warning,
                    Part::Database,
                )
                .about(pool.name.as_str())
                .measured(f64::from(pool.in_use), f64::from(pool.max)),
            );
        }
    }
    for outbox in &instance.outbox {
        // 还没轮询过的不算:进程刚起来。
        let Some(last_poll_at) = outbox.last_poll_at else {
            continue;
        };
        if now - last_poll_at > OUTBOX_STALLED {
            issues.push(
                Issue::new(
                    IssueCode::OutboxStalled,
                    HealthStatus::Critical,
                    Part::Tasks,
                )
                .about(outbox.source.as_str())
                .measured(
                    (now - last_poll_at).as_seconds_f64(),
                    OUTBOX_STALLED.as_seconds_f64(),
                )
                .since(Some(last_poll_at)),
            );
        }
    }
    for projector in &instance.projectors {
        let pending = projector.pending.unwrap_or_default();
        if pending > BACKLOG_WARNING {
            issues.push(
                Issue::new(IssueCode::BacklogHigh, HealthStatus::Warning, Part::Tasks)
                    .about(projector.name.as_str())
                    .measured(pending as f64, BACKLOG_WARNING as f64),
            );
        }
    }
    for task in &instance.tasks {
        if !task.running {
            issues.push(
                Issue::new(IssueCode::TaskStopped, HealthStatus::Critical, Part::Tasks)
                    .about(task.name.as_str())
                    .since(task.last_run_at),
            );
        } else if task.restarts > 0 {
            let mut issue =
                Issue::new(IssueCode::TaskRestarted, HealthStatus::Warning, Part::Tasks)
                    .about(task.name.as_str())
                    .since(task.last_restart_at);
            issue.value = Some(task.restarts as f64);
            issues.push(issue);
        }
    }
}

fn name_of(route: Option<&RouteStats>) -> Option<String> {
    route.map(|route| format!("{} {}", route.method, route.route))
}

fn push_traffic_issues(issues: &mut Vec<Issue>, role: InstanceRole, side: &SideTraffic) {
    let part = part_of(role);
    let role = role.as_str();
    let traffic = &side.recent.traffic;
    let error_rate = traffic.errors_5xx as f64 / traffic.requests.max(1) as f64;
    if traffic.errors_5xx >= ERRORS_NEEDED && error_rate > ERROR_RATE_WARNING {
        let status = if error_rate > ERROR_RATE_CRITICAL {
            HealthStatus::Critical
        } else {
            HealthStatus::Warning
        };
        issues.push(
            Issue::new(IssueCode::ErrorRateHigh, status, part)
                .on(side.audience)
                .about(role)
                .measured(error_rate, ERROR_RATE_WARNING)
                .since(side.failing_since)
                .because(name_of(side.recent.most_failing.as_ref())),
        );
    }
    let unanswered = side.recent.unanswered;
    if unanswered >= UNANSWERED_NEEDED {
        let share = unanswered as f64 / traffic.requests.max(1) as f64;
        let status = if share > ERROR_RATE_CRITICAL {
            HealthStatus::Critical
        } else {
            HealthStatus::Warning
        };
        let mut issue = Issue::new(IssueCode::RequestsUnanswered, status, part)
            .on(side.audience)
            .about(role)
            .since(side.unanswered_since)
            .because(name_of(side.recent.most_unanswered.as_ref()));
        issue.value = Some(unanswered as f64);
        issues.push(issue);
    }
    let p95 = traffic.p95_ms.unwrap_or_default();
    if traffic.requests >= REQUESTS_NEEDED && p95 > SLOW_MS {
        issues.push(
            Issue::new(
                IssueCode::ResponseSlow,
                if p95 > SLOW_CRITICAL_MS {
                    HealthStatus::Critical
                } else {
                    HealthStatus::Warning
                },
                part,
            )
            .on(side.audience)
            .about(role)
            .measured(p95, SLOW_MS)
            .since(side.slow_since),
        );
    }
}

fn push_database_issues(issues: &mut Vec<Issue>, report: &DatabaseReport) {
    let connections = f64::from(report.connections);
    let max = f64::from(report.max_connections);
    if connections >= max * CONNECTIONS_WARNING && report.max_connections > 0 {
        issues.push(
            Issue::new(
                IssueCode::ConnectionsHigh,
                HealthStatus::Warning,
                Part::Database,
            )
            .measured(connections, max),
        );
    }
    if let Some(longest) = report.waiting.first()
        && longest.waited_seconds >= LOCK_WAIT_WARNING
    {
        let status = if longest.waited_seconds >= LOCK_WAIT_CRITICAL {
            HealthStatus::Critical
        } else {
            HealthStatus::Warning
        };
        let mut issue = Issue::new(IssueCode::LockWaiting, status, Part::Database)
            .since(Some(
                report.at - Duration::seconds_f64(longest.waited_seconds),
            ))
            .because(longest.blocked_by.clone());
        issue.value = Some(f64::from(report.lock_waiters));
        issues.push(issue);
    }
    let transaction = report.longest_transaction_seconds.unwrap_or_default();
    if transaction >= TRANSACTION_WARNING {
        issues.push(
            Issue::new(
                IssueCode::TransactionTooLong,
                HealthStatus::Warning,
                Part::Database,
            )
            .measured(transaction, TRANSACTION_WARNING)
            .since(Some(report.at - Duration::seconds_f64(transaction))),
        );
    }
}

fn push_host_issues(issues: &mut Vec<Issue>, records: &HostRecords, evidence: &Evidence<'_>) {
    let now = evidence.now;
    let Some(report) = &records.report else {
        issues.push(Issue::new(
            IssueCode::HostReportStale,
            HealthStatus::Warning,
            Part::Server,
        ));
        return;
    };
    if now - report.at > HOST_REPORT_STALE {
        issues.push(
            Issue::new(
                IssueCode::HostReportStale,
                HealthStatus::Warning,
                Part::Server,
            )
            .measured(
                (now - report.at).as_seconds_f64(),
                HOST_REPORT_STALE.as_seconds_f64(),
            )
            .since(Some(report.at)),
        );
        // 停更之前的读数说明不了现在。
        return;
    }
    push_disk_issues(issues, report, evidence.disk_days_left);
    let memory = report.memory_ratio();
    if memory >= MEMORY_WARNING {
        let status = if memory >= MEMORY_CRITICAL {
            HealthStatus::Critical
        } else {
            HealthStatus::Warning
        };
        issues.push(
            Issue::new(IssueCode::MemoryHigh, status, Part::Server)
                .measured(memory, MEMORY_WARNING),
        );
    }
    let busiest_least = evidence.recent_cpu.iter().copied().fold(f64::MAX, f64::min);
    if evidence.recent_cpu.len() >= CPU_REPORTS_NEEDED && busiest_least >= CPU_WARNING_PERCENT {
        issues.push(
            Issue::new(IssueCode::CpuHigh, HealthStatus::Warning, Part::Server)
                .measured(busiest_least / 100.0, CPU_WARNING_PERCENT / 100.0),
        );
    }
    for container in &report.containers {
        let about = |code, status| {
            Issue::new(code, status, Part::Containers).about(container.name.as_str())
        };
        let recently = now - container.started_at < RESTART_REMEMBERED;
        match container.state {
            ContainerState::Restarting | ContainerState::Stopped | ContainerState::Unhealthy => {
                issues.push(about(IssueCode::ContainerDown, HealthStatus::Critical));
            }
            ContainerState::Running if container.out_of_memory && recently => {
                issues.push(
                    about(IssueCode::ContainerOutOfMemory, HealthStatus::Warning)
                        .since(Some(container.started_at)),
                );
            }
            ContainerState::Running if container.restarts > 0 && recently => {
                let mut issue = about(IssueCode::ContainerRestarted, HealthStatus::Warning)
                    .since(Some(container.started_at));
                issue.value = Some(f64::from(container.restarts));
                issues.push(issue);
            }
            ContainerState::Running => {}
        }
    }
}

fn push_disk_issues(issues: &mut Vec<Issue>, report: &HostReport, days_left: Option<f64>) {
    let used = report.disk.used_ratio();
    let filling = days_left.is_some_and(|days| days < DISK_DAYS_WARNING);
    let (code, status) = if used >= DISK_CRITICAL {
        (IssueCode::DiskNearlyFull, HealthStatus::Critical)
    } else if used >= DISK_WARNING {
        (IssueCode::DiskNearlyFull, HealthStatus::Warning)
    } else if filling {
        (IssueCode::DiskFillingUp, HealthStatus::Warning)
    } else {
        return;
    };
    let mut issue = Issue::new(code, status, Part::Server).measured(used, DISK_WARNING);
    issue.days_left = days_left;
    issues.push(issue);
}

fn push_backup_issues(issues: &mut Vec<Issue>, records: &HostRecords, now: OffsetDateTime) {
    let scheduled = records
        .report
        .as_ref()
        .is_some_and(|report| report.backup_time.is_some());
    if !scheduled {
        return;
    }
    let mut full = records
        .backups
        .iter()
        .filter(|run| run.scope == BackupScope::Full);
    // 一次记录都没有:刚装上,下结论还早。
    let Some(latest) = full.next() else {
        return;
    };
    let last_good = iter::once(latest)
        .chain(full)
        .find(|run| run.succeeded)
        .map(|run: &BackupRun| run.at);
    if !latest.succeeded {
        issues.push(
            Issue::new(
                IssueCode::BackupFailed,
                HealthStatus::Warning,
                Part::Backups,
            )
            .since(Some(latest.at))
            .because(latest.error.clone()),
        );
    } else if last_good.is_some_and(|at| now - at > BACKUP_OVERDUE) {
        issues.push(
            Issue::new(
                IssueCode::BackupOverdue,
                HealthStatus::Warning,
                Part::Backups,
            )
            .since(last_good),
        );
    }
}

fn tightest(evidence: &Evidence<'_>) -> Vec<ResourceUse> {
    let mut resources: Vec<ResourceUse> = evidence
        .instances
        .iter()
        .flat_map(|instance| &instance.pools)
        .filter(|pool| pool.max > 0)
        .map(|pool| ResourceUse {
            kind: ResourceKind::ConnectionPool,
            subject: Some(pool.name.clone()),
            ratio: f64::from(pool.in_use) / f64::from(pool.max),
            limit: POOL_WARNING,
        })
        .collect();
    if let Some(database) = evidence
        .database
        .filter(|database| database.max_connections > 0)
    {
        resources.push(ResourceUse {
            kind: ResourceKind::DatabaseConnections,
            subject: None,
            ratio: f64::from(database.connections) / f64::from(database.max_connections),
            limit: CONNECTIONS_WARNING,
        });
    }
    if let Some(report) = evidence.host.and_then(|records| records.report.as_ref()) {
        let mut add = |kind, ratio, limit| {
            resources.push(ResourceUse {
                kind,
                subject: None,
                ratio,
                limit,
            });
        };
        add(ResourceKind::Disk, report.disk.used_ratio(), DISK_WARNING);
        add(ResourceKind::Memory, report.memory_ratio(), MEMORY_WARNING);
        if let Some(cpu) = report.cpu_percent {
            add(ResourceKind::Cpu, cpu / 100.0, CPU_WARNING_PERCENT / 100.0);
        }
    }
    resources.sort_by(|a, b| (b.ratio / b.limit).total_cmp(&(a.ratio / a.limit)));
    resources.truncate(2);
    resources
}

/// 照这段时间的速度,还有几天写满。`used` = 各时刻用了多少字节(时间升序)。
///
/// 用最小二乘的斜率,不用头尾两点相减:清理旧备份、旧镜像会让某一点突然掉下去。不到两天的数据不猜。
#[must_use]
pub fn days_until_full(used: &[(OffsetDateTime, f64)], available: f64) -> Option<f64> {
    let (first, last) = (used.first()?, used.last()?);
    if last.0 - first.0 < Duration::days(2) {
        return None;
    }
    let days = |at: OffsetDateTime| (at - first.0).as_seconds_f64() / 86_400.0;
    let count = used.len() as f64;
    let mean_day = used.iter().map(|(at, _)| days(*at)).sum::<f64>() / count;
    let mean_used = used.iter().map(|(_, bytes)| bytes).sum::<f64>() / count;
    let covariance: f64 = used
        .iter()
        .map(|(at, bytes)| (days(*at) - mean_day) * (bytes - mean_used))
        .sum();
    let variance: f64 = used
        .iter()
        .map(|(at, _)| (days(*at) - mean_day).powi(2))
        .sum();
    let per_day = covariance / variance;
    (per_day > 0.0).then(|| available / per_day)
}

#[cfg(test)]
#[path = "assessment_tests.rs"]
mod tests;
