//! 监控报告的线格式(`GET /api/v1/admin/monitoring` 的响应体;idm 进程的 `/internal/monitoring` 也回 [`InstanceReport`])。
//! 同时 `Deserialize`:app 进程拉 idm 的报告后原样并进自己的响应。

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};

use super::active_users::{Audience, OnlineUsers};
use super::assessment::Assessment;
use super::gauge::Gauge;
use super::marker::Marker;
use super::store::{Service, Severity, Tier, UnknownLabel};

/// 实例角色。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstanceRole {
    /// 业务进程(生产分进程拓扑)。
    App,
    /// 认证进程(生产分进程拓扑)。
    Idm,
    /// 单进程同时挂 app + idm(本地开发)。
    Combined,
}

impl InstanceRole {
    /// 存储里的实例名。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            InstanceRole::App => "app",
            InstanceRole::Idm => "idm",
            InstanceRole::Combined => "combined",
        }
    }
}

impl FromStr for InstanceRole {
    type Err = UnknownLabel;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "app" => Ok(InstanceRole::App),
            "idm" => Ok(InstanceRole::Idm),
            "combined" => Ok(InstanceRole::Combined),
            _ => Err(UnknownLabel { kind: "instance" }),
        }
    }
}

/// 整体报告:每个进程一份。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct MonitoringReport {
    #[serde(with = "time::serde::rfc3339")]
    pub generated_at: OffsetDateTime,
    /// 结论:正不正常、有哪几件事要处理。
    pub assessment: Assessment,
    /// 在线人数:最近 5 分钟有请求的登录用户,不含系统所有者。空 = 还没数过,或者刚才没数成。
    pub online: Option<OnlineUsers>,
    pub instances: Vec<InstanceReport>,
}

/// 单个进程的监控数据。计数类字段(请求数、发布数…)都是**统计窗口内**的值:
/// 窗口 = 进程内存里保留的最近一段(默认 1 小时),进程刚启动时从启动算起。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct InstanceReport {
    pub role: InstanceRole,
    /// 拉取这个进程的报告是否成功(app 汇总 idm 时可能失败)。失败时其余字段为空值。
    pub reachable: bool,
    /// 拉取失败的原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub version: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(rename = "uptime_secs")]
    pub uptime_seconds: u64,
    /// 统计窗口长度(秒)。
    #[serde(rename = "window_secs")]
    pub window_seconds: u64,
    /// 历史曲线的采样间隔(秒)。
    #[serde(rename = "sample_interval_secs")]
    pub sample_interval_seconds: u64,
    /// 依赖检查(与 `/readyz` 同源)。
    pub checks: Vec<DependencyCheck>,
    pub process: ProcessStatus,
    /// 正在处理的请求数。
    pub in_flight: i64,
    pub pools: Vec<PoolStatus>,
    pub sse: Vec<SseStatus>,
    pub traffic: TrafficSummary,
    /// 最近几分钟的请求:判断「现在正不正常」看它,不看整个窗口。
    #[serde(default)]
    pub recent: RecentTraffic,
    /// 按接口(路由模板)统计,按请求数降序。
    pub routes: Vec<RouteStats>,
    /// 前台、后台分开的请求。
    #[serde(default)]
    pub sides: Vec<SideTraffic>,
    /// 按数据库操作(仓储方法)统计,按调用次数降序。
    pub db_operations: Vec<DbOperationStats>,
    pub outbox: Vec<OutboxStatus>,
    pub projectors: Vec<ProjectorStatus>,
    /// 后台任务,按名字升序。
    #[serde(default)]
    pub tasks: Vec<TaskStatus>,
    /// 历史曲线(每个点是一个采样间隔内的增量或当时的读数),时间升序。
    pub history: Vec<HistoryPoint>,
}

impl InstanceReport {
    /// 拉不到报告的进程:只带角色和原因。
    #[must_use]
    pub fn new_unreachable(role: InstanceRole, error: String) -> Self {
        Self {
            role,
            reachable: false,
            error: Some(error),
            version: String::new(),
            started_at: None,
            uptime_seconds: 0,
            window_seconds: 0,
            sample_interval_seconds: 0,
            checks: Vec::new(),
            process: ProcessStatus::default(),
            in_flight: 0,
            pools: Vec::new(),
            sse: Vec::new(),
            traffic: TrafficSummary::default(),
            recent: RecentTraffic::default(),
            routes: Vec::new(),
            sides: Vec::new(),
            db_operations: Vec::new(),
            outbox: Vec::new(),
            projectors: Vec::new(),
            tasks: Vec::new(),
            history: Vec::new(),
        }
    }
}

/// 单项依赖检查。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DependencyCheck {
    /// `db_app` / `db_idm` / `db_content` / `db_search` / `nats`。
    pub name: String,
    pub ok: bool,
    /// 挂了之后本进程还能不能接请求:`false` = 能,只是有些功能降级。
    #[serde(default = "required")]
    pub required: bool,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn required() -> bool {
    true
}

/// 进程资源(取不到的平台上为空)。
#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct ProcessStatus {
    /// 常驻内存(字节)。
    pub rss_bytes: Option<u64>,
    /// CPU 占用(百分比,按单核计,多核可超过 100)。最近一个采样间隔的均值。
    pub cpu_percent: Option<f64>,
    pub threads: Option<u64>,
    #[serde(rename = "open_fds")]
    pub open_file_descriptors: Option<u64>,
}

/// 数据库连接池。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PoolStatus {
    /// schema 名(app / idm / content / search)。
    pub name: String,
    pub size: u32,
    pub idle: u32,
    pub in_use: u32,
    pub max: u32,
}

/// SSE 推送流的在线连接数。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SseStatus {
    pub stream: String,
    pub connections: i64,
}

/// 窗口内的请求汇总。
#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct TrafficSummary {
    pub requests: u64,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
}

/// 最近几分钟的请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct RecentTraffic {
    /// 统计了多长时间(秒);进程刚启动时比平时短。
    #[serde(rename = "window_secs")]
    pub window_seconds: u64,
    pub traffic: TrafficSummary,
    /// 5xx 最多的接口。没有 5xx 时为空。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most_failing: Option<RouteStats>,
    /// 等了一秒以上也没有结果的:用户等不及走了,或者服务端超时。
    #[serde(default)]
    pub unanswered: u64,
    /// 没等到结果最多的接口。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most_unanswered: Option<RouteStats>,
}

/// 一个进程里前台或后台的请求。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SideTraffic {
    pub audience: Audience,
    pub recent: RecentTraffic,
    pub routes: Vec<RouteStats>,
    /// 这一轮 5xx 从什么时候开始;最近没有就为空。
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub failing_since: Option<OffsetDateTime>,
    /// 这一轮没等到结果从什么时候开始。
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub unanswered_since: Option<OffsetDateTime>,
    /// 这一轮变慢从什么时候开始。
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub slow_since: Option<OffsetDateTime>,
}

/// 单个接口的统计。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct RouteStats {
    pub method: String,
    /// 路由模板(如 `/api/v1/frontend/widgets/{id}`);没匹配上任何路由的请求记为 `unmatched`。
    pub route: String,
    pub requests: u64,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
}

/// 单个数据库操作的统计(来自仓储方法上的 `pg.*` span)。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DbOperationStats {
    /// 如 `pg.widgets.list`。
    pub name: String,
    pub calls: u64,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
}

/// outbox relay(把发件箱里的事件发到 JetStream)。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct OutboxStatus {
    /// 来源 schema(idm / app)。
    pub source: String,
    pub published: u64,
    pub failures: u64,
    /// 最近一轮取到的条数(持续等于批大小 = 有积压)。
    pub last_batch: u64,
    /// 最近一次轮询成功的时间;长时间不动 = relay 卡住。
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_poll_at: Option<OffsetDateTime>,
}

/// projector(消费 JetStream 事件写读模型)。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProjectorStatus {
    pub name: String,
    pub processed: u64,
    pub failed: u64,
    /// 最近一条消息从发布到处理完的延迟(毫秒)。
    pub last_lag_ms: Option<f64>,
    /// 还没投递给它的消息数(积压)。
    pub pending: Option<u64>,
    /// 已投递、还没确认的消息数。
    pub ack_pending: Option<u64>,
}

/// 一个后台任务(清理、投影、采样……)。同名的几个合成一行。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TaskStatus {
    pub name: String,
    /// `false` = 出错停下了,正等着重启。
    pub running: bool,
    /// 最近 24 小时出错重启过几次。
    pub restarts: u64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_restart_at: Option<OffsetDateTime>,
    /// 最近一次干完活的时间。空 = 启动以来还没干过,或者这个任务不上报。
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_run_at: Option<OffsetDateTime>,
    /// 最近一次处理了多少条。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_count: Option<u64>,
}

/// 历史曲线上的一个点。
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct HistoryPoint {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub requests: u64,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    pub p95_ms: Option<f64>,
    /// 并发数:这一格里同时在处理的请求最多有几个。
    pub in_flight: i64,
    pub db_calls: u64,
    pub db_p95_ms: Option<f64>,
    pub pool_in_use: u64,
    pub pool_max: u64,
    pub sse_connections: i64,
    pub outbox_published: u64,
    pub projector_processed: u64,
    pub projector_pending: u64,
    pub rss_bytes: Option<u64>,
    pub cpu_percent: Option<f64>,
}

// ── 历史 ──

/// 历史时间范围。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum HistoryRange {
    #[serde(rename = "1h")]
    Hour,
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
    #[serde(rename = "90d")]
    Quarter,
    #[serde(rename = "1y")]
    Year,
}

impl HistoryRange {
    /// 范围的总长度(从现在往回算)。
    #[must_use]
    pub fn duration(self) -> Duration {
        match self {
            HistoryRange::Hour => Duration::HOUR,
            HistoryRange::Day => Duration::hours(24),
            HistoryRange::Week => Duration::days(7),
            HistoryRange::Month => Duration::days(30),
            HistoryRange::Quarter => Duration::days(90),
            HistoryRange::Year => Duration::days(365),
        }
    }

    /// 曲线上一个点代表多长时间(一小时 60 个点,其余约 300~370 个)。
    #[must_use]
    pub fn step(self) -> Duration {
        match self {
            HistoryRange::Hour => Duration::MINUTE,
            HistoryRange::Day => Duration::minutes(5),
            HistoryRange::Week => Duration::minutes(30),
            HistoryRange::Month => Duration::hours(2),
            HistoryRange::Quarter => Duration::hours(6),
            HistoryRange::Year => Duration::days(1),
        }
    }

    /// 和多久以前的同样一段比。一小时和前一天的同一小时比(流量一天里起伏大,和上一小时比说明不了什么),其余和紧挨着的上一段比。
    #[must_use]
    pub fn compared_with(self) -> Duration {
        match self {
            HistoryRange::Hour => Duration::DAY,
            HistoryRange::Day
            | HistoryRange::Week
            | HistoryRange::Month
            | HistoryRange::Quarter
            | HistoryRange::Year => self.duration(),
        }
    }

    /// 从哪一层读:7 天以内读分钟级(保留 15 天),更长读小时级。
    #[must_use]
    pub fn tier(self) -> Tier {
        match self {
            HistoryRange::Hour | HistoryRange::Day | HistoryRange::Week => Tier::Minute,
            HistoryRange::Month | HistoryRange::Quarter | HistoryRange::Year => Tier::Hour,
        }
    }
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
#[into_params(parameter_in = Query)]
pub struct HistoryQuery {
    /// 时间范围,默认 24h。
    #[param(value_type = Option<HistoryRange>)]
    pub range: HistoryRange,
}

/// 历史报告:按进程分组的曲线 + 整个范围的合计 + 接口 / 数据库明细。
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct HistoryReport {
    pub range: HistoryRange,
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    /// 曲线上一个点代表的秒数。
    #[serde(rename = "step_secs")]
    pub step_seconds: u64,
    /// 数据是否持久化。`false` = 没配 ops 数据库,只有进程内存里最近一段(重启清空)。
    pub persistent: bool,
    /// 接口 / 数据库明细的起点:明细只留 30 天,范围更长时只覆盖最近 30 天。
    #[serde(with = "time::serde::rfc3339")]
    pub details_from: OffsetDateTime,
    /// 这段时间里发过版、重启过没有,时间升序。
    pub markers: Vec<Marker>,
    pub instances: Vec<HistoryInstance>,
}

/// 一个进程里前台或后台的请求曲线。点的规则同 [`HistoryInstance`]。
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct HistorySide {
    pub audience: Audience,
    pub points: Vec<TrafficPoint>,
    pub previous: Vec<TrafficPoint>,
    pub routes: Vec<RouteStats>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct TrafficPoint {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub requests: u64,
    pub errors_5xx: u64,
    pub p95_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct HistoryInstance {
    pub role: InstanceRole,
    pub traffic: TrafficSummary,
    /// 时间升序;没有数据的时间段(进程没跑)不出点。
    pub points: Vec<HistoryPoint>,
    /// 用来对比的上一段(一小时:前一天的同一小时)。时间已经挪到和 `points` 对齐;没有数据的不出点。
    pub previous: Vec<HistoryPoint>,
    /// 前台、后台分开的请求。还没有数据的(升级之前的历史)不出现。
    pub sides: Vec<HistorySide>,
    pub routes: Vec<RouteStats>,
    pub db_operations: Vec<DbOperationStats>,
}

/// 看哪一组读数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GaugeGroup {
    /// 服务器:CPU、内存、磁盘、网络。
    #[default]
    Server,
    /// 数据库:连接数。
    Database,
    /// 在线人数:前台、后台。
    Users,
}

impl GaugeGroup {
    #[must_use]
    pub fn gauges(self) -> &'static [Gauge] {
        match self {
            GaugeGroup::Server => &[
                Gauge::HostDiskPercent,
                Gauge::HostMemoryPercent,
                Gauge::HostCpuPercent,
                Gauge::HostNetworkReceivedBytes,
                Gauge::HostNetworkSentBytes,
            ],
            GaugeGroup::Database => &[Gauge::DatabaseConnections],
            GaugeGroup::Users => &[Gauge::OnlineFrontendUsers, Gauge::OnlineAdminUsers],
        }
    }
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
#[into_params(parameter_in = Query)]
pub struct GaugesQuery {
    /// 时间范围,默认 24h。
    #[param(value_type = Option<HistoryRange>)]
    pub range: HistoryRange,
    /// 哪一组,默认 server。
    #[param(value_type = Option<GaugeGroup>)]
    pub group: GaugeGroup,
}

/// 一组读数的曲线。
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct GaugesReport {
    pub range: HistoryRange,
    pub group: GaugeGroup,
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    /// 曲线上一个点代表的秒数。
    #[serde(rename = "step_secs")]
    pub step_seconds: u64,
    pub markers: Vec<Marker>,
    /// 每种读数一条,没有数据的也在。
    pub series: Vec<GaugeSeries>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct GaugeSeries {
    pub gauge: Gauge,
    /// 时间升序;没有数据的时间段不出点。
    pub points: Vec<GaugePoint>,
    /// 用来对比的上一段,时间已经挪到和 `points` 对齐。
    pub previous: Vec<GaugePoint>,
}

/// 页面打开时间和前端报错。
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct PagesReport {
    pub range: HistoryRange,
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    /// 曲线上一个点代表的秒数。
    #[serde(rename = "step_secs")]
    pub step_seconds: u64,
    pub markers: Vec<Marker>,
    /// 全部页面合在一起;时间升序,没有人访问的时间段不出点。
    pub points: Vec<PagePoint>,
    /// 用来对比的上一段,时间已经挪到和 `points` 对齐。
    pub previous: Vec<PagePoint>,
    /// 前台、后台分开。
    pub sides: Vec<PagesSide>,
    /// 各页面,访问多的在前。
    pub pages: Vec<PageStats>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct PagesSide {
    pub audience: Audience,
    pub points: Vec<PagePoint>,
    pub previous: Vec<PagePoint>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct PagePoint {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub visits: u64,
    /// 75% 的访问快于它(毫秒)。
    pub p75_ms: Option<f64>,
    /// 前端报错的条数。
    pub errors: u64,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct PageStats {
    /// 路由模板;认不出来的都在 `other` 里。
    pub page: String,
    /// 在哪一边;`other` 说不清,为空。
    pub audience: Option<Audience>,
    pub visits: u64,
    pub p75_ms: Option<f64>,
    pub errors: u64,
}

/// 这一格里的最大值。
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
pub struct GaugePoint {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub value: f64,
}

// ── 日志 ──

/// 日志查询条件(都可选,结果按时间倒序)。
#[derive(Debug, Deserialize, IntoParams)]
#[serde(default)]
#[into_params(parameter_in = Query)]
pub struct LogsQuery {
    #[serde(with = "time::serde::rfc3339::option")]
    pub from: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub to: Option<OffsetDateTime>,
    /// 最低级别:`WARN` = WARN + ERROR,`ERROR` = 只看 ERROR。不给 = 全部。
    #[param(value_type = Option<Severity>)]
    pub level: Option<Severity>,
    #[param(value_type = Option<InstanceRole>)]
    pub instance: Option<InstanceRole>,
    /// 服务:app(业务)/ idm(认证)。单进程开发时按接口前缀 / 代码模块推断。
    #[param(value_type = Option<Service>)]
    pub service: Option<Service>,
    /// 消息 / 模块 / 接口的子串,不区分大小写。
    #[serde(rename = "q")]
    pub query: Option<String>,
    /// 精确匹配请求 id(响应头 `x-request-id`)。
    pub request_id: Option<String>,
    /// 页码,从 1 开始。
    pub page: u64,
    /// 每页条数,1~200,默认 50。
    pub size: u64,
}

impl Default for LogsQuery {
    fn default() -> Self {
        Self {
            from: None,
            to: None,
            level: None,
            instance: None,
            service: None,
            query: None,
            request_id: None,
            page: 1,
            size: 50,
        }
    }
}

/// 一条日志。
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct LogRecordView {
    pub id: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[serde(rename = "ts")]
    pub timestamp: OffsetDateTime,
    pub instance: InstanceRole,
    /// 归属服务(app / idm)。
    pub service: Service,
    pub severity: Severity,
    /// 产生日志的模块(`http.access` = 失败 / 慢请求记录)。
    pub target: String,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<f64>,
    /// 其余结构化字段(敏感字段已脱敏)。
    #[schema(value_type = Object)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
}
