//! 进程内监控的本体 [`Monitor`]:累计计数、环形快照、窗口 / 历史 / 每分钟落盘的增量计算。
//! 请求统计中间件在 `track_requests.rs`,锁中毒策略在 `lock_or_reset.rs`;模块总览见上一级 [`crate::infra::monitor`]。

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use std::{cmp, iter, mem};

use metrics_process::collector;
use time::{Duration as TimeDuration, OffsetDateTime};

use super::active_users::Audience;
use super::assessment::SLOW_MS;
use super::histogram::Histogram;
use super::lock_or_reset;
use super::logs::SLOW_REQUEST;
use super::report::{
    DbOperationStats, DependencyCheck, HistoryPoint, InstanceReport, InstanceRole, OutboxStatus,
    PoolStatus, ProcessStatus, ProjectorStatus, RecentTraffic, RouteStats, SideTraffic, SseStatus,
    TaskStatus, TrafficSummary,
};
use super::store::{DbOperationTotals, MinuteRecord, PeriodTotals, RouteTotals};

/// 采样间隔(历史曲线的分辨率)。
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(15);
/// 内存里保留多久。
pub const RETENTION: Duration = Duration::from_secs(3600);
/// 「最近」是多久([`RecentTraffic`])。太短,请求少的时候一两个错误就把比例顶上去;太长,出事了半天才看得出来。
const RECENT: Duration = Duration::from_secs(300);
/// 出错(变慢)的时刻隔了这么久没再出现,就算另一回事。
const SAME_INCIDENT: TimeDuration = TimeDuration::minutes(5);
/// 后台任务的重启次数统计多久以内的。
const RESTARTS_COUNTED: TimeDuration = TimeDuration::hours(24);
/// 环形缓冲容量:保留期内的快照数 + 1 个基线。
const CAPACITY: usize = (RETENTION.as_secs() / SAMPLE_INTERVAL.as_secs()) as usize + 1;

/// 没匹配上任何路由的请求(404 扫描等)统一记成这个,防止任意 URL 把统计表撑爆。
pub const UNMATCHED_ROUTE: &str = "unmatched";

/// 客户端没等到结果就断开了(HTTP 没有这个状态码,沿用 nginx 的写法)。
pub const CLIENT_CLOSED_REQUEST: u16 = 499;
/// 我们自己超时放弃的。
const REQUEST_TIMEOUT: u16 = 408;

/// 进程全局单例。
#[must_use]
pub fn global() -> &'static Monitor {
    static MONITOR: LazyLock<Monitor> = LazyLock::new(Monitor::new);
    &MONITOR
}

/// 请求统计的键:方法 + 路由模板。字段顺序决定排序(先方法、再路由)。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RouteKey {
    method: String,
    route: String,
}

/// 分前台后台、分路由的累计。
type Routes = BTreeMap<(Audience, RouteKey), RouteAccumulator>;

/// 单个路由的累计计数。
#[derive(Clone, Copy, Debug, Default)]
struct RouteAccumulator {
    requests: u64,
    errors_4xx: u64,
    errors_5xx: u64,
    /// 等了很久([`SLOW_REQUEST`])也没有结果的:客户端走了,或者我们超时放弃了。
    unanswered: u64,
    latency: Histogram,
}

impl RouteAccumulator {
    fn since(&self, earlier: &RouteAccumulator) -> RouteAccumulator {
        RouteAccumulator {
            requests: self.requests.saturating_sub(earlier.requests),
            errors_4xx: self.errors_4xx.saturating_sub(earlier.errors_4xx),
            errors_5xx: self.errors_5xx.saturating_sub(earlier.errors_5xx),
            unanswered: self.unanswered.saturating_sub(earlier.unanswered),
            latency: self.latency.since(&earlier.latency),
        }
    }

    fn summary(&self) -> TrafficSummary {
        TrafficSummary {
            requests: self.requests,
            errors_4xx: self.errors_4xx,
            errors_5xx: self.errors_5xx,
            p50_ms: self.latency.quantile(0.5),
            p95_ms: self.latency.quantile(0.95),
            p99_ms: self.latency.quantile(0.99),
        }
    }

    fn route_stats(&self, key: &RouteKey) -> RouteStats {
        RouteStats {
            method: key.method.clone(),
            route: key.route.clone(),
            requests: self.requests,
            errors_4xx: self.errors_4xx,
            errors_5xx: self.errors_5xx,
            p50_ms: self.latency.quantile(0.5),
            p95_ms: self.latency.quantile(0.95),
        }
    }

    fn add(&mut self, other: &RouteAccumulator) {
        self.requests += other.requests;
        self.errors_4xx += other.errors_4xx;
        self.errors_5xx += other.errors_5xx;
        self.unanswered += other.unanswered;
        self.latency.add(&other.latency);
    }
}

/// 快照时刻的读数(非累计量)。
#[derive(Clone, Copy, Debug, Default)]
struct Gauges {
    in_flight: i64,
    sse: i64,
    pool_in_use: u64,
    pool_max: u64,
    projector_pending: u64,
    rss_bytes: Option<u64>,
    cpu_percent: Option<f64>,
}

/// live 累计量的「代」。live 锁中毒时累计量整份从零重来,就换一代(代号 +1)。
/// 不同代的两份快照不能相减:新一代是从零重新累计的。
#[derive(Clone, Copy, Debug)]
struct LiveGeneration {
    number: u64,
    started_at: OffsetDateTime,
}

/// 一份累计快照。
#[derive(Clone, Debug)]
struct Snapshot {
    at: OffsetDateTime,
    /// 取自哪一代 live。
    generation: LiveGeneration,
    routes: Routes,
    db_ops: BTreeMap<&'static str, Histogram>,
    /// outbox / projector 的计数,键见 [`counter_key`]。
    counters: BTreeMap<String, u64>,
    gauges: Gauges,
}

impl Snapshot {
    /// 某一代 live 起点的全零快照(这一代的基线)。
    fn zero(generation: LiveGeneration) -> Snapshot {
        Snapshot {
            at: generation.started_at,
            generation,
            routes: BTreeMap::new(),
            db_ops: BTreeMap::new(),
            counters: BTreeMap::new(),
            gauges: Gauges::default(),
        }
    }
}

#[derive(Default)]
struct OutboxMeta {
    last_poll_at: Option<OffsetDateTime>,
    last_batch: u64,
}

#[derive(Default)]
struct ProjectorMeta {
    last_lag_ms: Option<f64>,
    pending: Option<u64>,
    ack_pending: Option<u64>,
}

/// 一个后台任务的登记信息(同名的合在一起)。
#[derive(Default)]
struct TaskMeta {
    /// 出错停下、还没重启的有几个。
    stopped: u32,
    /// 最近的重启时刻,旧的在前。
    restarts: VecDeque<OffsetDateTime>,
    last_run_at: Option<OffsetDateTime>,
    last_count: Option<u64>,
}

impl TaskMeta {
    fn forget_old_restarts(&mut self, now: OffsetDateTime) {
        while self
            .restarts
            .front()
            .is_some_and(|at| *at < now - RESTARTS_COUNTED)
        {
            self.restarts.pop_front();
        }
    }
}

/// 埋点写入的累计量与后台任务的登记信息。
struct Live {
    generation: LiveGeneration,
    routes: Routes,
    db_ops: BTreeMap<&'static str, Histogram>,
    counters: BTreeMap<String, u64>,
    outbox: BTreeMap<&'static str, OutboxMeta>,
    projectors: BTreeMap<String, ProjectorMeta>,
}

impl Live {
    fn new(generation: LiveGeneration) -> Live {
        Live {
            generation,
            routes: BTreeMap::new(),
            db_ops: BTreeMap::new(),
            counters: BTreeMap::new(),
            outbox: BTreeMap::new(),
            projectors: BTreeMap::new(),
        }
    }
}

/// 一次 CPU 采样:时刻 + 进程累计 CPU 秒数。
#[derive(Clone, Copy)]
struct CpuSample {
    at: Instant,
    cpu_seconds_total: f64,
}

#[derive(Default)]
struct CpuTracker {
    last: Option<CpuSample>,
    percent: Option<f64>,
}

/// 采进程资源时要不要顺带刷新 CPU 占用。
#[derive(Clone, Copy, PartialEq, Eq)]
enum CpuUsage {
    /// 用与上次采样的差重算(只有采样任务这么做)。
    Refresh,
    /// 沿用上次算好的值(报告请求不扰动采样节奏)。
    KeepLast,
}

/// 一次请求的结果([`Monitor::record_request`] / [`super::logs::record_access`] 的入参)。
#[derive(Clone, Copy, Debug)]
pub struct RequestOutcome<'request> {
    pub method: &'request str,
    /// 路由模板(没匹配上 = [`UNMATCHED_ROUTE`])。
    pub route: &'request str,
    pub audience: Audience,
    pub status: u16,
    pub elapsed: Duration,
}

/// projector 处理一条消息的结果([`Monitor::projector_result`] / `telemetry::record_projector_message` 的入参)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectorOutcome {
    /// 投影成功。
    Ok,
    /// 毒消息(永不可投):跳过并 ack。
    Poison,
    /// 重试超限,按毒消息跳过(投影缺口靠 rebuild 回填)。
    Dropped,
    /// 暂时故障,不 ack、等重投。
    Transient,
    /// 关停中断:不 ack、不计数。
    Shutdown,
}

impl ProjectorOutcome {
    /// `/metrics` 计数器的 `result` 标签值(线上名字,改它会断外部看板)。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ProjectorOutcome::Ok => "ok",
            ProjectorOutcome::Poison => "poison",
            ProjectorOutcome::Dropped => "dropped",
            ProjectorOutcome::Transient => "transient",
            ProjectorOutcome::Shutdown => "shutdown",
        }
    }
}

/// JetStream 消费者的积压([`Monitor::projector_pending`] 的入参):两个计数按名字区分。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumerBacklog {
    /// 还没投递的消息数。
    pub pending: u64,
    /// 已投递、还没 ack 的消息数。
    pub ack_pending: u64,
}

/// 进程内监控的全部状态(见 [`global`])。
///
/// # 锁中毒
///
/// 每把锁都按 `lock_or_reset` 上写的统一策略处理(丢弃中毒状态、换新、清标记,不 panic),
/// 但「换新」时要保证数据不因此出错:
///
/// - `ring` / `minute` 中毒:用调用方刚取的 live 快照当新基线,窗口 / 这一分钟的增量从此刻重算。
///   不能用全零基线 —— 那会把 live 自启动以来的累计量当成窗口量,或当成这一分钟的量落进 ops 库;
/// - `live` 中毒:累计量从零重来并换一代(`LiveGeneration`)。`ring` / `minute` 下次被用到时
///   发现基线还是旧代,就换成新一代的零基线;取于换代之前的过时快照直接作废,不拿它算增量。
///   换代靠代号惰性传递,不在持 live 锁时去拿 ring / minute 锁(那是反向嵌套,会死锁)。
///   本类现在没有任何嵌套加锁,以后要嵌套只许 ring → live、minute → live 这个方向;
/// - SSE 连接数是「当前状态」,不是累计量,单独一把锁,`live` 中毒牵连不到它。它的临界区只有一次
///   整数加减,本就不会中毒;万一中毒被清空,[`Monitor::sse_closed`] 最低减到 0,不会变成负数
///   (代价只是中毒前就开着的连接断开之前少算几条);
/// - 在途请求数是原子量,不受任何锁影响;outbox / projector 的登记信息随 `live` 一起清掉,
///   下一次轮询 / 积压上报时自动补回。
pub struct Monitor {
    started_at: OffsetDateTime,
    in_flight: AtomicI64,
    /// 上次采样以来在途请求最多有几个。高峰常常不到一秒,只在采样那一刻看一眼会漏掉。
    in_flight_peak: AtomicI64,
    /// `live` 已经换过几代(锁中毒重置的次数),只在持 `live` 锁时递增。
    live_resets: AtomicU64,
    live: Mutex<Live>,
    /// 各 SSE 流当前的连接数。
    sse: Mutex<BTreeMap<&'static str, i64>>,
    /// 后台任务。中毒 → 清空,任务下一次干活时补回来。
    tasks: Mutex<BTreeMap<&'static str, TaskMeta>>,
    ring: Mutex<VecDeque<Snapshot>>,
    cpu: Mutex<CpuTracker>,
    /// 每分钟落盘用:上次落盘时的累计快照 + 这一分钟内各次采样读数的最大值。
    minute: Mutex<MinuteState>,
}

struct MinuteState {
    baseline: Snapshot,
    peak: GaugePeak,
}

impl MinuteState {
    fn new(baseline: Snapshot) -> MinuteState {
        MinuteState {
            baseline,
            peak: GaugePeak::default(),
        }
    }
}

/// 一分钟内各次采样的读数最大值。
#[derive(Default)]
struct GaugePeak {
    in_flight: u64,
    pool_in_use: u64,
    pool_max: u64,
    sse: u64,
    projector_pending: u64,
    rss_bytes: Option<u64>,
    cpu_percent: Option<f64>,
}

impl GaugePeak {
    fn observe(&mut self, gauges: &Gauges) {
        self.in_flight = self.in_flight.max(gauges.in_flight.max(0) as u64);
        self.pool_in_use = self.pool_in_use.max(gauges.pool_in_use);
        self.pool_max = self.pool_max.max(gauges.pool_max);
        self.sse = self.sse.max(gauges.sse.max(0) as u64);
        self.projector_pending = self.projector_pending.max(gauges.projector_pending);
        if let Some(rss) = gauges.rss_bytes {
            self.rss_bytes = Some(self.rss_bytes.map_or(rss, |peak| peak.max(rss)));
        }
        if let Some(cpu) = gauges.cpu_percent {
            self.cpu_percent = Some(self.cpu_percent.map_or(cpu, |peak| peak.max(cpu)));
        }
    }
}

fn counter_key(kind: &str, name: &str, field: &str) -> String {
    format!("{kind}:{name}:{field}")
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// 在途请求计数守卫:请求结束(含客户端断开导致 future 被丢弃)时减一。
#[must_use = "守卫一丢弃在途计数就减回去,要持有到请求结束"]
pub struct InFlightGuard<'monitor>(&'monitor AtomicI64);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 只含一个基线快照的环形缓冲。进程刚起时基线是全零快照,窗口 = 自启动以来。
fn fresh_ring(baseline: Snapshot) -> VecDeque<Snapshot> {
    let mut ring = VecDeque::with_capacity(CAPACITY + 1);
    ring.push_back(baseline);
    ring
}

/// 一份新取的快照与环形缓冲 / 每分钟基线的关系(见 [`Monitor`] 的「锁中毒」一节)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alignment {
    /// 同一代 live,可以直接相减。
    SameGeneration,
    /// 基线所在的锁中毒过,刚按这份快照重建了基线:这份快照就是基线,增量为零。
    Rebased,
    /// 快照取于 live 换代之前,而基线已经是新一代:快照作废,不拿它算增量。
    Stale,
}

/// 让基线跟上 `current` 的代。基线是旧代(或没有基线)→ 换成新一代的零基线并返回 `true`。
fn generation_alignment(baseline: Option<&Snapshot>, current: &Snapshot) -> (Alignment, bool) {
    let baseline_generation = baseline.map(|snapshot| snapshot.generation.number);
    match baseline_generation.cmp(&Some(current.generation.number)) {
        cmp::Ordering::Less => (Alignment::SameGeneration, true),
        cmp::Ordering::Equal => (Alignment::SameGeneration, false),
        cmp::Ordering::Greater => (Alignment::Stale, false),
    }
}

impl Monitor {
    fn new() -> Self {
        let started_at = OffsetDateTime::now_utc();
        let generation = LiveGeneration {
            number: 0,
            started_at,
        };
        Self {
            started_at,
            in_flight: AtomicI64::new(0),
            in_flight_peak: AtomicI64::new(0),
            live_resets: AtomicU64::new(0),
            live: Mutex::new(Live::new(generation)),
            sse: Mutex::new(BTreeMap::new()),
            tasks: Mutex::new(BTreeMap::new()),
            ring: Mutex::new(fresh_ring(Snapshot::zero(generation))),
            cpu: Mutex::new(CpuTracker::default()),
            minute: Mutex::new(MinuteState::new(Snapshot::zero(generation))),
        }
    }

    /// 中毒 → 累计量从零重来并换一代。换代发生在持 `live` 锁时,而快照也在持锁时读代号,
    /// 所以代号单调、快照的代与它的计数一致。
    fn live(&self) -> MutexGuard<'_, Live> {
        lock_or_reset(&self.live, || {
            let number = self.live_resets.fetch_add(1, Ordering::Relaxed) + 1;
            Live::new(LiveGeneration {
                number,
                started_at: OffsetDateTime::now_utc(),
            })
        })
    }

    /// 中毒 → 清空(见 [`Monitor::sse_closed`] 怎么防负数)。
    fn sse(&self) -> MutexGuard<'_, BTreeMap<&'static str, i64>> {
        lock_or_reset(&self.sse, BTreeMap::new)
    }

    /// 取环形缓冲,并让它与 `current`(调用方刚取的 live 快照)对齐:
    /// 中毒 → 以 `current` 为基线重建;基线是旧代 → 换成新一代的零基线。
    fn ring_for(&self, current: &Snapshot) -> (MutexGuard<'_, VecDeque<Snapshot>>, Alignment) {
        let mut rebased = false;
        let mut ring = lock_or_reset(&self.ring, || {
            rebased = true;
            fresh_ring(current.clone())
        });
        if rebased {
            return (ring, Alignment::Rebased);
        }
        let (alignment, new_generation) = generation_alignment(ring.front(), current);
        if new_generation {
            *ring = fresh_ring(Snapshot::zero(current.generation));
        }
        (ring, alignment)
    }

    fn cpu(&self) -> MutexGuard<'_, CpuTracker> {
        lock_or_reset(&self.cpu, CpuTracker::default)
    }

    /// 取每分钟状态,对齐规则同 [`Monitor::ring_for`]。
    fn minute_for(&self, current: &Snapshot) -> (MutexGuard<'_, MinuteState>, Alignment) {
        let mut rebased = false;
        let mut minute = lock_or_reset(&self.minute, || {
            rebased = true;
            MinuteState::new(current.clone())
        });
        if rebased {
            return (minute, Alignment::Rebased);
        }
        let (alignment, new_generation) = generation_alignment(Some(&minute.baseline), current);
        if new_generation {
            minute.baseline = Snapshot::zero(current.generation);
        }
        (minute, alignment)
    }

    // ── 埋点 ──

    /// 请求开始:在途数 +1,返回的守卫丢弃时 -1。
    pub fn request_started(&self) -> InFlightGuard<'_> {
        let in_flight = self.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        self.in_flight_peak.fetch_max(in_flight, Ordering::Relaxed);
        InFlightGuard(&self.in_flight)
    }

    /// 请求结束:按 `(method, route)` 记一次,4xx / 5xx 分开计,耗时进直方图。
    pub fn record_request(&self, outcome: RequestOutcome<'_>) {
        let RequestOutcome {
            method,
            route,
            audience,
            status,
            elapsed,
        } = outcome;
        let mut live = self.live();
        let key = RouteKey {
            method: method.to_owned(),
            route: route.to_owned(),
        };
        let accumulator = live.routes.entry((audience, key)).or_default();
        accumulator.requests += 1;
        let gave_up = status == CLIENT_CLOSED_REQUEST;
        if gave_up && elapsed < SLOW_REQUEST {
            // 一闪而过就换了页:不是出错,也不知道本来要多久。
            return;
        }
        if gave_up || status == REQUEST_TIMEOUT {
            accumulator.unanswered += 1;
        }
        match status {
            400..=499 => accumulator.errors_4xx += 1,
            500..=599 => accumulator.errors_5xx += 1,
            _ => {}
        }
        accumulator.latency.record(millis(elapsed));
    }

    /// 一次数据库操作(`pg.*` span)的耗时。
    pub fn record_db(&self, operation: &'static str, elapsed: Duration) {
        self.live()
            .db_ops
            .entry(operation)
            .or_default()
            .record(millis(elapsed));
    }

    /// `stream` 上新开一条 SSE 连接。
    pub fn sse_opened(&self, stream: &'static str) {
        *self.sse().entry(stream).or_default() += 1;
    }

    /// `stream` 上断开一条 SSE 连接。最低减到 0:计数锁万一中毒被清空,
    /// 中毒前就开着的连接断开时也不会把计数减成负数。
    pub fn sse_closed(&self, stream: &'static str) {
        if let Some(connections) = self.sse().get_mut(stream) {
            *connections = connections.saturating_sub(1).max(0);
        }
    }

    /// relay 启动时登记(从没发布过也在页面上占一行)。
    pub fn outbox_registered(&self, source: &'static str) {
        let mut live = self.live();
        live.outbox.entry(source).or_default();
        for field in ["published", "failures"] {
            live.counters
                .entry(counter_key("outbox", source, field))
                .or_default();
        }
    }

    /// relay 一轮轮询成功,本轮取到 `batch` 条。
    pub fn outbox_polled(&self, source: &'static str, batch: usize) {
        let mut live = self.live();
        let meta = live.outbox.entry(source).or_default();
        meta.last_poll_at = Some(OffsetDateTime::now_utc());
        meta.last_batch = batch as u64;
    }

    /// relay 成功发布了 `count` 条。
    pub fn outbox_published(&self, source: &'static str, count: usize) {
        *self
            .live()
            .counters
            .entry(counter_key("outbox", source, "published"))
            .or_default() += count as u64;
    }

    /// relay 一次发布失败。
    pub fn outbox_failed(&self, source: &'static str) {
        *self
            .live()
            .counters
            .entry(counter_key("outbox", source, "failures"))
            .or_default() += 1;
    }

    /// projector 处理完一条消息。`Ok` 计成功;`Shutdown`(关停中断)不计;其余计失败。
    pub fn projector_result(
        &self,
        projector: &str,
        outcome: ProjectorOutcome,
        lag: Option<Duration>,
    ) {
        let field = match outcome {
            ProjectorOutcome::Ok => "processed",
            ProjectorOutcome::Shutdown => return,
            ProjectorOutcome::Poison | ProjectorOutcome::Dropped | ProjectorOutcome::Transient => {
                "failed"
            }
        };
        let mut live = self.live();
        let meta = live.projectors.entry(projector.to_owned()).or_default();
        if let Some(lag) = lag {
            meta.last_lag_ms = Some(millis(lag));
        }
        *live
            .counters
            .entry(counter_key("projector", projector, field))
            .or_default() += 1;
    }

    /// projector 定时上报消费者积压(也起登记作用:没消息时页面上也有这一行)。
    pub fn projector_pending(&self, projector: &str, backlog: ConsumerBacklog) {
        let mut live = self.live();
        let meta = live.projectors.entry(projector.to_owned()).or_default();
        meta.pending = Some(backlog.pending);
        meta.ack_pending = Some(backlog.ack_pending);
        for field in ["processed", "failed"] {
            live.counters
                .entry(counter_key("projector", projector, field))
                .or_default();
        }
    }

    // ── 后台任务 ──

    fn tasks(&self) -> MutexGuard<'_, BTreeMap<&'static str, TaskMeta>> {
        lock_or_reset(&self.tasks, BTreeMap::new)
    }

    /// 任务第一次启动:没干过活也在页面上占一行。
    pub fn task_registered(&self, name: &'static str) {
        self.tasks().entry(name).or_default();
    }

    /// 任务出错停下了。
    pub fn task_failed(&self, name: &'static str) {
        self.tasks().entry(name).or_default().stopped += 1;
    }

    /// 停下的任务重新启动了。
    pub fn task_restarted(&self, name: &'static str) {
        let now = OffsetDateTime::now_utc();
        let mut tasks = self.tasks();
        let task = tasks.entry(name).or_default();
        task.stopped = task.stopped.saturating_sub(1);
        task.restarts.push_back(now);
        task.forget_old_restarts(now);
    }

    /// 任务干完了一轮活;`count` = 处理了多少条(没有这个说法的不给)。
    pub fn task_ran(&self, name: &'static str, count: Option<u64>) {
        let mut tasks = self.tasks();
        let task = tasks.entry(name).or_default();
        task.last_run_at = Some(OffsetDateTime::now_utc());
        task.last_count = count;
    }

    fn task_statuses(&self, now: OffsetDateTime) -> Vec<TaskStatus> {
        self.tasks()
            .iter_mut()
            .map(|(name, task)| {
                task.forget_old_restarts(now);
                TaskStatus {
                    name: (*name).to_owned(),
                    running: task.stopped == 0,
                    restarts: task.restarts.len() as u64,
                    last_restart_at: task.restarts.back().copied(),
                    last_run_at: task.last_run_at,
                    last_count: task.last_count,
                }
            })
            .collect()
    }

    // ── 采样 / 报告 ──

    /// 采一次进程资源;[`CpuUsage::Refresh`] 时用与上次采样的差算 CPU 占用。
    fn process_status(&self, cpu_usage: CpuUsage) -> ProcessStatus {
        let metrics = collector::collect();
        let mut cpu = self.cpu();
        if cpu_usage == CpuUsage::Refresh
            && let Some(total) = metrics.cpu_seconds_total
        {
            let now = Instant::now();
            if let Some(previous) = cpu.last {
                let wall = now.duration_since(previous.at).as_secs_f64();
                if wall > 0.0 {
                    let busy = total - previous.cpu_seconds_total;
                    cpu.percent = Some((busy / wall * 100.0).max(0.0));
                }
            }
            cpu.last = Some(CpuSample {
                at: now,
                cpu_seconds_total: total,
            });
        }
        ProcessStatus {
            rss_bytes: metrics.resident_memory_bytes,
            cpu_percent: cpu.percent,
            threads: metrics.threads,
            open_file_descriptors: metrics.open_fds,
        }
    }

    fn snapshot(
        &self,
        at: OffsetDateTime,
        pools: &[PoolStatus],
        process: &ProcessStatus,
    ) -> Snapshot {
        let live = self.live();
        let projector_pending = live
            .projectors
            .values()
            .filter_map(|projector| projector.pending)
            .sum();
        let generation = live.generation;
        let routes = live.routes.clone();
        let db_operations = live.db_ops.clone();
        let counters = live.counters.clone();
        drop(live);
        Snapshot {
            at,
            generation,
            routes,
            db_ops: db_operations,
            counters,
            gauges: Gauges {
                in_flight: self.in_flight.load(Ordering::Relaxed),
                sse: self.sse().values().sum(),
                pool_in_use: pools.iter().map(|pool| u64::from(pool.in_use)).sum(),
                pool_max: pools.iter().map(|pool| u64::from(pool.max)).sum(),
                projector_pending,
                rss_bytes: process.rss_bytes,
                cpu_percent: process.cpu_percent,
            },
        }
    }

    /// 存一份累计快照(采样任务每 [`SAMPLE_INTERVAL`] 调一次)。
    pub fn sample(&self, pools: &[PoolStatus]) {
        let process = self.process_status(CpuUsage::Refresh);
        let mut snapshot = self.snapshot(OffsetDateTime::now_utc(), pools, &process);
        let gauges = &mut snapshot.gauges;
        // 还没处理完的请求算进下一段的高峰。
        let peak = self
            .in_flight_peak
            .swap(gauges.in_flight, Ordering::Relaxed);
        gauges.in_flight = gauges.in_flight.max(peak);
        self.minute_for(&snapshot).0.peak.observe(&snapshot.gauges);
        let (mut ring, alignment) = self.ring_for(&snapshot);
        // Rebased:这份快照已经是基线;Stale:过时快照,不进缓冲。
        if alignment == Alignment::SameGeneration {
            ring.push_back(snapshot);
            while ring.len() > CAPACITY {
                ring.pop_front();
            }
        }
    }

    /// 取出自上次以来的增量,作为 `bucket` 这一分钟的落盘记录(落盘任务每分钟调一次):整个进程一份在最前,
    /// 前台、后台各一份只有请求(进程名见 [`Audience::instance_name`])。
    pub fn take_minute(
        &self,
        instance: &str,
        bucket: OffsetDateTime,
        pools: &[PoolStatus],
    ) -> Vec<MinuteRecord> {
        let process = self.process_status(CpuUsage::KeepLast);
        let current = self.snapshot(OffsetDateTime::now_utc(), pools, &process);
        let (mut minute, alignment) = self.minute_for(&current);
        minute.peak.observe(&current.gauges);
        let peak = mem::take(&mut minute.peak);
        let delta = if alignment == Alignment::Stale {
            // 过时快照:这一分钟记空、基线不动,这段增量留到下一分钟。
            Delta::empty()
        } else {
            let delta = Delta::between(&current, &minute.baseline);
            minute.baseline = current;
            delta
        };
        drop(minute);

        let db = delta.db_total();
        let requests_of = |side: Option<Audience>| -> (PeriodTotals, Vec<RouteTotals>) {
            let total = delta.route_total(side);
            let routes = delta
                .routes_of(side)
                .into_iter()
                .map(|(key, accumulator)| RouteTotals {
                    method: key.method.clone(),
                    route: key.route.clone(),
                    requests: accumulator.requests,
                    errors_4xx: accumulator.errors_4xx,
                    errors_5xx: accumulator.errors_5xx,
                    latency: accumulator.latency,
                })
                .collect();
            let totals = PeriodTotals {
                requests: total.requests,
                errors_4xx: total.errors_4xx,
                errors_5xx: total.errors_5xx,
                latency: total.latency,
                ..Default::default()
            };
            (totals, routes)
        };
        let (requests, routes) = requests_of(None);
        let db_operations: Vec<DbOperationTotals> = delta
            .db_ops
            .iter()
            .filter(|(_, histogram)| histogram.total() > 0)
            .map(|(operation, histogram)| DbOperationTotals {
                operation: (*operation).to_owned(),
                latency: *histogram,
            })
            .collect();
        let whole = MinuteRecord {
            instance: instance.to_owned(),
            bucket,
            totals: PeriodTotals {
                db_calls: db.total(),
                db_latency: db,
                outbox_published: delta.counter_sum("outbox", "published"),
                outbox_failures: delta.counter_sum("outbox", "failures"),
                projector_processed: delta.counter_sum("projector", "processed"),
                projector_failed: delta.counter_sum("projector", "failed"),
                in_flight_max: peak.in_flight,
                pool_in_use_max: peak.pool_in_use,
                pool_max: peak.pool_max,
                sse_max: peak.sse,
                projector_pending_max: peak.projector_pending,
                rss_bytes_max: peak.rss_bytes,
                cpu_percent_max: peak.cpu_percent,
                ..requests
            },
            routes,
            db_operations,
        };
        let sides = Audience::ALL.map(|side| {
            let (totals, routes) = requests_of(Some(side));
            MinuteRecord {
                instance: side.instance_name(instance),
                bucket,
                totals,
                routes,
                db_operations: Vec::new(),
            }
        });
        iter::once(whole).chain(sides).collect()
    }

    /// 本进程的监控报告。`checks` / `pools` 由调用方(组合根,持有探针)现查现给。
    ///
    /// # Panics
    ///
    /// 环形缓冲为空时 panic。它在构造、中毒重建、换代时都放进一个基线快照,
    /// 淘汰时也只削到容量,不会变空 —— 走到这里是本模块的 bug。
    #[must_use]
    pub fn report(
        &self,
        role: InstanceRole,
        checks: Vec<DependencyCheck>,
        pools: Vec<PoolStatus>,
    ) -> InstanceReport {
        let now = OffsetDateTime::now_utc();
        let process = self.process_status(CpuUsage::KeepLast);
        let current = self.snapshot(now, &pools, &process);

        let (ring, alignment) = self.ring_for(&current);
        let baseline = ring.front().expect("环形缓冲至少有基线快照");
        let window = if alignment == Alignment::Stale {
            Delta::empty()
        } else {
            Delta::between(&current, baseline)
        };
        let steps: Vec<(&Snapshot, Delta)> = ring
            .iter()
            .zip(ring.iter().skip(1))
            .map(|(earlier, later)| (later, Delta::between(later, earlier)))
            .collect();
        let history: Vec<HistoryPoint> = steps
            .iter()
            .map(|(later, delta)| delta.history_point(later))
            .collect();
        let window_seconds = (now - baseline.at).whole_seconds().max(0) as u64;
        // 5 分钟前的那份快照;进程起来还不到 5 分钟就是最老的那份。
        let recent_baseline = ring
            .iter()
            .rev()
            .find(|snapshot| snapshot.at <= now - RECENT)
            .unwrap_or(baseline);
        let recent_delta = if alignment == Alignment::Stale {
            Delta::empty()
        } else {
            Delta::between(&current, recent_baseline)
        };
        let recent_of = |side| RecentTraffic {
            window_seconds: (now - recent_baseline.at).whole_seconds().max(0) as u64,
            ..recent_delta.recent_traffic(side)
        };
        let recent = recent_of(None);
        let sides = Audience::ALL
            .map(|audience| {
                let moments: Vec<(OffsetDateTime, RouteAccumulator)> = steps
                    .iter()
                    .map(|(later, delta)| (later.at, delta.route_total(Some(audience))))
                    .collect();
                SideTraffic {
                    audience,
                    recent: recent_of(Some(audience)),
                    routes: window.route_stats(Some(audience)),
                    failing_since: since_when(&moments, |total| total.errors_5xx > 0),
                    unanswered_since: since_when(&moments, |total| total.unanswered > 0),
                    slow_since: since_when(&moments, |total| {
                        total.latency.quantile(0.95).unwrap_or_default() > SLOW_MS
                    }),
                }
            })
            .into();
        drop(steps);
        drop(ring);

        let live = self.live();
        let outbox = live
            .outbox
            .iter()
            .map(|(source, meta)| OutboxStatus {
                source: (*source).to_owned(),
                published: window.counter("outbox", source, "published"),
                failures: window.counter("outbox", source, "failures"),
                last_batch: meta.last_batch,
                last_poll_at: meta.last_poll_at,
            })
            .collect();
        let projectors = live
            .projectors
            .iter()
            .map(|(name, meta)| ProjectorStatus {
                name: name.clone(),
                processed: window.counter("projector", name, "processed"),
                failed: window.counter("projector", name, "failed"),
                last_lag_ms: meta.last_lag_ms,
                pending: meta.pending,
                ack_pending: meta.ack_pending,
            })
            .collect();
        drop(live);
        let sse = self
            .sse()
            .iter()
            .map(|(stream, connections)| SseStatus {
                stream: (*stream).to_owned(),
                connections: *connections,
            })
            .collect();

        let total = window.route_total(None);
        let routes = window.route_stats(None);
        let mut db_operations: Vec<DbOperationStats> = window
            .db_ops
            .iter()
            .filter(|(_, histogram)| histogram.total() > 0)
            .map(|(name, histogram)| DbOperationStats {
                name: (*name).to_owned(),
                calls: histogram.total(),
                p50_ms: histogram.quantile(0.5),
                p95_ms: histogram.quantile(0.95),
            })
            .collect();
        db_operations.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.name.cmp(&b.name)));

        InstanceReport {
            role,
            reachable: true,
            error: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            started_at: Some(self.started_at),
            uptime_seconds: (now - self.started_at).whole_seconds().max(0) as u64,
            window_seconds,
            sample_interval_seconds: SAMPLE_INTERVAL.as_secs(),
            checks,
            process,
            in_flight: current.gauges.in_flight,
            pools,
            sse,
            traffic: total.summary(),
            recent,
            routes,
            sides,
            db_operations,
            outbox,
            projectors,
            tasks: self.task_statuses(now),
            history,
        }
    }
}

/// 这一轮从什么时候开始:从最近往回找,中间隔了 [`SAME_INCIDENT`] 没出现就停。
fn since_when(
    moments: &[(OffsetDateTime, RouteAccumulator)],
    happened: impl Fn(&RouteAccumulator) -> bool,
) -> Option<OffsetDateTime> {
    let mut started: Option<OffsetDateTime> = None;
    for (at, _) in moments.iter().rev().filter(|(_, total)| happened(total)) {
        if started.is_some_and(|later| later - *at > SAME_INCIDENT) {
            break;
        }
        started = Some(*at);
    }
    started
}

/// 两份累计快照之差。
struct Delta {
    routes: Routes,
    db_ops: BTreeMap<&'static str, Histogram>,
    counters: BTreeMap<String, u64>,
}

impl Delta {
    /// 零增量。
    fn empty() -> Delta {
        Delta {
            routes: BTreeMap::new(),
            db_ops: BTreeMap::new(),
            counters: BTreeMap::new(),
        }
    }

    fn between(current: &Snapshot, earlier: &Snapshot) -> Delta {
        let mut routes = BTreeMap::new();
        for (key, accumulator) in &current.routes {
            let delta = earlier
                .routes
                .get(key)
                .map_or(*accumulator, |before| accumulator.since(before));
            routes.insert(key.clone(), delta);
        }
        let mut db_operations = BTreeMap::new();
        for (&operation, histogram) in &current.db_ops {
            let delta = earlier
                .db_ops
                .get(operation)
                .map_or(*histogram, |before| histogram.since(before));
            db_operations.insert(operation, delta);
        }
        let mut counters = BTreeMap::new();
        for (key, value) in &current.counters {
            let before = earlier.counters.get(key).copied().unwrap_or(0);
            counters.insert(key.clone(), value.saturating_sub(before));
        }
        Delta {
            routes,
            db_ops: db_operations,
            counters,
        }
    }

    fn counter(&self, kind: &str, name: &str, field: &str) -> u64 {
        self.counters
            .get(&counter_key(kind, name, field))
            .copied()
            .unwrap_or(0)
    }

    fn counter_sum(&self, kind: &str, field: &str) -> u64 {
        let prefix = format!("{kind}:");
        let suffix = format!(":{field}");
        self.counters
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix) && key.ends_with(&suffix))
            .map(|(_, value)| *value)
            .sum()
    }

    /// 有请求的各路由;`None` = 两边合在一起。
    fn routes_of(&self, side: Option<Audience>) -> BTreeMap<&RouteKey, RouteAccumulator> {
        let mut routes: BTreeMap<&RouteKey, RouteAccumulator> = BTreeMap::new();
        for ((audience, key), accumulator) in &self.routes {
            if accumulator.requests > 0 && side.is_none_or(|side| side == *audience) {
                routes.entry(key).or_default().add(accumulator);
            }
        }
        routes
    }

    fn route_total(&self, side: Option<Audience>) -> RouteAccumulator {
        let mut total = RouteAccumulator::default();
        for ((audience, _), accumulator) in &self.routes {
            if side.is_none_or(|side| side == *audience) {
                total.add(accumulator);
            }
        }
        total
    }

    /// 按请求数降序。
    fn route_stats(&self, side: Option<Audience>) -> Vec<RouteStats> {
        let mut routes: Vec<RouteStats> = self
            .routes_of(side)
            .into_iter()
            .map(|(key, accumulator)| accumulator.route_stats(key))
            .collect();
        routes.sort_by(|a, b| b.requests.cmp(&a.requests).then(a.route.cmp(&b.route)));
        routes
    }

    /// `window_seconds` 由调用方填。
    fn recent_traffic(&self, side: Option<Audience>) -> RecentTraffic {
        RecentTraffic {
            window_seconds: 0,
            traffic: self.route_total(side).summary(),
            most_failing: self
                .routes_of(side)
                .into_iter()
                .filter(|(_, accumulator)| accumulator.errors_5xx > 0)
                .max_by_key(|(_, accumulator)| accumulator.errors_5xx)
                .map(|(key, accumulator)| accumulator.route_stats(key)),
            unanswered: self.route_total(side).unanswered,
            most_unanswered: self
                .routes_of(side)
                .into_iter()
                .filter(|(_, accumulator)| accumulator.unanswered > 0)
                .max_by_key(|(_, accumulator)| accumulator.unanswered)
                .map(|(key, accumulator)| accumulator.route_stats(key)),
        }
    }

    fn db_total(&self) -> Histogram {
        let mut total = Histogram::default();
        for histogram in self.db_ops.values() {
            total.add(histogram);
        }
        total
    }

    fn history_point(&self, snapshot: &Snapshot) -> HistoryPoint {
        let total = self.route_total(None);
        let db = self.db_total();
        let gauges = snapshot.gauges;
        HistoryPoint {
            at: snapshot.at,
            requests: total.requests,
            errors_4xx: total.errors_4xx,
            errors_5xx: total.errors_5xx,
            p95_ms: total.latency.quantile(0.95),
            in_flight: gauges.in_flight,
            db_calls: db.total(),
            db_p95_ms: db.quantile(0.95),
            pool_in_use: gauges.pool_in_use,
            pool_max: gauges.pool_max,
            sse_connections: gauges.sse,
            outbox_published: self.counter_sum("outbox", "published"),
            projector_processed: self.counter_sum("projector", "processed"),
            projector_pending: gauges.projector_pending,
            rss_bytes: gauges.rss_bytes,
            cpu_percent: gauges.cpu_percent,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    /// 整个进程的那一份。
    fn take_minute(
        monitor: &Monitor,
        instance: &str,
        bucket: OffsetDateTime,
        pools: &[PoolStatus],
    ) -> MinuteRecord {
        monitor.take_minute(instance, bucket, pools).remove(0)
    }

    fn pool(in_use: u32, max: u32) -> PoolStatus {
        PoolStatus {
            name: "app".into(),
            size: in_use,
            idle: 0,
            in_use,
            max,
        }
    }

    /// `/metrics` 的 `result` 标签是线上名字(外部看板按它聚合):改成枚举后取值不能变。
    #[test]
    fn projector_outcome_labels_keep_wire_names() {
        let labels: Vec<&str> = [
            ProjectorOutcome::Ok,
            ProjectorOutcome::Poison,
            ProjectorOutcome::Dropped,
            ProjectorOutcome::Transient,
            ProjectorOutcome::Shutdown,
        ]
        .into_iter()
        .map(ProjectorOutcome::as_str)
        .collect();
        assert_eq!(labels, ["ok", "poison", "dropped", "transient", "shutdown"]);
    }

    #[test]
    fn report_counts_requests_by_route_and_status() {
        let monitor = Monitor::new();
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/a",
            status: 200,
            elapsed: Duration::from_millis(3),
        });
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/a",
            status: 404,
            elapsed: Duration::from_millis(3),
        });
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "POST",
            route: "/b",
            status: 500,
            elapsed: Duration::from_millis(30),
        });
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(report.traffic.requests, 3);
        assert_eq!(report.traffic.errors_4xx, 1);
        assert_eq!(report.traffic.errors_5xx, 1);
        assert_eq!(report.routes[0].route, "/a", "按请求数降序");
        assert_eq!(report.routes[0].requests, 2);
        assert!(report.history.is_empty(), "还没采样就没有历史点");
    }

    #[test]
    fn history_points_are_per_interval_deltas() {
        let monitor = Monitor::new();
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/a",
            status: 200,
            elapsed: Duration::from_millis(1),
        });
        monitor.sample(&[pool(1, 10)]);
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/a",
            status: 200,
            elapsed: Duration::from_millis(1),
        });
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/a",
            status: 200,
            elapsed: Duration::from_millis(1),
        });
        monitor.sample(&[pool(2, 10)]);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        let per_interval: Vec<u64> = report.history.iter().map(|p| p.requests).collect();
        assert_eq!(per_interval, vec![1, 2]);
        assert_eq!(report.history[1].pool_in_use, 2);
        assert_eq!(report.traffic.requests, 3, "窗口内全部请求");
    }

    /// 「最近」只看 5 分钟:一小时窗口里早就过去的错误,不算现在不正常。
    #[test]
    fn recent_traffic_forgets_older_requests() {
        let monitor = Monitor::new();
        let request = |route, status| {
            monitor.record_request(RequestOutcome {
                audience: Audience::Frontend,
                method: "GET",
                route,
                status,
                elapsed: Duration::from_millis(1),
            });
        };
        request("/old", 500);
        monitor.sample(&[]);
        for snapshot in monitor.ring.lock().unwrap().iter_mut() {
            snapshot.at -= TimeDuration::minutes(6);
        }
        request("/new", 500);
        request("/new", 500);
        request("/other", 500);
        request("/fine", 200);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(report.traffic.errors_5xx, 4);
        assert_eq!(report.recent.traffic.requests, 4);
        assert_eq!(report.recent.traffic.errors_5xx, 3);
        let worst = report.recent.most_failing.unwrap();
        assert_eq!((worst.route.as_str(), worst.errors_5xx), ("/new", 2));
    }

    #[test]
    fn tasks_remember_restarts_for_a_day() {
        let monitor = Monitor::new();
        monitor.task_registered("quiet");
        monitor.task_ran("worker", Some(7));
        monitor.task_failed("worker");
        let of = |name: &str| {
            let report = monitor.report(InstanceRole::App, vec![], vec![]);
            report
                .tasks
                .into_iter()
                .find(|task| task.name == name)
                .unwrap()
        };
        assert!(of("quiet").running && of("quiet").last_run_at.is_none());
        assert!(!of("worker").running);
        monitor.task_restarted("worker");
        let worker = of("worker");
        assert!(worker.running);
        assert_eq!((worker.restarts, worker.last_count), (1, Some(7)));
        monitor
            .tasks
            .lock()
            .unwrap()
            .get_mut("worker")
            .unwrap()
            .restarts[0] -= TimeDuration::hours(25);
        assert_eq!(of("worker").restarts, 0);
    }

    #[test]
    fn window_drops_evicted_samples() {
        let monitor = Monitor::new();
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/old",
            status: 200,
            elapsed: Duration::from_millis(1),
        });
        for _ in 0..CAPACITY {
            monitor.sample(&[]);
        }
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/new",
            status: 200,
            elapsed: Duration::from_millis(1),
        });
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(report.traffic.requests, 1, "最老的请求已滑出窗口");
        assert_eq!(report.routes.len(), 1);
        assert_eq!(report.routes[0].route, "/new");
        assert_eq!(report.history.len(), CAPACITY - 1);
    }

    #[test]
    fn background_tasks_are_listed_even_when_idle() {
        let monitor = Monitor::new();
        monitor.outbox_registered("idm");
        monitor.projector_pending(
            "search",
            ConsumerBacklog {
                pending: 5,
                ack_pending: 1,
            },
        );
        monitor.outbox_published("idm", 3);
        monitor.projector_result(
            "search",
            ProjectorOutcome::Ok,
            Some(Duration::from_millis(40)),
        );
        monitor.projector_result("search", ProjectorOutcome::Poison, None);
        monitor.projector_result("search", ProjectorOutcome::Shutdown, None);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(report.outbox.len(), 1);
        assert_eq!(report.outbox[0].published, 3);
        let projector = &report.projectors[0];
        assert_eq!(
            (projector.processed, projector.failed, projector.pending),
            (1, 1, Some(5))
        );
        assert_eq!(projector.last_lag_ms, Some(40.0));
    }

    #[test]
    fn take_minute_returns_increments_since_last_take() {
        let monitor = Monitor::new();
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/a",
            status: 200,
            elapsed: Duration::from_millis(2),
        });
        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/a",
            status: 503,
            elapsed: Duration::from_millis(2),
        });
        monitor.record_db("pg.widgets.list", Duration::from_millis(3));
        monitor.sample(&[pool(3, 10)]);
        let bucket = OffsetDateTime::now_utc();
        let first = take_minute(&monitor, "combined", bucket, &[pool(1, 10)]);
        assert_eq!(first.totals.requests, 2);
        assert_eq!(first.totals.errors_5xx, 1);
        assert_eq!(first.totals.db_calls, 1);
        assert_eq!(first.totals.pool_in_use_max, 3, "取这一分钟内的最大值");
        assert_eq!(first.routes.len(), 1);
        assert_eq!(first.db_operations[0].operation, "pg.widgets.list");

        monitor.record_request(RequestOutcome {
            audience: Audience::Frontend,
            method: "GET",
            route: "/b",
            status: 200,
            elapsed: Duration::from_millis(2),
        });
        let second = take_minute(&monitor, "combined", bucket, &[]);
        assert_eq!(second.totals.requests, 1, "只含上次之后的增量");
        assert_eq!(second.routes[0].route, "/b");
        assert_eq!(second.totals.pool_in_use_max, 0, "峰值每分钟重置");
    }

    #[test]
    fn sse_and_in_flight_are_gauges() {
        let monitor = Monitor::new();
        monitor.sse_opened("widgets");
        monitor.sse_opened("widgets");
        monitor.sse_closed("widgets");
        let guard = monitor.request_started();
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(report.sse[0].connections, 1);
        assert_eq!(report.in_flight, 1);
        drop(guard);
        assert_eq!(
            monitor
                .report(InstanceRole::Combined, vec![], vec![])
                .in_flight,
            0
        );
    }

    /// 同一个接口两边都调:分开各算各的,合起来是两边之和。
    #[test]
    fn sides_are_counted_apart() {
        let monitor = Monitor::new();
        let request = |audience, route, status| {
            monitor.record_request(RequestOutcome {
                audience,
                method: "GET",
                route,
                status,
                elapsed: Duration::from_millis(1),
            });
        };
        request(Audience::Frontend, "/shared", 200);
        request(Audience::Admin, "/shared", 200);
        request(Audience::Admin, "/shared", 500);
        request(Audience::Admin, "/broken", 500);
        monitor.sample(&[]);

        let report = monitor.report(InstanceRole::App, vec![], vec![]);
        assert_eq!(report.routes[0].requests, 3);
        let [frontend, admin] = report.sides.as_slice() else {
            panic!("{:?}", report.sides);
        };
        assert_eq!(frontend.recent.traffic.requests, 1);
        assert_eq!(frontend.failing_since, None);
        assert_eq!(admin.recent.traffic.errors_5xx, 2);
        assert_eq!(admin.routes.len(), 2);
        assert_eq!(admin.failing_since, Some(report.history[0].at));

        let minute = monitor.take_minute("app", OffsetDateTime::now_utc(), &[pool(3, 10)]);
        let seen: Vec<(&str, u64, u64)> = minute
            .iter()
            .map(|record| {
                let PeriodTotals {
                    requests,
                    pool_in_use_max,
                    ..
                } = record.totals;
                (record.instance.as_str(), requests, pool_in_use_max)
            })
            .collect();
        assert_eq!(
            seen,
            [("app", 4, 3), ("app/frontend", 1, 0), ("app/admin", 3, 0)]
        );
    }

    /// 隔了 5 分钟以上的那次是另一回事。
    #[test]
    fn an_incident_starts_after_a_quiet_spell() {
        let moment = |seconds_ago: i64, errors_5xx| {
            let total = RouteAccumulator {
                errors_5xx,
                ..Default::default()
            };
            (
                OffsetDateTime::UNIX_EPOCH - TimeDuration::seconds(seconds_ago),
                total,
            )
        };
        let moments =
            [(1000, 1), (600, 1), (450, 0), (300, 2), (0, 1)].map(|(ago, n)| moment(ago, n));
        let failing = |total: &RouteAccumulator| total.errors_5xx > 0;
        assert_eq!(since_when(&moments, failing), Some(moments[1].0));
        assert_eq!(since_when(&moments[2..3], failing), None);
    }

    /// 两次采样之间的高峰要留下来,而且只算进那一格。
    #[test]
    fn concurrency_peaks_between_samples_are_kept() {
        let monitor = Monitor::new();
        let first = monitor.request_started();
        drop([monitor.request_started(), monitor.request_started()]);
        monitor.sample(&[]);
        drop(first);
        monitor.sample(&[]);
        monitor.sample(&[]);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        let peaks: Vec<i64> = report.history.iter().map(|point| point.in_flight).collect();
        assert_eq!(peaks, [3, 1, 0]);
        let minute = take_minute(&monitor, "app", OffsetDateTime::now_utc(), &[]);
        assert_eq!(minute.totals.in_flight_max, 3);
    }

    /// 让 `mutex` 中毒:另起一个线程持锁时 panic。
    fn poison<T: Send>(mutex: &Mutex<T>) {
        thread::scope(|scope| {
            let result = scope
                .spawn(|| {
                    let _guard = mutex.lock();
                    panic!("测试:持锁时 panic,让锁中毒");
                })
                .join();
            assert!(result.is_err());
        });
        assert!(mutex.is_poisoned());
    }

    fn requests(monitor: &Monitor, count: usize) {
        for _ in 0..count {
            monitor.record_request(RequestOutcome {
                audience: Audience::Frontend,
                method: "GET",
                route: "/a",
                status: 200,
                elapsed: Duration::from_millis(1),
            });
        }
    }

    fn sse_connections(report: &InstanceReport) -> Vec<i64> {
        report.sse.iter().map(|status| status.connections).collect()
    }

    #[test]
    fn ring_poison_rebases_on_current_counts_instead_of_zero() {
        let monitor = Monitor::new();
        requests(&monitor, 5);
        monitor.sample(&[]);
        poison(&monitor.ring);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(report.traffic.requests, 0, "不把启动以来的累计量当成窗口量");
        assert!(!monitor.ring.is_poisoned());

        requests(&monitor, 1);
        monitor.sample(&[]);
        requests(&monitor, 1);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(report.traffic.requests, 2, "重建之后照常累计");
        let history: Vec<u64> = report.history.iter().map(|point| point.requests).collect();
        assert_eq!(history, vec![1]);
    }

    #[test]
    fn ring_poison_during_sample_does_not_duplicate_the_snapshot() {
        let monitor = Monitor::new();
        requests(&monitor, 3);
        poison(&monitor.ring);
        monitor.sample(&[]);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert!(report.history.is_empty(), "这份快照成了基线,不再重复进缓冲");
        assert_eq!(report.traffic.requests, 0);
    }

    #[test]
    fn minute_poison_does_not_flush_cumulative_totals() {
        let monitor = Monitor::new();
        let bucket = OffsetDateTime::now_utc();
        requests(&monitor, 10);
        assert_eq!(
            take_minute(&monitor, "combined", bucket, &[])
                .totals
                .requests,
            10
        );
        requests(&monitor, 3);
        poison(&monitor.minute);
        let spiked = take_minute(&monitor, "combined", bucket, &[]);
        assert_eq!(
            spiked.totals.requests, 0,
            "丢掉这一段,而不是把累计 13 条写成一分钟的量"
        );
        assert!(!monitor.minute.is_poisoned());

        requests(&monitor, 2);
        assert_eq!(
            take_minute(&monitor, "combined", bucket, &[])
                .totals
                .requests,
            2
        );
    }

    #[test]
    fn live_poison_restarts_counting_without_spikes_and_keeps_sse() {
        let monitor = Monitor::new();
        let bucket = OffsetDateTime::now_utc();
        monitor.sse_opened("widgets");
        monitor.sse_opened("widgets");
        requests(&monitor, 5);
        monitor.sample(&[]);
        assert_eq!(
            take_minute(&monitor, "combined", bucket, &[])
                .totals
                .requests,
            5
        );
        requests(&monitor, 3);

        poison(&monitor.live);
        requests(&monitor, 1);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert!(!monitor.live.is_poisoned());
        assert_eq!(
            report.traffic.requests, 1,
            "窗口从换代起算,不含旧代、也不被旧基线减成 0"
        );
        assert_eq!(
            sse_connections(&report),
            vec![2],
            "SSE 连接数是当前状态,不清零"
        );

        monitor.sample(&[]);
        requests(&monitor, 1);
        let minute = take_minute(&monitor, "combined", bucket, &[]);
        assert_eq!(minute.totals.requests, 2, "这一分钟只含新一代的增量");
        assert_eq!(
            monitor
                .report(InstanceRole::Combined, vec![], vec![])
                .traffic
                .requests,
            2
        );

        for _ in 0..3 {
            monitor.sse_closed("widgets");
        }
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(sse_connections(&report), vec![0], "多断开的不会减成负数");
    }

    #[test]
    fn snapshot_taken_before_live_reset_is_discarded() {
        let monitor = Monitor::new();
        requests(&monitor, 5);
        let process = monitor.process_status(CpuUsage::KeepLast);
        let stale = monitor.snapshot(OffsetDateTime::now_utc(), &[], &process);
        poison(&monitor.live);
        requests(&monitor, 1);
        monitor.sample(&[]);
        let bucket = OffsetDateTime::now_utc();
        assert_eq!(
            take_minute(&monitor, "combined", bucket, &[])
                .totals
                .requests,
            1
        );

        assert_eq!(monitor.ring_for(&stale).1, Alignment::Stale);
        assert_eq!(monitor.minute_for(&stale).1, Alignment::Stale);
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(report.traffic.requests, 1);
        assert_eq!(report.history.len(), 1, "过时快照没有进缓冲");
    }

    #[test]
    fn sse_poison_never_goes_negative() {
        let monitor = Monitor::new();
        monitor.sse_opened("widgets");
        monitor.sse_opened("widgets");
        poison(&monitor.sse);
        for _ in 0..3 {
            monitor.sse_closed("widgets");
        }
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert!(
            sse_connections(&report)
                .iter()
                .all(|&connections| connections >= 0)
        );
        monitor.sse_opened("widgets");
        monitor.sse_closed("widgets");
        monitor.sse_closed("widgets");
        let report = monitor.report(InstanceRole::Combined, vec![], vec![]);
        assert_eq!(sse_connections(&report), vec![0]);
    }
}
