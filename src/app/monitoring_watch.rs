//! 监控页要用、又不能每个请求现查的东西:服务器报告、数据库状况、Redis / NATS 的占用。[`MonitoringWatch`] 定时取一遍,
//! 留着最近一份给接口用,同时把读数存成曲线。只在提供监控页的进程里跑(app / 单进程)。

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::Serialize;
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;
use tokio::time as tokio_time;
use utoipa::ToSchema;

use crate::app::probes::{NatsUsage, Probes, RedisUsage};
use crate::infra::monitor::active_users::{Audience, ONLINE_WINDOW, OnlineUsers};
use crate::infra::monitor::assessment::{self, Assessment, CPU_REPORTS_NEEDED, Evidence};
use crate::infra::monitor::database_report::{DatabaseInspector, DatabaseReport};
use crate::infra::monitor::gauge::{Gauge, GaugeReading};
use crate::infra::monitor::histogram::Histogram;
use crate::infra::monitor::host_report::{BackupRun, DiskUsageKind, HostRecords, HostReport};
use crate::infra::monitor::marker::{Marker, MarkerKind};
use crate::infra::monitor::report::InstanceReport;
use crate::infra::monitor::store::{OpsStore, Tier};
use crate::infra::monitor::{SAMPLE_INTERVAL, lock_or_reset, logs};
use crate::infra::telemetry;
use crate::kernel::hidden_accounts::HiddenAccounts;
use crate::kernel::time_range::TimeRange;

/// 看最近多久的涨幅。
const TREND: Duration = Duration::days(7);
/// 涨幅多久重算一次。
const TREND_EVERY: Duration = Duration::minutes(10);

/// 服务器页的数据。
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct ServerReport {
    /// `false` = 这套部署没有服务器报告(本地开发)。
    pub configured: bool,
    /// 空 = 收集脚本还没跑过。
    pub report: Option<HostReport>,
    /// 照最近 7 天的速度,磁盘还有几天写满。空 = 没在涨,或者数据还不够。
    pub disk_days_left: Option<f64>,
    /// 磁盘上各样东西最近 7 天涨了多少。
    pub disk_growth: Vec<DiskGrowth>,
    /// 最近的备份,新的在前。
    pub backups: Vec<BackupRun>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct DiskGrowth {
    pub kind: DiskUsageKind,
    /// 变小了是负数。
    pub bytes: i64,
}

/// 数据库和依赖页的数据。
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct DependenciesReport {
    /// 空 = 没配 ops 数据库,或者还没查到。
    pub database: Option<DatabaseReport>,
    /// 数据库最近 7 天涨了多少字节。数据还不够时为空。
    pub database_growth_bytes: Option<i64>,
    pub redis: Option<RedisUsage>,
    pub nats: Option<NatsUsage>,
}

#[derive(Default)]
struct Latest {
    /// 空 = 还没读过。
    host: Option<HostRecords>,
    recent_cpu: VecDeque<f64>,
    trend: Trend,
    database: Option<DatabaseReport>,
    redis: Option<RedisUsage>,
    nats: Option<NatsUsage>,
    /// 最近一小时打开页面用的时间,前台后台分开;没有人访问的那边不在里面。
    pages: BTreeMap<Audience, Histogram>,
    online: Option<OnlineUsers>,
}

/// 最近 7 天的涨幅。
#[derive(Clone, Default)]
struct Trend {
    disk_days_left: Option<f64>,
    disk: Vec<DiskGrowth>,
    database_bytes: Option<i64>,
}

/// 定时取数的任务,以及最近一份数据。
#[derive(Default)]
pub struct MonitoringWatch {
    host_directory: Option<PathBuf>,
    inspector: Option<DatabaseInspector>,
    /// 在线人数里不能出现的账号从哪查。没有就不数人。
    hidden_accounts: Option<Arc<dyn HiddenAccounts>>,
    latest: Mutex<Latest>,
}

impl MonitoringWatch {
    /// `host_directory` = 服务器报告的目录,`inspector` = 查数据库用的;没有就不看那一样。
    #[must_use]
    pub fn new(host_directory: Option<PathBuf>, inspector: Option<DatabaseInspector>) -> Self {
        Self {
            host_directory,
            inspector,
            hidden_accounts: None,
            latest: Mutex::default(),
        }
    }

    /// 数在线人数,不数隐藏账号。
    #[must_use]
    pub fn with_online_users(mut self, hidden_accounts: Arc<dyn HiddenAccounts>) -> Self {
        self.hidden_accounts = Some(hidden_accounts);
        self
    }

    #[must_use]
    pub fn online(&self) -> Option<OnlineUsers> {
        self.latest().online
    }

    fn latest(&self) -> MutexGuard<'_, Latest> {
        lock_or_reset(&self.latest, Latest::default)
    }

    /// 结合各进程的报告下结论。
    #[must_use]
    pub fn assess(&self, instances: &[InstanceReport], now: OffsetDateTime) -> Assessment {
        let latest = self.latest();
        let recent_cpu: Vec<f64> = latest.recent_cpu.iter().copied().collect();
        Assessment::new(&Evidence {
            now,
            instances,
            host: latest.host.as_ref(),
            database: latest.database.as_ref(),
            pages: &latest.pages,
            recent_cpu: &recent_cpu,
            disk_days_left: latest.trend.disk_days_left,
        })
    }

    #[must_use]
    pub fn server(&self) -> ServerReport {
        let latest = self.latest();
        let records = latest.host.clone().unwrap_or_default();
        ServerReport {
            configured: self.host_directory.is_some(),
            report: records.report,
            disk_days_left: latest.trend.disk_days_left,
            disk_growth: latest.trend.disk.clone(),
            backups: records.backups,
        }
    }

    #[must_use]
    pub fn dependencies(&self) -> DependenciesReport {
        let latest = self.latest();
        DependenciesReport {
            database: latest.database.clone(),
            database_growth_bytes: latest.trend.database_bytes,
            redis: latest.redis.clone(),
            nats: latest.nats.clone(),
        }
    }

    /// 每 [`SAMPLE_INTERVAL`] 取一遍,直到关停。
    pub async fn run(
        self: Arc<Self>,
        store: Arc<dyn OpsStore>,
        probes: Probes,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut tick = tokio_time::interval(SAMPLE_INTERVAL);
        tick.set_missed_tick_behavior(tokio_time::MissedTickBehavior::Delay);
        let mut trend_at: Option<OffsetDateTime> = None;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.wait_for(|stopping| *stopping) => return,
            }
            let now = OffsetDateTime::now_utc();
            self.refresh(&*store, &probes, now).await;
            if trend_at.is_none_or(|at| now - at >= TREND_EVERY) {
                trend_at = Some(now);
                match self.trend(&*store, now).await {
                    Ok(trend) => self.latest().trend = trend,
                    Err(error) => {
                        tracing::warn!(target: logs::STORE_TARGET, %error, "监控:读取最近 7 天的读数失败");
                    }
                }
            }
            telemetry::task_ran("monitoring_watch", None);
        }
    }

    /// 取一遍。哪一样取不到,那一样留着上次的,不影响别的。
    pub async fn refresh(&self, store: &dyn OpsStore, probes: &Probes, now: OffsetDateTime) {
        let (redis, nats) = tokio::join!(probes.redis_usage(), probes.nats_usage());
        let mut readings: Vec<GaugeReading> = Vec::new();
        if let Some(redis) = &redis {
            readings.push(GaugeReading {
                gauge: Gauge::RedisMemoryBytes,
                value: redis.memory_bytes as f64,
            });
        }
        {
            let mut latest = self.latest();
            latest.redis = redis;
            latest.nats = nats;
        }
        if let Some(inspector) = &self.inspector {
            match inspector.inspect().await {
                Ok(report) => {
                    readings.extend(report.gauges());
                    self.latest().database = Some(report);
                }
                Err(error) => {
                    // 旧的不留:等锁、连接数这些,过时了只会误导人。
                    self.latest().database = None;
                    tracing::warn!(target: logs::STORE_TARGET, %error, "监控:查询数据库状况失败");
                }
            }
        }
        let online = self.count_online(store, now).await;
        if let Some(OnlineUsers { frontend, admin }) = online {
            readings.extend([
                GaugeReading {
                    gauge: Gauge::OnlineFrontendUsers,
                    value: frontend as f64,
                },
                GaugeReading {
                    gauge: Gauge::OnlineAdminUsers,
                    value: admin as f64,
                },
            ]);
        }
        self.latest().online = online;
        let last_hour = TimeRange {
            from: now - Duration::HOUR,
            to: now,
        };
        match store.page_totals(Tier::Minute, last_hour).await {
            Ok(pages) => {
                let mut sides: BTreeMap<Audience, Histogram> = BTreeMap::new();
                for page in pages.iter().filter(|page| page.load.total() > 0) {
                    if let Some(audience) = Audience::of_page(&page.page) {
                        sides.entry(audience).or_default().add(&page.load);
                    }
                }
                self.latest().pages = sides;
            }
            Err(error) => {
                tracing::warn!(target: logs::STORE_TARGET, %error, "监控:读取页面访问失败");
            }
        }
        let mut stored = store.record_gauges(now, &readings).await;
        if let Some(directory) = &self.host_directory {
            match HostRecords::read(directory).await {
                Ok(records) => {
                    if let Err(error) = self.accept_host(store, records).await {
                        stored = Err(error);
                    }
                }
                Err(error) => tracing::warn!(%error, "监控:读取服务器报告失败"),
            }
        }
        if let Err(error) = stored {
            tracing::warn!(target: logs::STORE_TARGET, %error, "监控:写读数失败");
        }
    }

    /// 查不到隐藏账号的名单就不数:宁可没有数,也不把系统所有者数进去。
    async fn count_online(&self, store: &dyn OpsStore, now: OffsetDateTime) -> Option<OnlineUsers> {
        let hidden = match self.hidden_accounts.as_ref()?.hidden_account_ids().await {
            Ok(hidden) => hidden,
            Err(error) => {
                tracing::warn!(%error, "监控:查不到隐藏账号,先不数在线人数");
                return None;
            }
        };
        match store.online_users(now - ONLINE_WINDOW, &hidden).await {
            Ok(online) => Some(online),
            Err(error) => {
                tracing::warn!(target: logs::STORE_TARGET, %error, "监控:读取在线人数失败");
                None
            }
        }
    }

    /// 收下一份服务器报告;和上次是同一份就不再存。
    async fn accept_host(&self, store: &dyn OpsStore, records: HostRecords) -> anyhow::Result<()> {
        let fresh = {
            let mut latest = self.latest();
            let seen = latest
                .host
                .as_ref()
                .and_then(|known| known.report.as_ref())
                .map(|report| report.at);
            let fresh = records
                .report
                .clone()
                .filter(|report| Some(report.at) != seen);
            if let Some(cpu) = fresh.as_ref().and_then(|report| report.cpu_percent) {
                latest.recent_cpu.push_back(cpu);
                while latest.recent_cpu.len() > CPU_REPORTS_NEEDED {
                    latest.recent_cpu.pop_front();
                }
            }
            latest.host = Some(records.clone());
            fresh
        };
        let Some(report) = fresh else {
            return Ok(());
        };
        store.record_gauges(report.at, &report.gauges()).await?;
        let mut markers = records.releases;
        markers.push(Marker {
            at: report.booted_at,
            kind: MarkerKind::HostBooted,
            label: String::new(),
        });
        store.record_markers(&markers).await
    }

    async fn trend(&self, store: &dyn OpsStore, now: OffsetDateTime) -> anyhow::Result<Trend> {
        const KINDS: [DiskUsageKind; 6] = [
            DiskUsageKind::Backups,
            DiskUsageKind::Uploads,
            DiskUsageKind::Database,
            DiskUsageKind::Images,
            DiskUsageKind::Logs,
            DiskUsageKind::Other,
        ];
        let mut gauges = vec![Gauge::HostDiskUsedBytes, Gauge::DatabaseBytes];
        gauges.extend(KINDS.map(Gauge::from));
        let rows = store
            .gauge_series(
                Tier::Hour,
                TimeRange {
                    from: now - TREND,
                    to: now,
                },
                Duration::HOUR,
                &gauges,
            )
            .await?;
        let of = |gauge: Gauge| -> Vec<(OffsetDateTime, f64)> {
            rows.iter()
                .filter(|row| row.gauge == gauge)
                .map(|row| (row.bucket, row.value))
                .collect()
        };
        // 数据不满 7 天时不给涨幅:页面上写的是「近 7 天」。留半天余量,停过一阵机也算。
        let growth = |gauge: Gauge| -> Option<i64> {
            let samples = of(gauge);
            let (first, last) = (samples.first()?, samples.last()?);
            (last.0 - first.0 >= TREND - Duration::hours(12)).then_some((last.1 - first.1) as i64)
        };
        let available = self
            .latest()
            .host
            .as_ref()
            .and_then(|records| records.report.as_ref())
            .map(|report| report.disk.available_bytes as f64);
        Ok(Trend {
            disk_days_left: available.and_then(|available| {
                assessment::days_until_full(&of(Gauge::HostDiskUsedBytes), available)
            }),
            disk: KINDS
                .into_iter()
                .filter_map(|kind| {
                    growth(Gauge::from(kind)).map(|bytes| DiskGrowth { kind, bytes })
                })
                .collect(),
            database_bytes: growth(Gauge::DatabaseBytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::env;

    use tokio::fs;
    use uuid::Uuid;

    use super::*;
    use crate::infra::monitor::store::MemoryOpsStore;

    fn host(at: &str, cpu: f64) -> String {
        format!(
            r#"{{"at":"{at}","booted_at":"2026-12-29T02:03:20Z","cpu_count":4,"cpu_percent":{cpu},
            "memory_total_bytes":100,"memory_used_bytes":50,"network_received_bytes":1,"network_sent_bytes":1,
            "disk":{{"total_bytes":100,"used_bytes":60,"available_bytes":40}},"containers":[]}}"#
        )
    }

    /// 同一份报告读多少遍都只算一次;发版和开机记成标记,重复上报不重复。
    #[tokio::test]
    async fn a_report_counts_once() {
        let directory = env::temp_dir().join(format!("watch-{}", Uuid::now_v7()));
        fs::create_dir_all(&directory).await.unwrap();
        fs::write(
            directory.join("releases.jsonl"),
            "{\"at\":\"2026-12-31T10:30:00Z\",\"kind\":\"release\",\"label\":\"abc\"}\n",
        )
        .await
        .unwrap();
        let store = MemoryOpsStore::new();
        let watch = MonitoringWatch::new(Some(directory.clone()), None);
        let now = OffsetDateTime::now_utc();
        assert!(watch.server().configured);
        assert!(watch.server().report.is_none());

        for (at, cpu) in [
            ("2026-12-31T16:00:00Z", 10.0),
            ("2026-12-31T16:00:00Z", 10.0),
            ("2026-12-31T16:01:00Z", 20.0),
        ] {
            fs::write(directory.join("host.json"), host(at, cpu))
                .await
                .unwrap();
            watch.refresh(&store, &Probes::default(), now).await;
        }

        assert_eq!(watch.latest().recent_cpu, [10.0, 20.0]);
        let everything = TimeRange {
            from: OffsetDateTime::UNIX_EPOCH,
            to: now + Duration::days(1),
        };
        let kinds: Vec<MarkerKind> = store
            .markers(everything)
            .await
            .unwrap()
            .iter()
            .map(|marker| marker.kind)
            .collect();
        assert_eq!(kinds, [MarkerKind::HostBooted, MarkerKind::Release]);
        assert_eq!(watch.server().report.unwrap().cpu_percent, Some(20.0));
    }

    /// 涨幅要攒够 7 天才给;预计写满的天数两天就能估。
    #[tokio::test]
    async fn trend_needs_a_week() {
        let directory = env::temp_dir().join(format!("watch-{}", Uuid::now_v7()));
        fs::create_dir_all(&directory).await.unwrap();
        fs::write(
            directory.join("host.json"),
            host("2026-12-31T16:00:00Z", 1.0),
        )
        .await
        .unwrap();
        let watch = MonitoringWatch::new(Some(directory), None);
        let now = OffsetDateTime::now_utc();
        watch
            .refresh(&MemoryOpsStore::new(), &Probes::default(), now)
            .await;

        let trend_over = async |days: i64| {
            let store = MemoryOpsStore::new();
            // 内存实现只留一天:从新到旧写,旧的不会被挤掉
            for day in 0..=days {
                let used = 100.0 - 10.0 * day as f64;
                store
                    .record_gauges(
                        now - Duration::hours(23 * day),
                        &[
                            GaugeReading {
                                gauge: Gauge::HostDiskUsedBytes,
                                value: used,
                            },
                            GaugeReading {
                                gauge: Gauge::DiskBackupsBytes,
                                value: used,
                            },
                        ],
                    )
                    .await
                    .unwrap();
            }
            watch.trend(&store, now).await.unwrap()
        };
        let short = trend_over(3).await;
        assert!(short.disk.is_empty());
        assert!((short.disk_days_left.unwrap() - 4.0).abs() < 0.2);
        let long = trend_over(7).await;
        assert_eq!(
            long.disk,
            [DiskGrowth {
                kind: DiskUsageKind::Backups,
                bytes: 70
            }]
        );
    }
}
