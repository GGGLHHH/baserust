//! 服务器报告:部署脚本装的定时任务(baserust-stack 的 `scripts/prod/host-report.sh`)在主机上每分钟写一份,这里读。
//! 应用自己看不到整台服务器和别的容器;让它连 docker 又等于把整台机器交给它,所以由主机写文件、应用只读。
//!
//! 目录(`HOST_REPORT_DIR`)里有三个文件:`host.json`(最近一次的读数,整份替换)、`backups.jsonl`(备份的结果,一次一行)、
//! `releases.jsonl`(发版和退回,一次一行)。

use std::cmp::Reverse;
use std::io;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::fs;
use utoipa::ToSchema;

use super::gauge::{Gauge, GaugeReading};
use super::marker::{Marker, MarkerKind};

/// 服务器最近一次的读数。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct HostReport {
    /// 什么时候采的。
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// 什么时候开的机。
    #[serde(with = "time::serde::rfc3339")]
    pub booted_at: OffsetDateTime,
    pub cpu_count: u32,
    /// 上一次采样到现在的平均占用(0~100)。第一次采样没有。
    pub cpu_percent: Option<f64>,
    pub memory_total_bytes: u64,
    /// 真正被占着的(不含随时能腾出来的缓存)。
    pub memory_used_bytes: u64,
    /// 每秒收多少字节。第一次采样没有。
    pub network_received_bytes: Option<f64>,
    /// 每秒发多少字节。第一次采样没有。
    pub network_sent_bytes: Option<f64>,
    /// 数据所在的磁盘。
    pub disk: DiskSpace,
    /// 备份在另一块盘上时,那块盘。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_disk: Option<DiskSpace>,
    /// 数据所在的磁盘被什么占了。统计一遍要扫目录,每小时才更新一次。
    #[serde(default)]
    pub disk_usage: Vec<DiskUsage>,
    /// 本项目的容器。
    pub containers: Vec<ContainerStatus>,
    /// 每天几点备份(`HH:MM`)。空 = 没开定时备份。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_time: Option<String>,
}

/// 一块磁盘。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiskSpace {
    pub total_bytes: u64,
    pub used_bytes: u64,
    /// 还能写多少。比「总量 − 已用」小一点:文件系统给 root 留了一部分。
    pub available_bytes: u64,
}

impl DiskSpace {
    /// 占用比例(0~1),口径同 `df`:已用 ÷(已用 + 还能写)。
    #[must_use]
    pub fn used_ratio(&self) -> f64 {
        ratio(self.used_bytes, self.used_bytes + self.available_bytes)
    }
}

impl HostReport {
    /// 内存占用比例(0~1)。
    #[must_use]
    pub fn memory_ratio(&self) -> f64 {
        ratio(self.memory_used_bytes, self.memory_total_bytes)
    }

    /// 要存成曲线的读数。
    #[must_use]
    pub fn gauges(&self) -> Vec<GaugeReading> {
        let mut readings = vec![
            GaugeReading {
                gauge: Gauge::HostMemoryPercent,
                value: self.memory_ratio() * 100.0,
            },
            GaugeReading {
                gauge: Gauge::HostDiskPercent,
                value: self.disk.used_ratio() * 100.0,
            },
            GaugeReading {
                gauge: Gauge::HostDiskUsedBytes,
                value: self.disk.used_bytes as f64,
            },
        ];
        let optional = [
            (Gauge::HostCpuPercent, self.cpu_percent),
            (Gauge::HostNetworkReceivedBytes, self.network_received_bytes),
            (Gauge::HostNetworkSentBytes, self.network_sent_bytes),
        ];
        readings.extend(
            optional
                .into_iter()
                .filter_map(|(gauge, value)| value.map(|value| GaugeReading { gauge, value })),
        );
        readings.extend(self.disk_usage.iter().map(|usage| GaugeReading {
            gauge: Gauge::from(usage.kind),
            value: usage.bytes as f64,
        }));
        readings
    }
}

fn ratio(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

/// 磁盘上的东西,按来源分。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiskUsageKind {
    /// 备份(和数据在同一块盘上时才算)。
    Backups,
    /// 上传的文件(MinIO)。
    Uploads,
    /// 数据库。
    Database,
    /// Docker 镜像。
    Images,
    /// 容器日志。
    Logs,
    /// 剩下的:系统、别的程序。
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiskUsage {
    pub kind: DiskUsageKind,
    pub bytes: u64,
}

/// 容器在不在跑。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContainerState {
    Running,
    /// 在跑,但它自己的健康检查没通过。
    Unhealthy,
    /// 反复启动又退出。
    Restarting,
    /// 没在跑。
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ContainerStatus {
    /// compose 里的服务名(如 `pg`)。
    pub name: String,
    pub state: ContainerState,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    /// 这个容器建好以来,docker 因为它异常退出而重启过几次。重新部署会从 0 算起。
    pub restarts: u32,
    /// 上次是不是因为内存超限被杀的。
    pub out_of_memory: bool,
    /// 按单核计,多核可超过 100。
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
    /// 内存上限。空 = 不限。
    pub memory_limit_bytes: Option<u64>,
}

/// 备份了什么。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackupScope {
    /// 数据库 + 上传的文件。
    Full,
    /// 只有数据库(部署前自动做的那份)。
    DatabaseOnly,
}

/// 一次备份的结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BackupRun {
    /// 什么时候开始的。
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub scope: BackupScope,
    pub succeeded: bool,
    #[serde(rename = "duration_secs")]
    pub duration_seconds: u64,
    /// 这一份有多大。没变的文件和上一份共用,实际多占的比它小。失败时没有。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// 失败的原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `releases.jsonl` 的一行。
#[derive(Clone, Debug, Deserialize)]
struct ReleaseEvent {
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    /// `release` / `rollback`。
    kind: MarkerKind,
    label: String,
}

/// 目录里的全部内容。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostRecords {
    /// 空 = 收集脚本没装,或者还没跑过。
    pub report: Option<HostReport>,
    /// 新的在前。
    pub backups: Vec<BackupRun>,
    /// 发版和退回,时间升序。
    pub releases: Vec<Marker>,
}

/// 最多带多少条备份记录(文件本身由写它的脚本截短)。
const BACKUPS_KEPT: usize = 30;

impl HostRecords {
    /// 读目录里的三个文件。文件不存在 = 没有;`host.json` 读不懂时报错,记录里读不懂的行跳过(脚本被中断时可能写了半行)。
    pub async fn read(directory: &Path) -> anyhow::Result<Self> {
        let report = match text_of(directory.join("host.json")).await? {
            Some(text) => Some(serde_json::from_str(&text)?),
            None => None,
        };
        let mut backups: Vec<BackupRun> = lines_of(directory.join("backups.jsonl")).await?;
        backups.sort_by_key(|run| Reverse(run.at));
        backups.truncate(BACKUPS_KEPT);
        let events: Vec<ReleaseEvent> = lines_of(directory.join("releases.jsonl")).await?;
        let mut releases: Vec<Marker> = events
            .into_iter()
            .map(|ReleaseEvent { at, kind, label }| Marker { at, kind, label })
            .collect();
        releases.sort_by_key(|marker| marker.at);
        Ok(Self {
            report,
            backups,
            releases,
        })
    }
}

async fn text_of(path: PathBuf) -> io::Result<Option<String>> {
    match fs::read(path).await {
        // 脚本按字节截短过长的原因,末尾可能剩半个字:换成替代符,别因此整份读不出来。
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

async fn lines_of<T: DeserializeOwned>(path: PathBuf) -> io::Result<Vec<T>> {
    let text = text_of(path).await?.unwrap_or_default();
    Ok(text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use std::env;

    use uuid::Uuid;

    use super::*;

    /// 和 baserust-stack 的 `scripts/tests/host-report.test.sh` 里核对的是同一份样子:改字段两边一起改。
    const HOST: &str = r#"{"at":"2026-12-31T16:00:00Z","booted_at":"2026-12-29T02:03:20Z","cpu_count":4,"cpu_percent":12.5,
        "memory_total_bytes":8000,"memory_used_bytes":2000,"network_received_bytes":10.5,"network_sent_bytes":null,
        "disk":{"total_bytes":1000,"used_bytes":600,"available_bytes":200},
        "disk_usage":[{"kind":"backups","bytes":300},{"kind":"other","bytes":300}],
        "containers":[{"name":"pg","state":"running","started_at":"2026-12-29T01:00:00.123456789Z","restarts":0,
          "out_of_memory":false,"cpu_percent":1.5,"memory_bytes":500,"memory_limit_bytes":null}],
        "backup_time":"03:30"}"#;

    async fn directory() -> PathBuf {
        let directory = env::temp_dir().join(format!("host-report-{}", Uuid::now_v7()));
        fs::create_dir_all(&directory).await.unwrap();
        directory
    }

    #[tokio::test]
    async fn nothing_there_is_not_an_error() {
        let directory = directory().await;
        assert_eq!(
            HostRecords::read(&directory).await.unwrap(),
            HostRecords::default()
        );
        assert_eq!(
            HostRecords::read(&directory.join("missing")).await.unwrap(),
            HostRecords::default()
        );
    }

    #[tokio::test]
    async fn reads_all_three_files() {
        let directory = directory().await;
        fs::write(directory.join("host.json"), HOST).await.unwrap();
        fs::write(
            directory.join("backups.jsonl"),
            "{\"at\":\"2026-12-30T03:30:00Z\",\"scope\":\"full\",\"succeeded\":true,\"duration_secs\":278,\"bytes\":54}\n\
             {\"at\":\"2026-12-31T03:30:00Z\",\"scope\":\"full\",\"succeeded\":false,\"duration_secs\":7,\"error\":\"no space\"}\n\
             {\"at\":\"2026-12-31T0",
        )
        .await
        .unwrap();
        fs::write(
            directory.join("releases.jsonl"),
            "{\"at\":\"2026-12-31T10:30:00Z\",\"kind\":\"release\",\"label\":\"abc1234\"}\n",
        )
        .await
        .unwrap();

        let records = HostRecords::read(&directory).await.unwrap();

        let report = records.report.unwrap();
        assert_eq!(report.disk.used_ratio(), 0.75, "口径同 df,不是 600 / 1000");
        assert_eq!(report.memory_ratio(), 0.25);
        let gauges: Vec<(Gauge, f64)> = report
            .gauges()
            .iter()
            .map(|reading| (reading.gauge, reading.value))
            .collect();
        assert_eq!(
            gauges,
            [
                (Gauge::HostMemoryPercent, 25.0),
                (Gauge::HostDiskPercent, 75.0),
                (Gauge::HostDiskUsedBytes, 600.0),
                (Gauge::HostCpuPercent, 12.5),
                (Gauge::HostNetworkReceivedBytes, 10.5),
                (Gauge::DiskBackupsBytes, 300.0),
                (Gauge::DiskOtherBytes, 300.0),
            ]
        );
        assert_eq!(records.backups.len(), 2, "写了半行的跳过");
        assert!(!records.backups[0].succeeded, "新的在前");
        assert_eq!(records.releases[0].kind, MarkerKind::Release);
    }

    #[tokio::test]
    async fn a_broken_report_is_an_error() {
        let directory = directory().await;
        fs::write(directory.join("host.json"), "{").await.unwrap();
        assert!(HostRecords::read(&directory).await.is_err());
    }
}
