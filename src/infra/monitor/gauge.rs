//! 按时间存的读数([`Gauge`]):服务器资源、数据库和其他依赖的占用。和接口、数据库操作的计数不同,它们只有「当时是多少」,
//! 合并时取大([`super::store::OpsStore::record_gauges`])。

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::host_report::DiskUsageKind;
use super::store::UnknownLabel;

/// 读数的种类。**闭集**:一种一条曲线,存储里按名字存,改名 = 旧数据断开。
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Gauge {
    /// 整台服务器的 CPU 占用(0~100)。
    HostCpuPercent,
    /// 整台服务器的内存占用(0~100)。
    HostMemoryPercent,
    /// 数据所在磁盘的占用(0~100)。
    HostDiskPercent,
    /// 数据所在磁盘用了多少字节。
    HostDiskUsedBytes,
    /// 网络每秒收多少字节。
    HostNetworkReceivedBytes,
    /// 网络每秒发多少字节。
    HostNetworkSentBytes,
    DiskBackupsBytes,
    DiskUploadsBytes,
    DiskDatabaseBytes,
    DiskImagesBytes,
    DiskLogsBytes,
    DiskOtherBytes,
    /// 数据库的连接数。
    DatabaseConnections,
    /// 在等锁的数据库请求数。
    DatabaseLockWaiters,
    /// 数据库大小。
    DatabaseBytes,
    /// Redis 用了多少内存。
    RedisMemoryBytes,
    /// 前台在线的登录用户数。
    OnlineFrontendUsers,
    /// 后台在线的登录用户数。
    OnlineAdminUsers,
}

impl Gauge {
    pub const ALL: [Gauge; 18] = [
        Gauge::HostCpuPercent,
        Gauge::HostMemoryPercent,
        Gauge::HostDiskPercent,
        Gauge::HostDiskUsedBytes,
        Gauge::HostNetworkReceivedBytes,
        Gauge::HostNetworkSentBytes,
        Gauge::DiskBackupsBytes,
        Gauge::DiskUploadsBytes,
        Gauge::DiskDatabaseBytes,
        Gauge::DiskImagesBytes,
        Gauge::DiskLogsBytes,
        Gauge::DiskOtherBytes,
        Gauge::DatabaseConnections,
        Gauge::DatabaseLockWaiters,
        Gauge::DatabaseBytes,
        Gauge::RedisMemoryBytes,
        Gauge::OnlineFrontendUsers,
        Gauge::OnlineAdminUsers,
    ];

    /// 存储里的名字(与 serde 同名)。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Gauge::HostCpuPercent => "host_cpu_percent",
            Gauge::HostMemoryPercent => "host_memory_percent",
            Gauge::HostDiskPercent => "host_disk_percent",
            Gauge::HostDiskUsedBytes => "host_disk_used_bytes",
            Gauge::HostNetworkReceivedBytes => "host_network_received_bytes",
            Gauge::HostNetworkSentBytes => "host_network_sent_bytes",
            Gauge::DiskBackupsBytes => "disk_backups_bytes",
            Gauge::DiskUploadsBytes => "disk_uploads_bytes",
            Gauge::DiskDatabaseBytes => "disk_database_bytes",
            Gauge::DiskImagesBytes => "disk_images_bytes",
            Gauge::DiskLogsBytes => "disk_logs_bytes",
            Gauge::DiskOtherBytes => "disk_other_bytes",
            Gauge::DatabaseConnections => "database_connections",
            Gauge::DatabaseLockWaiters => "database_lock_waiters",
            Gauge::DatabaseBytes => "database_bytes",
            Gauge::RedisMemoryBytes => "redis_memory_bytes",
            Gauge::OnlineFrontendUsers => "online_frontend_users",
            Gauge::OnlineAdminUsers => "online_admin_users",
        }
    }
}

impl From<DiskUsageKind> for Gauge {
    fn from(kind: DiskUsageKind) -> Self {
        match kind {
            DiskUsageKind::Backups => Gauge::DiskBackupsBytes,
            DiskUsageKind::Uploads => Gauge::DiskUploadsBytes,
            DiskUsageKind::Database => Gauge::DiskDatabaseBytes,
            DiskUsageKind::Images => Gauge::DiskImagesBytes,
            DiskUsageKind::Logs => Gauge::DiskLogsBytes,
            DiskUsageKind::Other => Gauge::DiskOtherBytes,
        }
    }
}

impl FromStr for Gauge {
    type Err = UnknownLabel;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Gauge::ALL
            .into_iter()
            .find(|gauge| gauge.as_str() == text)
            .ok_or(UnknownLabel { kind: "gauge" })
    }
}

/// 某一时刻的一个读数。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GaugeReading {
    pub gauge: Gauge,
    pub value: f64,
}

/// 曲线上的一个点:这一格里的最大值。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GaugeRow {
    pub gauge: Gauge,
    /// 格子的起点。
    pub bucket: OffsetDateTime,
    pub value: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for gauge in Gauge::ALL {
            assert_eq!(gauge.as_str().parse::<Gauge>().unwrap(), gauge);
            assert_eq!(
                serde_json::to_value(gauge).unwrap(),
                serde_json::json!(gauge.as_str())
            );
        }
        assert!("nope".parse::<Gauge>().is_err());
    }
}
