//! 曲线上的标记([`Marker`]):什么时候发过版、进程什么时候重启过、服务器什么时候开的机。很多故障紧跟在它们后面。

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;

use super::store::UnknownLabel;

/// 发版前后这么久以内的进程启动,是发版带来的,不另外标。
const PART_OF_RELEASE: Duration = Duration::minutes(15);

/// 发生了什么。
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MarkerKind {
    /// 部署了新版本。
    Release,
    /// 退回了旧版本。
    Rollback,
    /// 进程启动(不是发版带来的)。
    ProcessStarted,
    /// 服务器开机。
    HostBooted,
}

impl MarkerKind {
    pub const ALL: [MarkerKind; 4] = [
        MarkerKind::Release,
        MarkerKind::Rollback,
        MarkerKind::ProcessStarted,
        MarkerKind::HostBooted,
    ];

    /// 存储里的名字(与 serde 同名)。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            MarkerKind::Release => "release",
            MarkerKind::Rollback => "rollback",
            MarkerKind::ProcessStarted => "process_started",
            MarkerKind::HostBooted => "host_booted",
        }
    }
}

impl FromStr for MarkerKind {
    type Err = UnknownLabel;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        MarkerKind::ALL
            .into_iter()
            .find(|kind| kind.as_str() == text)
            .ok_or(UnknownLabel { kind: "marker" })
    }
}

/// 曲线上的一个标记。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Marker {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub kind: MarkerKind,
    /// 发版 / 退回:版本名;进程启动:哪个进程;开机:空。
    pub label: String,
}

/// 去掉发版、开机带来的进程启动:页面上一次发版只标一条线。`markers` 要按时间升序。
#[must_use]
pub fn without_consequences(markers: Vec<Marker>) -> Vec<Marker> {
    let causes: Vec<OffsetDateTime> = markers
        .iter()
        .filter(|marker| marker.kind != MarkerKind::ProcessStarted)
        .map(|marker| marker.at)
        .collect();
    markers
        .into_iter()
        .filter(|marker| {
            marker.kind != MarkerKind::ProcessStarted
                || !causes
                    .iter()
                    .any(|cause| (marker.at - *cause).abs() <= PART_OF_RELEASE)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(minute: i64, kind: MarkerKind) -> Marker {
        Marker {
            at: OffsetDateTime::UNIX_EPOCH + Duration::minutes(minute),
            kind,
            label: String::new(),
        }
    }

    #[test]
    fn a_release_hides_the_restarts_it_caused() {
        let kept = without_consequences(vec![
            marker(0, MarkerKind::ProcessStarted),
            marker(30, MarkerKind::ProcessStarted),
            marker(32, MarkerKind::Release),
            marker(33, MarkerKind::ProcessStarted),
            marker(48, MarkerKind::ProcessStarted),
        ]);
        let left: Vec<(i64, MarkerKind)> = kept
            .iter()
            .map(|marker| (marker.at.unix_timestamp() / 60, marker.kind))
            .collect();
        assert_eq!(
            left,
            [
                (0, MarkerKind::ProcessStarted),
                (32, MarkerKind::Release),
                (48, MarkerKind::ProcessStarted)
            ]
        );
    }

    #[test]
    fn names_round_trip() {
        for kind in MarkerKind::ALL {
            assert_eq!(kind.as_str().parse::<MarkerKind>().unwrap(), kind);
            assert_eq!(
                serde_json::to_value(kind).unwrap(),
                serde_json::json!(kind.as_str())
            );
        }
    }
}
