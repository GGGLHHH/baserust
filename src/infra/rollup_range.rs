//! 把查询的时间范围按汇总表的格子切开:中间的整格读汇总,两头不满一格的零头读原始行。登录日志(迁移 search/0009)和
//! 监控历史 / 日志(迁移 ops/0013、0014)共用。只算时间,不碰 SQL。格子按 UTC 对齐,和触发器里的
//! `date_trunc(.., 'UTC')` 同口径。

use time::{Duration, OffsetDateTime};

use crate::kernel::time_range::TimeRange;

/// 半开区间 `[from, to)`;`None` 的一端不限。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimeBounds {
    pub from: Option<OffsetDateTime>,
    pub to: Option<OffsetDateTime>,
}

impl From<TimeRange> for TimeBounds {
    fn from(range: TimeRange) -> Self {
        Self {
            from: Some(range.from),
            to: Some(range.to),
        }
    }
}

/// 按格子切好的范围。`whole` 与 `edges` 互不重叠,合起来正好是原来的范围。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollupRange {
    /// 整格部分;`None` = 一个整格都没有。
    pub whole: Option<TimeBounds>,
    /// 零头,最多两段。
    pub edges: Vec<TimeRange>,
}

/// `moment` 所在格子的起点(UTC 对齐)。
#[must_use]
pub fn cell_start(moment: OffsetDateTime, cell: Duration) -> OffsetDateTime {
    let past_start = moment
        .unix_timestamp_nanos()
        .rem_euclid(cell.whole_nanoseconds());
    moment - Duration::nanoseconds_i128(past_start)
}

impl RollupRange {
    #[must_use]
    pub fn new(bounds: TimeBounds, cell: Duration) -> Self {
        let first_whole = bounds.from.map(|from| {
            let start = cell_start(from, cell);
            if start == from { from } else { start + cell }
        });
        let last_whole = bounds.to.map(|to| cell_start(to, cell));
        if let (Some(from), Some(to), Some(first), Some(last)) =
            (bounds.from, bounds.to, first_whole, last_whole)
            && first >= last
        {
            let edges = if from < to {
                vec![TimeRange { from, to }]
            } else {
                Vec::new()
            };
            return Self { whole: None, edges };
        }
        let head = bounds
            .from
            .zip(first_whole)
            .map(|(from, to)| TimeRange { from, to });
        let tail = last_whole
            .zip(bounds.to)
            .map(|(from, to)| TimeRange { from, to });
        Self {
            whole: Some(TimeBounds {
                from: first_whole,
                to: last_whole,
            }),
            edges: head
                .into_iter()
                .chain(tail)
                .filter(|edge| edge.from < edge.to)
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::HOUR;

    fn at(minutes: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::days(20_000) + Duration::minutes(minutes)
    }

    fn bounds(from: Option<i64>, to: Option<i64>) -> TimeBounds {
        TimeBounds {
            from: from.map(at),
            to: to.map(at),
        }
    }

    /// 逐分钟对拍:每个时刻恰好落在整格或某一段零头里一次(当且仅当它在原来的范围里),整格的两端都对齐。
    #[test]
    fn whole_cells_and_edges_partition_the_range() {
        let ends: Vec<Option<i64>> = [
            None,
            Some(0),
            Some(1),
            Some(59),
            Some(60),
            Some(61),
            Some(119),
            Some(120),
            Some(185),
        ]
        .into();
        for &from in &ends {
            for &to in &ends {
                let range = RollupRange::new(bounds(from, to), HOUR);
                for minute in -130..=310 {
                    let moment = at(minute);
                    let expected =
                        from.is_none_or(|from| minute >= from) && to.is_none_or(|to| minute < to);
                    let in_whole = range.whole.is_some_and(|whole| {
                        whole.from.is_none_or(|from| moment >= from)
                            && whole.to.is_none_or(|to| moment < to)
                    });
                    let in_edges = range
                        .edges
                        .iter()
                        .filter(|edge| moment >= edge.from && moment < edge.to)
                        .count();
                    assert_eq!(
                        usize::from(in_whole) + in_edges,
                        usize::from(expected),
                        "from={from:?} to={to:?} minute={minute} {range:?}"
                    );
                }
                if let Some(whole) = range.whole {
                    for end in [whole.from, whole.to].into_iter().flatten() {
                        assert_eq!(cell_start(end, HOUR), end, "整格的端点必须对齐");
                    }
                }
            }
        }
    }

    #[test]
    fn time_range_converts_to_closed_bounds() {
        let range = TimeRange {
            from: at(1),
            to: at(2),
        };
        assert_eq!(TimeBounds::from(range), bounds(Some(1), Some(2)));
    }

    #[test]
    fn range_inside_one_cell_is_all_edge() {
        let range = RollupRange::new(bounds(Some(10), Some(50)), HOUR);
        assert_eq!(range.whole, None);
        assert_eq!(
            range.edges,
            vec![TimeRange {
                from: at(10),
                to: at(50)
            }]
        );
    }

    #[test]
    fn aligned_range_has_no_edges() {
        let range = RollupRange::new(bounds(Some(60), Some(180)), HOUR);
        assert_eq!(range.whole, Some(bounds(Some(60), Some(180))));
        assert!(range.edges.is_empty());
    }

    #[test]
    fn empty_or_reversed_range_reads_nothing() {
        for (from, to) in [(30, 30), (60, 60), (90, 30), (200, 10)] {
            let range = RollupRange::new(bounds(Some(from), Some(to)), HOUR);
            assert_eq!(range.whole, None, "{from}..{to}");
            assert!(range.edges.is_empty(), "{from}..{to}");
        }
    }

    /// 1970 年之前(负的时间戳)也向下取整,不向零取整。
    #[test]
    fn cells_are_floored_before_the_epoch() {
        let moment = OffsetDateTime::UNIX_EPOCH - Duration::minutes(1);
        assert_eq!(cell_start(moment, HOUR), OffsetDateTime::UNIX_EPOCH - HOUR);
    }
}
