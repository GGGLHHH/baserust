//! offset 翻页的两个省力办法,各列表仓储共用。只算窗口,不碰 SQL:
//!
//! - 总数已知时,离哪头近就从哪头扫([`OffsetWindow::new_with_total`])—— 最后一页和第一页一样快;
//! - 一页没取满就说明到底了,总数直接推出来([`total_from_page`]),不用再 `count(*)` 一遍。
//!
//! 两个都不改变结果:排序键带唯一的 id 兜底(全序),倒着扫再倒回来和正着扫逐行相同。

/// 从排序结果的哪一头开始扫。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanFrom {
    /// 按要的顺序扫。
    Start,
    /// 把排序整个倒过来扫(每个键的方向和 NULLS 的位置都反),取回来的行再倒回去([`OffsetWindow::restore`])。
    End,
}

/// 一页实际要扫的窗口:从哪头起、跳过几行、取几行。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OffsetWindow {
    pub from: ScanFrom,
    pub skip: u64,
    pub take: u64,
}

impl OffsetWindow {
    /// 不知道总数:只能从头扫。
    #[must_use]
    pub fn new(offset: u64, size: u64) -> Self {
        Self {
            from: ScanFrom::Start,
            skip: offset,
            take: size,
        }
    }

    /// 知道总数:离哪头近就从哪头扫。页码超出范围时 `take` 是 0,调用方可以不查。
    #[must_use]
    pub fn new_with_total(offset: u64, size: u64, total: u64) -> Self {
        let remaining = total.saturating_sub(offset);
        let take = size.min(remaining);
        let skip_from_end = remaining - take;
        if skip_from_end < offset {
            Self {
                from: ScanFrom::End,
                skip: skip_from_end,
                take,
            }
        } else {
            Self::new(offset, size)
        }
    }

    /// 把取回来的行还原成要的顺序。
    #[must_use]
    pub fn restore<R>(self, mut rows: Vec<R>) -> Vec<R> {
        if self.from == ScanFrom::End {
            rows.reverse();
        }
        rows
    }
}

/// 取一页时要不要顺手用窗口函数(`count(*) over ()`)带回总数。
///
/// 只在「命中的行反正要全部找出来」时划算,也就是有搜索词的时候:先圈出全部命中行、排序、再取一页,数一数不用再找一遍。
/// 没有搜索词时排序走索引,取够一页就停,带上它反而要把所有行都过一遍。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchCount {
    Skip,
    Include,
}

/// 不带总数取回一页之后,能不能直接推出总数:没取满(且不是越界的空页)就是到底了。推不出来 → `None`,得去数。
#[must_use]
pub fn total_from_page(offset: u64, size: u64, returned: usize) -> Option<u64> {
    let returned = returned as u64;
    let reached_end = returned < size;
    let page_exists = returned > 0 || offset == 0;
    (reached_end && page_exists).then_some(offset + returned)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 逐个 (总数, 页大小, 页码) 对拍:按窗口从对应的一头取、再还原,和直接切片一模一样。
    #[test]
    fn window_reads_the_same_rows_as_a_plain_offset() {
        for total in 0..=23_u64 {
            let all: Vec<u64> = (0..total).collect();
            for size in 1..=7_u64 {
                for offset in (0..=total + 2 * size).step_by(usize::try_from(size).unwrap()) {
                    let expected: Vec<u64> = all
                        .iter()
                        .copied()
                        .skip(usize::try_from(offset).unwrap())
                        .take(usize::try_from(size).unwrap())
                        .collect();
                    let window = OffsetWindow::new_with_total(offset, size, total);
                    let scanned: Vec<u64> = match window.from {
                        ScanFrom::Start => all.clone(),
                        ScanFrom::End => all.iter().rev().copied().collect(),
                    };
                    let rows: Vec<u64> = scanned
                        .into_iter()
                        .skip(usize::try_from(window.skip).unwrap())
                        .take(usize::try_from(window.take).unwrap())
                        .collect();
                    assert_eq!(
                        window.restore(rows),
                        expected,
                        "total={total} size={size} offset={offset}"
                    );
                    assert!(
                        window.skip <= total / 2 + size,
                        "跳过的行不超过一半:total={total} size={size} offset={offset} {window:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn page_past_the_end_reads_nothing() {
        assert_eq!(OffsetWindow::new_with_total(40, 20, 40).take, 0);
        assert_eq!(OffsetWindow::new_with_total(1_000, 20, 40).take, 0);
        assert_eq!(OffsetWindow::new_with_total(u64::MAX, 20, 40).take, 0);
    }

    /// 两头一样近时正着扫:从末尾扫的调用方要多开一个快照事务。
    #[test]
    fn a_tie_scans_from_the_start() {
        assert_eq!(
            OffsetWindow::new_with_total(20, 20, 60),
            OffsetWindow::new(20, 20)
        );
        assert_eq!(
            OffsetWindow::new_with_total(21, 20, 60).from,
            ScanFrom::End,
            "近一行就换头"
        );
    }

    #[test]
    fn unknown_total_scans_from_the_start() {
        let window = OffsetWindow::new(40, 20);
        assert_eq!(
            (window.from, window.skip, window.take),
            (ScanFrom::Start, 40, 20)
        );
    }

    /// 只有「没取满、且这一页确实存在」才推得出总数:刚好取满时后面可能还有,越界的空页不知道前面有几行。
    #[test]
    fn total_is_derived_only_from_a_partial_page() {
        assert_eq!(total_from_page(0, 20, 0), Some(0));
        assert_eq!(total_from_page(0, 20, 19), Some(19));
        assert_eq!(total_from_page(40, 20, 1), Some(41));
        assert_eq!(total_from_page(0, 20, 20), None);
        assert_eq!(total_from_page(40, 20, 0), None);
    }
}
