//! 带搜索词、筛选条件的列表,一页怎么取:[`gather`]。
//!
//! 同一个查询有两种取法,结果完全一样,快慢能差几百倍:
//!
//! - **按列表顺序走,取满一页就停**:符合条件的行多、又散在各处时最快,往前看几十行就够了;行少,或者全挤在列表另一头(搜「zhang」
//!   又按用户名升序排)时最慢,要顺着排序索引把整张表回一遍;
//! - **先把符合条件的行全部找出来,数好、排好再取一页**:行少时最快(能用上过滤条件自己的索引,总数也顺手有了);多时等于把整张表
//!   找一遍。
//!
//! 规划器自己选不准:它把子串里的各个二字组、时间范围和排序列当成互不相干,常把「几乎没有」估成「很常见」。所以分两步看:
//!
//! 1. **占多少**,随机抽几十个数据页估([`Sample`])。索引用不用、先找全要费多少力气,都由它定;
//! 2. **挤在哪**,抽样看不出来,只能试:按列表顺序取,但看的行数有上限([`Sample::look`])。凑满了一页就用它,凑不满再先找全。
//!    上限是先找全的几分之一,所以选错了也只多花这么点。

use std::future::Future;

use sqlx::{FromRow, Postgres, QueryBuilder};

use super::offset_window::total_from_page;

/// 随机抽多少个数据页。
const SAMPLE_PAGES: u32 = 20;

/// 索引圈出来的行不超过整张表的几分之一,才用它。
///
/// 再多就不划算了,几乎每行都有时更是慢二十多倍:规划器改走全表扫描,每行都要重算一遍二字组。100 万行实测,占两成多时用索引快一倍,
/// 占四成到一半时用不用差不多。线划在两边差得不多的地方,抽样偏一点才没关系(连着写入的行挤在同一批数据页上,抽二十页会有误差)。
const NARROW_FRACTION: i64 = 4;

/// 按占比算,看多少行就该凑满一页;放宽到这么多倍还没凑满,就是挤在别处,不用再看了。
const LOOK_SLACK: u64 = 4;

/// 按列表顺序试,最多花先找全的几分之一力气。
const LOOK_FRACTION: i64 = 2;

/// 再怎么也看这么多行:一次往返里多看几百行不费事。不要总数的列表,抽样之前先看的也是最前面这么多行。
const FIRST_LOOK: u64 = 1_000;

/// 整套取法跑在这样一个事务里:抽样、取一页、数总数看的是同一份快照。
///
/// - `work_mem`:候选行多时,缺省的 4 MB 装不下精确到行的位图,会退化成「整页都算候选」,页里每一行都要重算二字组来复核;
/// - `random_page_cost`:缺省的 4 是按机械硬盘估的,会让规划器放着排序索引、二字组索引不用,改去扫全表。
pub const BEGIN_GATHERING: &str = "begin isolation level repeatable read read only; \
     set local work_mem = '64MB'; set local random_page_cost = 1.1";

/// 一页怎么取(见模块文档)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageGathering {
    /// 按列表顺序走,取满一页就停。没有搜索词、筛选条件时用它:挨着的都是要的行。
    InOrder,
    /// 按列表顺序走,最多看这么多行。没取满不等于没有了,这一页不能用。
    InOrderWithin(u64),
    /// 用索引先找全(账号目录、登录日志的搜索词用二字组索引圈候选行),再排序取一页。SQL 里带上 `count(*) over ()`:它既是总数,
    /// 也迫使数据库先找全 —— 光写 `order by .. limit` 时,规划器会贪图排序索引、一行行回表去碰。
    AllMatches,
    /// 没有索引圈得住:把整张表扫一遍,只留排在前面的几行,总数另外数。排序键要包一层(`coalesce(列, 列)`),让规划器认不出排序
    /// 索引:顺着索引走只能一个进程慢慢回表,扫表是几个进程一起。不顺便数总数也是为这个 —— 单个字母命中多少,规划器估得离谱,
    /// 带上 `count(*) over ()` 它就以为要在进程之间传几百万行,改成一个进程扫。
    FullScan,
}

impl PageGathering {
    /// 取回来的行带不带总数(`count(*) over ()`)。
    #[must_use]
    pub fn counts(self) -> bool {
        self == Self::AllMatches
    }
}

/// 随机抽几十个数据页看到的([`sample_query`])。
#[derive(Clone, Copy, Debug, FromRow)]
pub struct Sample {
    /// 整张表有多少个数据页。
    pub table_pages: i64,
    pub sampled_pages: i64,
    pub sampled_rows: i64,
    /// 索引圈得出来的行(没有索引可用就是全部)。
    pub indexed_rows: i64,
    /// 符合全部条件的行。
    pub matched_rows: i64,
}

impl Sample {
    /// 索引圈出来的行够少,值得用([`NARROW_FRACTION`])。
    fn is_narrow(&self) -> bool {
        self.indexed_rows * NARROW_FRACTION <= self.sampled_rows
    }

    /// 不能顺着列表取时怎么取。
    fn beyond_a_look(&self) -> PageGathering {
        if self.is_narrow() {
            PageGathering::AllMatches
        } else {
            PageGathering::FullScan
        }
    }

    /// 按列表顺序凑够 `needed` 行,最多看多少行;要看的太多、不如先找全 → `None`。
    fn look(&self, needed: u64) -> Option<u64> {
        self.look_as_far_as_expected(needed)
            .or_else(|| self.look_before_a_full_scan(needed))
    }

    /// 没有索引圈得住时,不试就是扫整张表。抽样一行都没碰上也先看一眼最前面:命中的可能全在那里(刚出现的词),省下一遍扫表。
    fn look_before_a_full_scan(&self, needed: u64) -> Option<u64> {
        let table_rows = self.sampled_rows * self.table_pages / self.sampled_pages.max(1);
        let is_big = table_rows.unsigned_abs() >= FIRST_LOOK * LOOK_SLACK;
        (!self.is_narrow() && is_big && needed <= FIRST_LOOK).then_some(FIRST_LOOK)
    }

    /// 照抽样的占比算。
    fn look_as_far_as_expected(&self, needed: u64) -> Option<u64> {
        if self.matched_rows == 0 {
            return None;
        }
        let expected = needed.saturating_mul(self.sampled_rows.unsigned_abs())
            / self.matched_rows.unsigned_abs();
        let rows = expected.saturating_mul(LOOK_SLACK).max(FIRST_LOOK);
        // 先找全要碰多少行:索引圈出来的;没有索引圈得住就是整张表,但几个进程一起扫、每行便宜得多,按那条线上的行数算。
        let gathered = self.indexed_rows.min(self.sampled_rows / NARROW_FRACTION);
        let limit = gathered * self.table_pages / (self.sampled_pages.max(1) * LOOK_FRACTION);
        (rows <= limit.unsigned_abs()).then_some(rows)
    }
}

/// 抽样语句,结果解码成 [`Sample`]。两个闭包各接一串 ` and ..` 条件(列名前可以带 `alias`):索引圈得出来的、全部的。
///
/// 按整张表的数据页数算比例,不按看得见的行数:已删的行多时后者会小得离谱,抽掉大半张表。
pub fn sample_query(
    table: &str,
    alias: &str,
    push_indexed: impl FnOnce(&mut QueryBuilder<Postgres>),
    push_matched: impl FnOnce(&mut QueryBuilder<Postgres>),
) -> QueryBuilder<Postgres> {
    let table_pages =
        format!("(pg_relation_size('{table}') / current_setting('block_size')::bigint)");
    let mut query: QueryBuilder<Postgres> = QueryBuilder::new("select ");
    query.push(&table_pages).push(format!(
        " as table_pages, count(distinct ({alias}.ctid::text::point)[0]) as sampled_pages, \
             count(*) as sampled_rows, count(*) filter (where true"
    ));
    push_indexed(&mut query);
    query.push(") as indexed_rows, count(*) filter (where true");
    push_matched(&mut query);
    query.push(format!(
        ") as matched_rows from {table} {alias} \
         tablesample system (least(100, 100.0 * {SAMPLE_PAGES} / greatest({table_pages}, 1)))"
    ));
    query
}

/// 取回来的一页,和顺手知道的总数。
#[derive(Debug, PartialEq, Eq)]
pub struct Gathered<R> {
    pub rows: Vec<R>,
    pub total: Option<u64>,
}

/// 要哪一段。
#[derive(Clone, Copy, Debug)]
pub struct Wanted {
    pub skip: u64,
    pub take: u64,
    pub with_total: bool,
}

impl Wanted {
    /// 按列表顺序取时,要凑够多少行。
    fn needed(&self) -> u64 {
        self.skip.saturating_add(self.take)
    }

    fn is_filled_by<R>(&self, page: &Gathered<R>) -> bool {
        page.rows.len() as u64 == self.take
    }
}

/// 一个带条件的列表。实现者只管把三条语句写对,用哪条、按什么顺序由 [`gather`] 定。
pub trait FilteredList {
    type Row: Send;
    type Error: Send;

    /// 抽样([`sample_query`])。
    fn sample(&mut self) -> impl Future<Output = Result<Sample, Self::Error>> + Send;

    /// 取要的那一段。`total` 只有先找全时才有(一行都没取到时也没有)。
    fn fetch(
        &mut self,
        gathering: PageGathering,
    ) -> impl Future<Output = Result<Gathered<Self::Row>, Self::Error>> + Send;

    /// 只数总数。
    fn count(&mut self, by_grams: bool) -> impl Future<Output = Result<u64, Self::Error>> + Send;
}

/// 不要总数的列表,先看一眼最前面:常见的词到这里就凑满一页了,不用开事务、不用抽样。没凑满 → `None`,再 [`gather`]。
///
/// # Errors
///
/// 语句失败就原样返回它的错误。
pub async fn look_first<L: FilteredList + Send>(
    list: &mut L,
    wanted: Wanted,
) -> Result<Option<Gathered<L::Row>>, L::Error> {
    if wanted.with_total || wanted.needed() > FIRST_LOOK {
        return Ok(None);
    }
    let page = list.fetch(PageGathering::InOrderWithin(FIRST_LOOK)).await?;
    Ok(wanted.is_filled_by(&page).then_some(page))
}

/// 取一页(见模块文档)。跑在 [`BEGIN_GATHERING`] 开的事务里。
///
/// # Errors
///
/// 哪条语句失败就原样返回它的错误。
pub async fn gather<L: FilteredList + Send>(
    list: &mut L,
    wanted: Wanted,
) -> Result<Gathered<L::Row>, L::Error> {
    let sample = list.sample().await?;
    if let Some(rows) = sample.look(wanted.needed()) {
        let mut page = list.fetch(PageGathering::InOrderWithin(rows)).await?;
        if wanted.is_filled_by(&page) {
            if wanted.with_total {
                page.total = Some(list.count(sample.is_narrow()).await?);
            }
            return Ok(page);
        }
    }

    let Gathered { rows, total } = list.fetch(sample.beyond_a_look()).await?;
    if !wanted.with_total {
        return Ok(Gathered { rows, total: None });
    }
    let total = match total.or_else(|| total_from_page(wanted.skip, wanted.take, rows.len())) {
        Some(total) => total,
        None => list.count(sample.is_narrow()).await?,
    };
    Ok(Gathered {
        rows,
        total: Some(total),
    })
}

/// 切得出二字组(或汉字这类非 ASCII 单字)才有索引可走;单个 ASCII 字符没有存。口径同 SQL 函数 `search_grams`
/// (迁移 search/0006)。
#[must_use]
pub fn has_grams(term: &str) -> bool {
    !term.is_ascii() || term.len() > 1
}

/// 「包含这个词」的 ILIKE 模式:转义 LIKE 元字符(`\ % _`)+ 包 `%...%`。用户输入的 `%` 只当普通字符,与内存实现的
/// `contains` 同口径。
#[must_use]
pub fn contains_pattern(term: &str) -> String {
    let escaped = term
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    /// 一百万行的表,每页 50 行。`indexed` / `matched` 是千分比。
    fn sample(indexed: i64, matched: i64) -> Sample {
        Sample {
            table_pages: 20_000,
            sampled_pages: 20,
            sampled_rows: 1_000,
            indexed_rows: indexed,
            matched_rows: matched,
        }
    }

    /// 假的列表:记下依次用了哪几条语句。
    struct FakeList {
        sample: Sample,
        /// 按列表顺序,要看到第几行才凑得满。
        filled_after: u64,
        /// 符合条件的一共多少行。
        matches: u64,
        wanted: Wanted,
        steps: Vec<String>,
    }

    impl FilteredList for FakeList {
        type Row = u64;
        type Error = Infallible;

        async fn sample(&mut self) -> Result<Sample, Infallible> {
            self.steps.push("sample".to_owned());
            Ok(self.sample)
        }

        async fn fetch(&mut self, gathering: PageGathering) -> Result<Gathered<u64>, Infallible> {
            let page: Vec<u64> = (0..self.matches)
                .skip(usize::try_from(self.wanted.skip).unwrap())
                .take(usize::try_from(self.wanted.take).unwrap())
                .collect();
            Ok(match gathering {
                PageGathering::InOrder => panic!("没有上限的顺序扫描不该出现在这里"),
                PageGathering::InOrderWithin(rows) => {
                    self.steps.push(format!("look {rows}"));
                    let rows = if rows >= self.filled_after {
                        page
                    } else {
                        Vec::new()
                    };
                    Gathered { rows, total: None }
                }
                PageGathering::AllMatches => {
                    self.steps.push("all".to_owned());
                    let total = (!page.is_empty()).then_some(self.matches);
                    Gathered { rows: page, total }
                }
                PageGathering::FullScan => {
                    self.steps.push("scan".to_owned());
                    Gathered {
                        rows: page,
                        total: None,
                    }
                }
            })
        }

        async fn count(&mut self, by_grams: bool) -> Result<u64, Infallible> {
            self.steps.push(format!("count by_grams={by_grams}"));
            Ok(self.matches)
        }
    }

    const FIRST_PAGE: Wanted = Wanted {
        skip: 0,
        take: 20,
        with_total: true,
    };

    /// 用了哪几条语句。不管走哪条路,取回来的都得是同一页、同一个总数。
    async fn steps(sample: Sample, filled_after: u64, matches: u64, wanted: Wanted) -> Vec<String> {
        let mut list = FakeList {
            sample,
            filled_after,
            matches,
            wanted,
            steps: Vec::new(),
        };
        let page = match look_first(&mut list, wanted).await.unwrap() {
            Some(page) => page,
            None => gather(&mut list, wanted).await.unwrap(),
        };
        let expected: Vec<u64> = (wanted.skip..matches.min(wanted.skip + wanted.take)).collect();
        assert_eq!(page.rows, expected);
        assert_eq!(
            page.total,
            wanted.with_total.then_some(matches),
            "没要总数就不给"
        );
        list.steps
    }

    #[tokio::test]
    async fn a_rare_term_is_gathered_through_the_index() {
        for (sampled, matches) in [(0, 0), (0, 3), (1, 800), (10, 10_000)] {
            let steps = steps(sample(sampled, sampled), u64::MAX, matches, FIRST_PAGE).await;
            assert_eq!(steps, ["sample", "all"], "{sampled}‰");
        }
    }

    #[tokio::test]
    async fn a_common_term_is_read_in_order_and_counted_apart() {
        for (sampled, expected) in [
            (70, ["sample", "look 1140", "count by_grams=true"]),
            (250, ["sample", "look 1000", "count by_grams=true"]),
            // 再多就不用二字组索引了。
            (251, ["sample", "look 1000", "count by_grams=false"]),
            (1_000, ["sample", "look 1000", "count by_grams=false"]),
        ] {
            let steps = steps(sample(sampled, sampled), 300, 70_000, FIRST_PAGE).await;
            assert_eq!(steps, expected, "{sampled}‰");
        }
    }

    /// 符合条件的行全挤在列表另一头:看到该凑满时的四倍还没凑满就换路,不会把整张表走一遍。
    #[tokio::test]
    async fn matches_crowded_at_the_far_end_are_gathered_after_a_bounded_look() {
        let steps = steps(sample(70, 70), 930_000, 70_000, FIRST_PAGE).await;
        assert_eq!(steps, ["sample", "look 1140", "all"]);
    }

    /// 翻得越深,按顺序要跳过的行越多:超过上限就不试了。
    #[tokio::test]
    async fn a_deep_page_is_not_worth_a_look() {
        for (page, expected) in [
            (30, vec!["sample", "look 34284", "count by_grams=true"]),
            (31, vec!["sample", "all"]),
        ] {
            let wanted = Wanted {
                skip: (page - 1) * 20,
                ..FIRST_PAGE
            };
            assert_eq!(
                steps(sample(70, 70), 9_000, 70_000, wanted).await,
                expected,
                "第 {page} 页"
            );
        }
        let beyond_any_page = Wanted {
            skip: u64::MAX,
            ..FIRST_PAGE
        };
        assert_eq!(sample(1_000, 1_000).look(beyond_any_page.skip), None);
    }

    /// 单个字母没有索引可用,先找全就是扫全表。
    #[tokio::test]
    async fn without_an_index_the_whole_table_is_gathered() {
        let rare = steps(sample(1_000, 0), u64::MAX, 5, FIRST_PAGE).await;
        // 没取满一页,总数推得出来,不用再扫一遍。
        assert_eq!(rare, ["sample", "look 1000", "scan"]);
        // 抽样没碰上,但全在最前面:只数一遍,不扫两遍。
        let newest = steps(sample(1_000, 0), 40, 900, FIRST_PAGE).await;
        assert_eq!(newest, ["sample", "look 1000", "count by_grams=false"]);
        let crowded = steps(sample(1_000, 160), 840_000, 160_000, FIRST_PAGE).await;
        assert_eq!(
            crowded,
            ["sample", "look 1000", "scan", "count by_grams=false"]
        );
    }

    /// 占一大块又挤在另一头:几个进程一起扫,总数另外数。没取满一页的不用再数。
    #[tokio::test]
    async fn a_large_share_out_of_reach_is_scanned_and_counted_apart() {
        for (sampled, expected) in [
            (250, vec!["sample", "look 1000", "all"]),
            (
                251,
                vec!["sample", "look 1000", "scan", "count by_grams=false"],
            ),
        ] {
            let steps = steps(sample(sampled, sampled), 600_000, 300_000, FIRST_PAGE).await;
            assert_eq!(steps, expected, "{sampled}‰");
        }
        let last_page = Wanted {
            skip: 299_990,
            ..FIRST_PAGE
        };
        let steps = steps(sample(300, 300), u64::MAX, 300_000, last_page).await;
        assert_eq!(steps, ["sample", "scan"]);
    }

    /// 别的条件把结果收得很窄:搜索词再常见,顺着列表也凑不满。
    #[tokio::test]
    async fn a_common_term_with_a_rare_condition_is_gathered() {
        let steps = steps(sample(100, 1), u64::MAX, 900, FIRST_PAGE).await;
        assert_eq!(steps, ["sample", "all"]);
    }

    #[tokio::test]
    async fn without_a_total_the_head_of_the_list_is_tried_before_sampling() {
        let wanted = Wanted {
            with_total: false,
            ..FIRST_PAGE
        };
        let common = steps(sample(70, 70), 300, 70_000, wanted).await;
        assert_eq!(common, ["look 1000"]);
        let further_down = steps(sample(70, 70), 1_100, 70_000, wanted).await;
        assert_eq!(further_down, ["look 1000", "sample", "look 1140"]);
        let rare = steps(sample(0, 0), u64::MAX, 3, wanted).await;
        assert_eq!(rare, ["look 1000", "sample", "all"]);
        let deep = Wanted {
            skip: 981,
            ..wanted
        };
        let deep = steps(sample(500, 500), 2_500, 500_000, deep).await;
        assert_eq!(deep, ["sample", "look 8008"]);
    }

    /// 越界的页一行都没有,推不出总数,得数。
    #[tokio::test]
    async fn a_page_past_the_end_counts_the_total() {
        let wanted = Wanted {
            skip: 40,
            ..FIRST_PAGE
        };
        let steps = steps(sample(0, 0), u64::MAX, 30, wanted).await;
        assert_eq!(steps, ["sample", "all", "count by_grams=true"]);
    }

    /// 小表:抽到的就是整张表,先找全也只有几十行。空表一页都抽不到。
    #[test]
    fn a_small_table_is_not_worth_a_look() {
        let small = Sample {
            table_pages: 4,
            sampled_pages: 4,
            sampled_rows: 200,
            indexed_rows: 100,
            matched_rows: 100,
        };
        assert_eq!(small.look(20), None);
        let empty = Sample {
            table_pages: 0,
            sampled_pages: 0,
            sampled_rows: 0,
            indexed_rows: 0,
            matched_rows: 0,
        };
        assert!(empty.is_narrow());
        assert_eq!(empty.look(20), None);
    }

    #[test]
    fn single_ascii_characters_have_no_grams() {
        for term in ["a", "%", "1"] {
            assert!(!has_grams(term), "{term}");
        }
        for term in ["ab", "王", "é", "王芳"] {
            assert!(has_grams(term), "{term}");
        }
    }

    #[test]
    fn like_metacharacters_are_escaped() {
        assert_eq!(contains_pattern("a%b_c\\d"), "%a\\%b\\_c\\\\d%");
        assert_eq!(contains_pattern("王"), "%王%");
    }
}
