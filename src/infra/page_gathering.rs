//! 带过滤条件的列表,一页怎么取:[`PageGathering`]。
//!
//! 同一个查询有两种取法,结果完全一样,快慢取决于符合条件的行有多少:
//!
//! - **按列表顺序走,取满一页就停**:行很常见时最快,往前看几十行就够了;一行都没有时最慢,要顺着排序索引把整张表回一遍;
//! - **先把符合条件的行全部找出来,数好、排好再取一页**:行很少时最快(能用上过滤条件自己的索引,总数也顺手有了);
//!   常见时等于把整张表找一遍。
//!
//! 规划器自己选不准:它把子串里的各个二字组、时间范围和排序列当成互不相干,常把「几乎没有」估成「很常见」。所以查之前先抽
//! [`SAMPLE_ROWS`] 行看看实际占多少,再决定走哪条。

/// 抽样看多少行。
pub const SAMPLE_ROWS: i64 = 1_000;

/// 符合条件的行超过这个比例(百分之几)就算常见。
const COMMON_PERCENT: i64 = 3;

/// 先找全再取的那条语句能用的内存(在事务里执行)。候选行多时,缺省的 4 MB 装不下精确到行的位图,会退化成「整页都算候选」,
/// 页里每一行都要重算二字组来复核。
pub const BEGIN_GATHERING: &str =
    "begin isolation level repeatable read read only; set local work_mem = '64MB'";

/// 一页怎么取(见模块文档)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageGathering {
    /// 按列表顺序走,取满一页就停。总数另外算。
    InOrder,
    /// 先找全再取。SQL 里带上 `count(*) over ()`:它既是总数,也迫使数据库先找全 —— 光写 `order by .. limit` 时,规划器会贪图
    /// 排序索引、一行行回表去碰。
    AllMatches,
}

/// 抽样结果:看了 `sampled` 个,其中 `matched` 个符合条件。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub matched: i64,
    pub sampled: i64,
}

impl PageGathering {
    /// 抽的是列表最前面的一批行:这里面常见,一页很快就能凑满。
    #[must_use]
    pub fn from_first_rows(rows: Sample) -> Self {
        if rows.matched * 100 > rows.sampled * COMMON_PERCENT {
            Self::InOrder
        } else {
            Self::AllMatches
        }
    }

    /// 从整张表里随机抽了几十个数据页。前后脚写入的行在同一页上、又常常长得像(连号的用户名),抽到那一页会显得很多,所以还要看
    /// 符合条件的行散不散:过半的页上都有才算常见。
    #[must_use]
    pub fn from_random_pages(rows: Sample, pages: Sample) -> Self {
        if pages.matched * 2 > pages.sampled {
            Self::from_first_rows(rows)
        } else {
            Self::AllMatches
        }
    }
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
    use super::*;

    /// 一页上全是、别的页上一个没有:按行数算 5%,其实很少见。
    #[test]
    fn matches_crowded_on_one_page_are_not_common() {
        let rows = Sample {
            matched: 50,
            sampled: 1_000,
        };
        for (matched, expected) in [
            (1, PageGathering::AllMatches),
            (10, PageGathering::AllMatches),
            (11, PageGathering::InOrder),
        ] {
            let pages = Sample {
                matched,
                sampled: 20,
            };
            assert_eq!(
                PageGathering::from_random_pages(rows, pages),
                expected,
                "{matched} 页"
            );
        }
        // 散在每一页上、但每页只有零星几行:仍按行数算。
        let sparse = Sample {
            matched: 20,
            sampled: 1_000,
        };
        let everywhere = Sample {
            matched: 20,
            sampled: 20,
        };
        assert_eq!(
            PageGathering::from_random_pages(sparse, everywhere),
            PageGathering::AllMatches
        );
    }

    #[test]
    fn common_matches_are_read_in_order_and_rare_ones_gathered_first() {
        for (matched, sampled, expected) in [
            (1_000, 1_000, PageGathering::InOrder),
            (31, 1_000, PageGathering::InOrder),
            (30, 1_000, PageGathering::AllMatches),
            (0, 1_000, PageGathering::AllMatches),
            // 空表、小表。
            (0, 0, PageGathering::AllMatches),
            (1, 10, PageGathering::InOrder),
        ] {
            assert_eq!(
                PageGathering::from_first_rows(Sample { matched, sampled }),
                expected,
                "{matched}/{sampled}"
            );
        }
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
