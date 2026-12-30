//! 子串搜索(`列 ILIKE '%词%'`)的公共部分:转义,以及决定要不要走二字组索引。
//!
//! 二字组索引(`search_grams(..)` 上的 GIN,迁移 search/0006、ops/0014)先圈出候选行,再用 ILIKE 复核,结果只由 ILIKE 决定。
//! 它对少见的词快几百倍;对几乎每行都有的词(`.`、公共的邮箱后缀)反而慢 —— 候选就是整张表,还要逐行重算一遍二字组。
//! 所以查之前先看最新的 [`SAMPLE_ROWS`] 行里有多少含这个词([`TermLookup::from_sample`]):常见的词照旧按顺序扫,很快就能
//! 凑够一页。不用规划器的估计:它把各个二字组当成互不相干,常见的长词会被估成一行都没有。
//!
//! 抽样只影响快慢,两条路返回的行、顺序、总数完全一样。

/// 抽样看最新的多少行。
pub const SAMPLE_ROWS: i64 = 1_000;

/// 含这个词的行超过这个比例(百分之几)就算常见。
const COMMON_PERCENT: i64 = 3;

/// 走索引的那条语句能用的内存(在事务里执行)。候选行多时,缺省的 4 MB 装不下精确到行的位图,会退化成「整页都算候选」,
/// 页里每一行都要重算二字组来复核。
pub const SET_LOOKUP_MEMORY: &str = "set local work_mem = '64MB'";

/// 开一个只读快照事务(同 [`BEGIN_READ_SNAPSHOT`](crate::infra::pg::BEGIN_READ_SNAPSHOT)),顺带 [`SET_LOOKUP_MEMORY`]:一次往返。
pub const BEGIN_LOOKUP: &str =
    "begin isolation level repeatable read read only; set local work_mem = '64MB'";

/// 搜索词怎么找。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TermLookup {
    /// 少见的词:二字组索引圈候选,命中行一次找全(顺手数出总数)。
    Index,
    /// 常见的词,或切不出二字组的词:按列表顺序逐行判。
    Scan,
}

impl TermLookup {
    /// 由抽样结果决定:抽了 `sampled` 行,其中 `matched` 行含这个词。
    #[must_use]
    pub fn from_sample(matched: i64, sampled: i64) -> Self {
        if matched * 100 > sampled * COMMON_PERCENT {
            Self::Scan
        } else {
            Self::Index
        }
    }
}

/// 切得出二字组(或汉字这类非 ASCII 单字)才有索引可走;单个 ASCII 字符没有存。口径同 SQL 函数 `search_grams`。
#[must_use]
pub fn has_grams(term: &str) -> bool {
    !term.is_ascii() || term.len() > 1
}

/// 转义 LIKE 元字符(`\ % _`)+ 包 `%...%`:用户输入的 `%` 只当普通字符,与内存实现的 `contains` 同口径。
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

    #[test]
    fn common_terms_are_scanned_and_rare_ones_looked_up() {
        assert_eq!(TermLookup::from_sample(1_000, 1_000), TermLookup::Scan);
        assert_eq!(TermLookup::from_sample(31, 1_000), TermLookup::Scan);
        assert_eq!(TermLookup::from_sample(30, 1_000), TermLookup::Index);
        assert_eq!(TermLookup::from_sample(0, 1_000), TermLookup::Index);
        // 空表、小表。
        assert_eq!(TermLookup::from_sample(0, 0), TermLookup::Index);
        assert_eq!(TermLookup::from_sample(1, 10), TermLookup::Scan);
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
