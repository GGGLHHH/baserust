//! 面板返回的时间文本。

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Go 的零值时间是公元 1 年：表示「没有」。
const EARLIEST_YEAR: i32 = 1970;

/// 看不懂的、零值的都返回 `None`。
#[must_use]
pub fn parse(text: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(text.trim(), &Rfc3339)
        .ok()
        .filter(|value| value.year() >= EARLIEST_YEAR)
}
