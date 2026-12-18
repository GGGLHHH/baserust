//! 时间与新 id 的注入点:测试换成固定时钟 / 可预测的 id。

use time::OffsetDateTime;
use uuid::Uuid;

/// 当前时间的来源。测试注入固定时钟,生产用 [`SystemClock`]。
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

/// 生产用的时钟:直接读系统时间。
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// 新实体 id 的来源。测试注入可预测的序列,生产用 [`UuidGenerator`]。
pub trait IdGenerator: Send + Sync {
    fn new_id(&self) -> Uuid;
}

/// 生产用的 id 来源:随机的 UUID v7(按时间有序,和基座别的表一致)。
#[derive(Debug, Clone, Copy, Default)]
pub struct UuidGenerator;

impl IdGenerator for UuidGenerator {
    fn new_id(&self) -> Uuid {
        Uuid::now_v7()
    }
}

/// 把时间截到微秒 —— Postgres `timestamptz` 的精度。内存版仓储写入时用它,读回来的值才和 PG 版一致。
#[must_use]
pub fn truncate_to_postgres_precision(value: OffsetDateTime) -> OffsetDateTime {
    let nanos = value.nanosecond();
    value
        .replace_nanosecond(nanos - nanos % 1_000)
        .unwrap_or(value)
}
