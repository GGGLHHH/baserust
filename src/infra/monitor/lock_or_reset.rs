//! 全项目统一的**锁中毒策略** [`lock_or_reset`]:保护可丢弃的进程内状态的 `Mutex` 都经它取锁。
//! 模块总览见上一级 [`crate::infra::monitor`]。

use std::sync::{Mutex, MutexGuard};

/// 取锁,锁中毒时按下面的**锁中毒策略**换成新状态。永不 panic、永不报错。
///
/// # 锁中毒策略
///
/// 本项目统一的做法:保护**可以丢弃**的进程内状态的 `Mutex` 都照此处理(监控各锁、内存版监控存储、
/// 前端错误上报的限流器、日志队列的接收端;新加的同类锁也一样)。中毒(之前有人持锁时 panic)时:
///
/// - **绝不读**中毒锁里的数据:它可能只改了一半;
/// - 整份换成 `fresh()` 给的新状态,再 `clear_poison`,之后照常工作;
/// - 不 panic、不永久报错:这些锁在请求路径或后台循环上(`track_requests` 还在 `CatchPanicLayer`
///   之外,在那 panic 会直接断开连接),为一份可丢的状态让服务出错或功能永久失效不值得。
///
/// 丢掉状态后哪些量会跟着出错、怎么补偿,由各调用处自己写清(例如 [`Monitor`](super::Monitor) 的「锁中毒」一节)。
/// 状态不能丢的锁不适用这条策略:例如核心 crate 内存仓储里的业务数据,中毒时 `expect` panic,
/// 请求经 `CatchPanicLayer` 变成 500,同样不读中毒数据。
#[expect(
    clippy::disallowed_methods,
    reason = "全项目唯一一处:拿中毒的 guard 只为整份换掉,不读里面的数据"
)]
pub(crate) fn lock_or_reset<T>(mutex: &Mutex<T>, fresh: impl FnOnce() -> T) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = fresh();
            mutex.clear_poison();
            guard
        }
    }
}
