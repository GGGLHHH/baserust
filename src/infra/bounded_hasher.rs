//! 给密码哈希加并发上限。
//!
//! argon2 每算一次要占约 19 MiB 内存、满载一个核十几毫秒。登录免认证就能触发它,而 tokio 的阻塞线程池默认能开 512 条:
//! 不设上限的话,一阵并发登录就能吃掉近 10 GB 内存、把别的请求饿死。

use std::error::Error;
use std::num::NonZeroUsize;
use std::sync::{Condvar, Mutex};
use std::{fmt, thread};

use idm::{IdmError, PasswordHasher};

/// 排队等着算的上限。每个等待者占着一条阻塞线程,所以也要封顶;按一次十几毫秒算,排满也就等零点几秒。
const MAX_WAITING: usize = 128;

/// 排队已满:这一刻登录太多。HTTP 侧据此回 503,而不是 500。
#[derive(Debug)]
pub struct HasherOverloaded;

impl fmt::Display for HasherOverloaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("密码哈希排队已满")
    }
}

impl Error for HasherOverloaded {}

#[derive(Default)]
struct Queue {
    running: usize,
    waiting: usize,
}

/// 同时最多算「CPU 核数」个,其余排队,排队也满了就报 [`HasherOverloaded`]。
///
/// 等待是**阻塞线程**的(端口是同步的),所以和 argon2 本身一样只能在阻塞线程池里调 —— idm 的 `AuthService` 和
/// `UserAdminService` 都是 `spawn_blocking` 里调的。
pub struct BoundedHasher<H> {
    inner: H,
    max_running: usize,
    max_waiting: usize,
    queue: Mutex<Queue>,
    slot_freed: Condvar,
}

impl<H: PasswordHasher> BoundedHasher<H> {
    /// 并发上限取本机可用的核数。
    #[must_use]
    pub fn new(inner: H) -> Self {
        let cores = thread::available_parallelism().map_or(4, NonZeroUsize::get);
        Self::new_with_limits(inner, cores, MAX_WAITING)
    }

    fn new_with_limits(inner: H, max_running: usize, max_waiting: usize) -> Self {
        Self {
            inner,
            max_running,
            max_waiting,
            queue: Mutex::new(Queue::default()),
            slot_freed: Condvar::new(),
        }
    }

    /// 拿一个名额,[`Slot`] 丢弃时归还(算的过程中 panic 也还)。
    fn acquire(&self) -> Result<Slot<'_, H>, IdmError> {
        let mut queue = self.queue.lock().map_err(|_| poisoned())?;
        if queue.running >= self.max_running {
            if queue.waiting >= self.max_waiting {
                return Err(IdmError::Internal(HasherOverloaded.into()));
            }
            queue.waiting += 1;
            while queue.running >= self.max_running {
                queue = self.slot_freed.wait(queue).map_err(|_| poisoned())?;
            }
            queue.waiting -= 1;
        }
        queue.running += 1;
        Ok(Slot { hasher: self })
    }
}

/// 计数的锁中毒。计数丢不得(重置会让正在算的不再计入上限),所以不套用 `lock_or_reset`;也不读中毒的数据,直接报错。
/// 锁内只有计数加减,不会 panic,实际走不到这里。
fn poisoned() -> IdmError {
    IdmError::Internal(anyhow::anyhow!("密码哈希的并发计数锁中毒"))
}

struct Slot<'hasher, H> {
    hasher: &'hasher BoundedHasher<H>,
}

impl<H> Drop for Slot<'_, H> {
    fn drop(&mut self) {
        // 中毒了就不归还:之后每次取名额都会报错。这里可能正在 unwind,不能 panic。
        if let Ok(mut queue) = self.hasher.queue.lock() {
            queue.running -= 1;
        }
        self.hasher.slot_freed.notify_one();
    }
}

impl<H: PasswordHasher> PasswordHasher for BoundedHasher<H> {
    fn hash(&self, password: &str) -> Result<String, IdmError> {
        let _slot = self.acquire()?;
        self.inner.hash(password)
    }

    fn verify(&self, password: &str, phc_string: &str) -> Result<bool, IdmError> {
        let _slot = self.acquire()?;
        self.inner.verify(password, phc_string)
    }
}

/// 这个错误是不是「密码哈希排队已满」(不管包了几层)。
#[must_use]
pub fn is_hasher_overloaded(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<HasherOverloaded>())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// 记下同时在算的个数的峰值。
    #[derive(Default)]
    struct SlowHasher {
        running: AtomicUsize,
        peak: AtomicUsize,
    }

    impl PasswordHasher for SlowHasher {
        fn hash(&self, _password: &str) -> Result<String, IdmError> {
            let running = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(running, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(30));
            self.running.fetch_sub(1, Ordering::SeqCst);
            Ok(String::new())
        }

        fn verify(&self, _password: &str, _phc_string: &str) -> Result<bool, IdmError> {
            panic!("算的过程中 panic")
        }
    }

    #[test]
    fn caps_concurrency_and_queues_the_rest() {
        let hasher = Arc::new(BoundedHasher::new_with_limits(
            SlowHasher::default(),
            2,
            100,
        ));
        thread::scope(|scope| {
            for _ in 0..10 {
                scope.spawn(|| hasher.hash("pw").expect("排得下,都该算完"));
            }
        });
        assert_eq!(hasher.inner.peak.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn rejects_when_the_queue_is_full() {
        let hasher = BoundedHasher::new_with_limits(SlowHasher::default(), 1, 0);
        let held = hasher.acquire().expect("第一个名额");
        let Err(IdmError::Internal(error)) = hasher.hash("pw") else {
            panic!("排队上限为 0,应当直接拒绝");
        };
        assert!(is_hasher_overloaded(&error.context("包一层")));
        drop(held);
        hasher.hash("pw").expect("名额还回来之后照常");
    }

    #[test]
    fn a_panic_gives_the_slot_back() {
        let hasher = Arc::new(BoundedHasher::new_with_limits(SlowHasher::default(), 1, 0));
        let panicking = hasher.clone();
        thread::spawn(move || panicking.verify("pw", ""))
            .join()
            .expect_err("这个实现必然 panic");
        hasher.hash("pw").expect("panic 的那个名额应当还回来了");
    }
}
