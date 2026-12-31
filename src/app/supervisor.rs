//! 后台任务的看管:任务 panic 或提前返回 → 记 error、退避后重启;进程关停时等它们收尾。
//!
//! 后台任务都写成「循环到 shutdown 置位为止」,所以没关停就返回即是出错。没人看管的话(`JoinHandle` 一丢),投影器
//! 停了进程照常服务,读模型和登录日志悄悄停更,要等有人发现数据不对。**重启而不是让进程退出**:NATS / 数据库抖一下不该把
//! 还能正常应答的接口一起带走。

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::{self, JoinSet};
use tokio::time::{self, Instant};

use crate::infra::monitor;

/// 重启前的等待:从这里起,每次失败翻倍。
const RESTART_MIN: Duration = Duration::from_secs(1);
/// 重启等待的上限。
const RESTART_MAX: Duration = Duration::from_secs(60);
/// 跑够这么久才出的错,按新故障算,等待从头开始。
const HEALTHY_AFTER: Duration = Duration::from_secs(300);

/// 一组被看管的后台任务。
pub struct Supervisor {
    tasks: JoinSet<()>,
    shutdown: watch::Receiver<bool>,
}

impl Supervisor {
    /// `shutdown` 置 `true`(或发送端被丢弃)= 该收尾了,之后任务返回是正常结束。
    #[must_use]
    pub fn new(shutdown: watch::Receiver<bool>) -> Self {
        Self {
            tasks: JoinSet::new(),
            shutdown,
        }
    }

    /// 起一个后台任务。`start` 每次(重新)启动时调一次,拿到 shutdown 信号,返回任务本体。
    pub fn spawn<Start, Task>(&mut self, name: &'static str, start: Start)
    where
        Start: Fn(watch::Receiver<bool>) -> Task + Send + 'static,
        Task: Future<Output = ()> + Send + 'static,
    {
        self.tasks
            .spawn(supervise(name, start, self.shutdown.clone()));
    }

    /// 等全部任务收尾,最多 `cap`。要在 shutdown 置位之后调;到点还没完的放弃(进程随即退出)。
    pub async fn join(mut self, cap: Duration) {
        let all_done = async { while self.tasks.join_next().await.is_some() {} };
        if time::timeout(cap, all_done).await.is_err() {
            tracing::warn!(
                timeout_secs = cap.as_secs(),
                unfinished = self.tasks.len(),
                "后台任务没能按时收尾,放弃等待"
            );
        }
    }
}

async fn supervise<Start, Task>(
    name: &'static str,
    start: Start,
    mut shutdown: watch::Receiver<bool>,
) where
    Start: Fn(watch::Receiver<bool>) -> Task + Send + 'static,
    Task: Future<Output = ()> + Send + 'static,
{
    let mut wait = RESTART_MIN;
    monitor::global().task_registered(name);
    loop {
        let started = Instant::now();
        // 单独 spawn:panic 被 JoinHandle 接住,不会连看管循环一起带走。
        let outcome = task::spawn(start(shutdown.clone())).await;
        if is_stopping(&shutdown) {
            return;
        }
        if started.elapsed() >= HEALTHY_AFTER {
            wait = RESTART_MIN;
        }
        monitor::global().task_failed(name);
        // panic 的原始信息由 panic hook 打到 stderr,这里只说是哪个任务、多久后重启。
        match outcome {
            Ok(()) => tracing::error!(task = name, restart_in = ?wait, "后台任务提前结束,稍后重启"),
            Err(error) => {
                tracing::error!(task = name, %error, restart_in = ?wait, "后台任务异常退出,稍后重启");
            }
        }
        tokio::select! {
            () = time::sleep(wait) => {}
            _ = shutdown.wait_for(|stopping| *stopping) => return,
        }
        wait = (wait * 2).min(RESTART_MAX);
        monitor::global().task_restarted(name);
    }
}

/// 关停了没有:置位,或者发送端已经没了。
fn is_stopping(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow() || shutdown.has_changed().is_err()
}

#[cfg(test)]
mod tests {
    use std::future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// 任务 panic / 提前返回都会重启,等待逐次翻倍、不会变成热循环。
    #[tokio::test(start_paused = true)]
    async fn restarts_failed_tasks_with_backoff() {
        let (_sender, receiver) = watch::channel(false);
        let mut supervisor = Supervisor::new(receiver);
        let starts = Arc::new(AtomicU32::new(0));
        let counter = starts.clone();
        supervisor.spawn("flaky", move |_shutdown| {
            let attempt = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                assert!(attempt % 2 == 1, "偶数次启动 panic,奇数次提前返回");
            }
        });

        time::sleep(Duration::from_millis(500)).await;
        assert_eq!(starts.load(Ordering::SeqCst), 1, "第一次失败后先等 1 秒");
        // 重启时刻 ≈ 1、3、7、15 秒。
        time::sleep(Duration::from_secs(16)).await;
        assert_eq!(starts.load(Ordering::SeqCst), 5);
        // 封顶之后每分钟一次。
        time::sleep(Duration::from_secs(600)).await;
        let total = starts.load(Ordering::SeqCst);
        assert!(
            (14..=17).contains(&total),
            "退避封顶 60 秒,实际启动 {total} 次"
        );
    }

    /// 关停:正常收尾的任务不算失败、不重启;`join` 等到它真的做完。
    #[tokio::test(start_paused = true)]
    async fn join_waits_for_tasks_to_finish_their_last_work() {
        let (sender, receiver) = watch::channel(false);
        let mut supervisor = Supervisor::new(receiver);
        let finished = Arc::new(AtomicU32::new(0));
        let counter = finished.clone();
        supervisor.spawn("flusher", move |mut shutdown| {
            let counter = counter.clone();
            async move {
                let _ = shutdown.wait_for(|stopping| *stopping).await;
                time::sleep(Duration::from_secs(2)).await; // 最后一批落盘
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        time::sleep(Duration::from_secs(1)).await;
        sender.send(true).unwrap();
        supervisor.join(Duration::from_secs(5)).await;
        assert_eq!(finished.load(Ordering::SeqCst), 1);
    }

    /// 有任务卡住:到点放弃,不拖住进程退出。
    #[tokio::test(start_paused = true)]
    async fn join_gives_up_at_the_cap() {
        let (sender, receiver) = watch::channel(false);
        let mut supervisor = Supervisor::new(receiver);
        supervisor.spawn("stuck", |_shutdown| future::pending());
        time::sleep(Duration::from_millis(1)).await;
        sender.send(true).unwrap();
        let started = Instant::now();
        supervisor.join(Duration::from_secs(5)).await;
        assert!(started.elapsed() < Duration::from_secs(6));
    }
}
