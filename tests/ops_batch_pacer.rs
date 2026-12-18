//! 真时钟：时间在走、等待真的等、停机信号立刻生效。

use std::time::Duration;

use baserust::features::ops::{BatchPacer as _, Pause, TokioBatchPacer};
use time::OffsetDateTime;
use tokio::sync::watch;

const SHORT: Duration = Duration::from_millis(50);
const LONG: Duration = Duration::from_hours(1);

#[tokio::test]
async fn waiting_takes_the_time_it_says() {
    let (_shutdown, signal) = watch::channel(false);
    let pacer = TokioBatchPacer::new(signal);
    let started = pacer.elapsed();
    pacer.settle(SHORT).await;
    let settled = pacer.elapsed();
    assert!(settled.saturating_sub(started) >= SHORT, "{settled:?}");
    assert_eq!(pacer.pause(SHORT).await, Pause::Elapsed);
    assert!(pacer.elapsed().saturating_sub(settled) >= SHORT);
    assert!((OffsetDateTime::now_utc() - pacer.now()).abs() < time::Duration::minutes(1));
}

/// 停机信号：暂停立刻醒；`settle` 是已经动过网站之后用的，照样等完。
#[tokio::test]
async fn a_stop_request_ends_a_pause_but_not_a_settle() {
    let (shutdown, signal) = watch::channel(false);
    let pacer = TokioBatchPacer::new(signal);
    assert!(!pacer.is_stopping());
    shutdown.send_replace(true);
    assert!(pacer.is_stopping());
    assert_eq!(pacer.pause(LONG).await, Pause::Stopping);
    let started = pacer.elapsed();
    assert!(started < LONG);
    pacer.settle(SHORT).await;
    assert!(pacer.elapsed().saturating_sub(started) >= SHORT);
}
