//! 按 IP 限流(令牌桶):配了 Redis → 同一角色的多个实例共用一份额度;没配 → 本机计数。
//! Redis 不可用时退回本机计数 —— 限额暂时按实例数放大,但不会因此放开,也不会拦住所有人。

use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use governor::clock::{Clock, DefaultClock};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use redis::Script;

use crate::infra::redis_client::RedisClient;
use crate::kernel::app_error::AppError;

/// 本机的限流表多久清一次。
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// 每个 IP 的额度:桶里最多攒 `burst` 个令牌,每秒补 `per_second` 个。
#[derive(Clone, Copy, Debug)]
pub struct RequestQuota {
    per_second: u32,
    burst: u32,
}

impl RequestQuota {
    /// 配 0 按 1 算(最严但能跑,不让配错值变成启动时 panic)。
    #[must_use]
    pub fn new(per_second: u32, burst: u32) -> Self {
        Self {
            per_second: per_second.max(1),
            burst: burst.max(1),
        }
    }

    /// **补一个令牌的间隔**。`RATE_LIMIT_PER_SEC` 是「每秒补 N 个」,两者互为倒数,别直接拿去当间隔。
    fn interval(self) -> Duration {
        Duration::from_secs(1) / self.per_second
    }
}

/// 一次判定。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestDecision {
    Allowed,
    /// 超了,`retry_after` 之后才有下一个令牌。
    Limited {
        retry_after: Duration,
    },
}

/// GCRA(和本机用的 governor 同一个算法):只存「令牌攒满的时刻」一个数。返回要等的微秒数,0 = 放行。
/// 参数:补一个令牌的间隔(微秒)、桶容量。微秒时间戳约 1.8e15,双精度放得下;写回时要格式化成整数,
/// Lua 默认会写成科学计数法。
static TAKE_TOKEN: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local clock = redis.call('TIME')
local now = clock[1] * 1000000 + clock[2]
local interval, burst = tonumber(ARGV[1]), tonumber(ARGV[2])
local full_at = math.max(tonumber(redis.call('GET', KEYS[1]) or now), now) + interval
local allowed_at = full_at - interval * burst
if now < allowed_at then return math.ceil(allowed_at - now) end
redis.call('SET', KEYS[1], string.format('%.0f', full_at), 'PX', math.ceil((full_at - now) / 1000))
return 0
",
    )
});

/// Redis 里的额度。`scope` = 进程角色(app / idm):两个角色各有各的额度,和各自计数时一样。
pub struct SharedQuota {
    pub client: RedisClient,
    pub scope: &'static str,
}

/// 按 IP 的限流器。
pub struct RequestLimiter {
    quota: RequestQuota,
    shared: Option<SharedQuota>,
    local: DefaultKeyedRateLimiter<IpAddr>,
    last_cleanup: Mutex<Instant>,
}

impl RequestLimiter {
    /// `shared` = `None` → 只用本机计数。
    ///
    /// # Panics
    ///
    /// 不会:间隔不为零由 [`RequestQuota::new`] 保证。
    #[must_use]
    pub fn new(quota: RequestQuota, shared: Option<SharedQuota>) -> Self {
        let local = Quota::with_period(quota.interval())
            .expect("间隔不为零")
            .allow_burst(quota.burst.try_into().expect("桶容量不为零"));
        Self {
            quota,
            shared,
            local: RateLimiter::keyed(local),
            last_cleanup: Mutex::new(Instant::now()),
        }
    }

    /// `ip` 来了一个请求:放不放行。
    pub async fn check(&self, ip: IpAddr) -> RequestDecision {
        if let Some(shared) = &self.shared
            && let Ok(decision) = self.check_shared(shared, ip).await
        {
            return decision;
        }
        self.check_local(ip)
    }

    async fn check_shared(
        &self,
        shared: &SharedQuota,
        ip: IpAddr,
    ) -> Result<RequestDecision, AppError> {
        let mut script = TAKE_TOKEN.prepare_invoke();
        script
            .key(shared.client.key(&format!("rate:{}:{ip}", shared.scope)))
            .arg(self.quota.interval().as_secs_f64() * 1_000_000.0)
            .arg(self.quota.burst);
        let wait: u64 = shared.client.invoke(&script).await?;
        Ok(match wait {
            0 => RequestDecision::Allowed,
            micros => RequestDecision::Limited {
                retry_after: Duration::from_micros(micros),
            },
        })
    }

    fn check_local(&self, ip: IpAddr) -> RequestDecision {
        // 每个 IP 在表里占一项,库自己不清:不管的话,公网上来过的 IP 会一直攒在内存里。由请求顺带清,不另起后台任务。
        if is_cleanup_due(&self.last_cleanup) {
            self.local.retain_recent();
            self.local.shrink_to_fit();
        }
        match self.local.check_key(&ip) {
            Ok(()) => RequestDecision::Allowed,
            Err(denied) => RequestDecision::Limited {
                retry_after: denied.wait_time_from(DefaultClock::default().now()),
            },
        }
    }
}

/// 距上次清理满一个间隔就返回 `true` 并重新计时;并发的请求里只有一个拿到 `true`。
fn is_cleanup_due(last_cleanup: &Mutex<Instant>) -> bool {
    // 别的请求正拿着锁 = 它在处理这件事,不等。
    let Ok(mut last) = last_cleanup.try_lock() else {
        return false;
    };
    if last.elapsed() < CLEANUP_INTERVAL {
        return false;
    }
    *last = Instant::now();
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 限流表的清理:满一个间隔才清,清过重新计时。
    #[test]
    fn cleanup_runs_at_most_once_per_interval() {
        let long_ago = Instant::now()
            .checked_sub(CLEANUP_INTERVAL * 2)
            .expect("系统运行时间够长");
        let last_cleanup = Mutex::new(long_ago);
        assert!(is_cleanup_due(&last_cleanup));
        assert!(!is_cleanup_due(&last_cleanup), "刚清过");
    }

    /// Redis 连不上:退回本机计数,照样限得住,也不会把第一个请求拦下。
    #[tokio::test]
    async fn falls_back_to_the_local_count_when_redis_is_down() {
        let client = RedisClient::try_new("redis://127.0.0.1:1/0", "test").unwrap();
        let limiter = RequestLimiter::new(
            RequestQuota::new(1, 2),
            Some(SharedQuota {
                client,
                scope: "app",
            }),
        );
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(limiter.check(ip).await, RequestDecision::Allowed);
        assert_eq!(limiter.check(ip).await, RequestDecision::Allowed);
        assert!(matches!(
            limiter.check(ip).await,
            RequestDecision::Limited { .. }
        ));
        let other: IpAddr = "1.2.3.5".parse().unwrap();
        assert_eq!(limiter.check(other).await, RequestDecision::Allowed);
    }
}
