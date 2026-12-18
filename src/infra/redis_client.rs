//! Redis 连接:一条自动重连的多路复用连接 + 键前缀 + **快速失败**。
//!
//! Redis 在这里只放「丢了能重来」的东西(缓存、限流计数、短信验证码),挂了不该拖垮业务:
//! - 启动时连不上只记 WARN,后台继续重连(起服务不用等 Redis;编排先起谁都行);
//! - 每条命令最多等 [`COMMAND_TIMEOUT`];
//! - 出过连接问题之后的 [`COOL_DOWN`] 里,命令不发、直接报错,到点放**一个**过去试 —— 否则 Redis 挂着的时候,
//!   每个请求都要白等一次超时。
//!
//! 出错一律是 [`AppError::Unavailable`];怎么降级由各处自己定:缓存退回源头、限流退回本机计数、验证码失败即关。
//! 只支持单个 Redis(或主从 + 自动切换的单一地址),不支持 Cluster:脚本会同时动几个键。

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::{Client, Cmd, FromRedisValue, RedisError, RedisResult, ScriptInvocation};
use tokio::time;

use crate::kernel::app_error::AppError;

/// 一条命令(含等连接)最多等多久。内网里正常不到 1 毫秒。
const COMMAND_TIMEOUT: Duration = Duration::from_millis(500);
/// 建一次连接最多等多久。
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
/// 重连的最长间隔。
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(2);
/// 连接出问题之后多久再试。
const COOL_DOWN: Duration = Duration::from_secs(1);

/// Redis 客户端。`Clone` 廉价,克隆出来的共用一条连接。
#[derive(Clone)]
pub struct RedisClient {
    connection: ConnectionManager,
    prefix: Arc<str>,
    breaker: Arc<Breaker>,
}

impl RedisClient {
    /// `url` = `REDIS_URL`(`redis://[:密码@]主机:端口/库号`),`prefix` = 所有键的前缀。只准备好连接,不等它连上
    /// (连不连得上用 [`Self::ping`] 看)。要在 tokio 运行时里调。
    ///
    /// # Errors
    ///
    /// 地址格式不对。
    pub fn try_new(url: &str, prefix: &str) -> anyhow::Result<Self> {
        let client = Client::open(url).context("REDIS_URL 格式不对")?;
        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(CONNECTION_TIMEOUT))
            .set_response_timeout(Some(COMMAND_TIMEOUT))
            .set_max_delay(MAX_RECONNECT_DELAY);
        Ok(Self {
            connection: ConnectionManager::new_lazy_with_config(client, config)
                .context("准备 Redis 连接失败")?,
            prefix: Arc::from(prefix),
            breaker: Arc::new(Breaker::new()),
        })
    }

    /// 带上前缀的完整键名。发给 Redis 的键都要经过它。
    #[must_use]
    pub fn key(&self, name: &str) -> String {
        format!("{}:{name}", self.prefix)
    }

    /// 执行一条命令。
    ///
    /// # Errors
    ///
    /// Redis 不可用 / 命令出错 → `Unavailable`(细节已记日志)。
    pub async fn query<T: FromRedisValue>(&self, command: &Cmd) -> Result<T, AppError> {
        let mut connection = self.connection.clone();
        self.guarded(command.query_async(&mut connection)).await
    }

    /// 执行一个脚本(原子)。
    ///
    /// # Errors
    ///
    /// 同 [`Self::query`]。
    pub async fn invoke<T: FromRedisValue>(
        &self,
        script: &ScriptInvocation<'_>,
    ) -> Result<T, AppError> {
        let mut connection = self.connection.clone();
        self.guarded(script.invoke_async(&mut connection)).await
    }

    /// 就绪检查:不管是不是在冷却,真的发一次 `PING`;通了就结束冷却。
    ///
    /// # Errors
    ///
    /// 不通的原因(给就绪报告用)。
    pub async fn ping(&self) -> Result<(), String> {
        let mut connection = self.connection.clone();
        let command = redis::cmd("PING");
        let outcome: Result<RedisResult<String>, _> =
            time::timeout(COMMAND_TIMEOUT, command.query_async(&mut connection)).await;
        match outcome {
            Ok(Ok(_)) => {
                self.breaker.close();
                Ok(())
            }
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("超时".to_owned()),
        }
    }

    async fn guarded<T>(
        &self,
        operation: impl Future<Output = RedisResult<T>>,
    ) -> Result<T, AppError> {
        if !self.breaker.admit() {
            return Err(AppError::Unavailable);
        }
        match time::timeout(COMMAND_TIMEOUT, operation).await {
            Ok(Ok(value)) => {
                self.breaker.close();
                Ok(value)
            }
            Ok(Err(error)) if is_connection_problem(&error) => {
                self.breaker.open(&error.to_string());
                Err(AppError::Unavailable)
            }
            // Redis 答复了,只是不肯执行(内存满、脚本写错……):连接是好的,不影响别的命令。
            Ok(Err(error)) => {
                self.breaker.close();
                tracing::warn!(%error, "Redis 命令失败");
                Err(AppError::Unavailable)
            }
            Err(_) => {
                self.breaker.open("超时");
                Err(AppError::Unavailable)
            }
        }
    }
}

/// 连不上、断了、密码不对。
fn is_connection_problem(error: &RedisError) -> bool {
    error.is_io_error() || error.is_unrecoverable_error()
}

/// 快速失败的开关:`retry_at` = 0 正常;否则是「到这个时刻才放下一个命令过去试」(距 `started` 的毫秒数)。
struct Breaker {
    started: Instant,
    retry_at: AtomicU64,
}

impl Breaker {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            retry_at: AtomicU64::new(0),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// 冷却结束的时刻(至少是 1:0 表示正常)。
    fn next_retry(&self) -> u64 {
        self.now()
            .saturating_add(COOL_DOWN.as_millis() as u64)
            .max(1)
    }

    /// 这条命令发不发。冷却到点时只放一个过去,并顺延一轮;它成了就恢复正常。
    fn admit(&self) -> bool {
        let retry_at = self.retry_at.load(Ordering::Relaxed);
        retry_at == 0
            || (self.now() >= retry_at
                && self
                    .retry_at
                    .compare_exchange(
                        retry_at,
                        self.next_retry(),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok())
    }

    /// 出了连接问题:开始(或顺延)冷却。只在由好变坏时记一条日志,不随请求刷屏。
    fn open(&self, reason: &str) {
        if self.retry_at.swap(self.next_retry(), Ordering::Relaxed) == 0 {
            tracing::warn!(reason, "Redis 不可用,各处按降级处理,后台继续重连");
        }
    }

    /// 通了。
    fn close(&self) {
        if self.retry_at.load(Ordering::Relaxed) != 0
            && self.retry_at.swap(0, Ordering::Relaxed) != 0
        {
            tracing::info!("Redis 恢复");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::hint;

    use super::*;

    /// 没人监听的端口:第一条命令真的去连(最多等一次超时),之后的立刻失败。
    #[tokio::test]
    async fn fails_fast_after_a_connection_problem() {
        let client = RedisClient::try_new("redis://127.0.0.1:1/0", "test").unwrap();
        let ping = redis::cmd("PING");
        let first: Result<String, AppError> = client.query(&ping).await;
        assert!(matches!(first, Err(AppError::Unavailable)));
        let started = Instant::now();
        for _ in 0..100 {
            let next: Result<String, AppError> = client.query(&ping).await;
            assert!(matches!(next, Err(AppError::Unavailable)));
        }
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "冷却期间不该再等:{:?}",
            started.elapsed()
        );
        assert!(client.ping().await.is_err());
    }

    #[test]
    fn breaker_lets_one_probe_through_after_cooling_down() {
        let breaker = Breaker::new();
        assert!(breaker.admit());
        breaker.open("test");
        assert!(!breaker.admit(), "冷却中");
        // 冷却到点
        breaker.retry_at.store(1, Ordering::Relaxed);
        while breaker.now() < 1 {
            hint::spin_loop();
        }
        assert!(breaker.admit(), "放一个过去试");
        assert!(!breaker.admit(), "只放一个");
        breaker.close();
        assert!(breaker.admit() && breaker.admit(), "恢复之后都放行");
    }

    #[tokio::test]
    async fn keys_carry_the_prefix_and_bad_urls_are_rejected() {
        let client = RedisClient::try_new("redis://localhost:1/0", "shop-prod").unwrap();
        assert_eq!(client.key("rate:app:1.2.3.4"), "shop-prod:rate:app:1.2.3.4");
        assert!(RedisClient::try_new("localhost:6379", "x").is_err());
    }
}
