//! 依赖探针:本进程持有的各 schema 连接池 + NATS 连接 + Redis 连接。`/readyz` 与后台监控页用它逐项检查依赖、
//! 读连接池占用(`app::monitoring`)。内存模式下为空(恒就绪)。

use std::time::{Duration, Instant};

use async_nats::Client;
use async_nats::connection::State as ConnectionState;
use futures_util::future;
use sqlx::PgPool;
use tokio::time;

use crate::infra::monitor::report::PoolStatus;
use crate::infra::redis_client::RedisClient;

/// 这项依赖挂了,本实例还能不能接流量。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Necessity {
    /// 不能:就绪检查不通过。
    Required,
    /// 能,各处有降级:只报告,不影响就绪。
    Optional,
}

/// 单项检查结果。
#[derive(Debug, Clone)]
pub struct ProbeResult {
    /// 依赖名(`db_<schema>` / `nats` / `redis`)。
    pub name: String,
    pub ok: bool,
    pub necessity: Necessity,
    /// 检查耗时(毫秒)。
    pub latency_ms: u64,
    /// 失败原因(成功时为 `None`)。
    pub error: Option<String>,
}

/// 一个被探测的连接池及其 schema 名(监控页 / 指标里的 `pool` 标签)。
#[derive(Clone)]
pub struct ProbePool {
    pub name: &'static str,
    pub pool: PgPool,
}

/// 本进程持有的全部依赖(各 schema 连接池 + 可选的 NATS、Redis 连接);`Default` = 内存模式(什么都不查)。
#[derive(Clone, Default)]
pub struct Probes {
    pools: Vec<ProbePool>,
    nats: Option<Client>,
    redis: Option<RedisClient>,
}

/// 单项检查超时:依赖慢到这个程度,对放流量来说就等于挂了。
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

impl Probes {
    #[must_use]
    pub fn new(pools: Vec<ProbePool>, nats: Option<Client>, redis: Option<RedisClient>) -> Self {
        Self { pools, nats, redis }
    }

    /// 检查全部依赖:每个连接池 `select 1`(并发)、NATS 连接状态、Redis `PING`。每项最多 2s。
    pub async fn check(&self) -> Vec<ProbeResult> {
        let pools = self
            .pools
            .iter()
            .map(|ProbePool { name, pool }| async move {
                let started = Instant::now();
                let result =
                    time::timeout(PROBE_TIMEOUT, sqlx::query("select 1").execute(pool)).await;
                let error = match result {
                    Ok(Ok(_)) => None,
                    Ok(Err(query_error)) => Some(query_error.to_string()),
                    Err(_) => Some("超时".to_owned()),
                };
                ProbeResult {
                    name: format!("db_{name}"),
                    ok: error.is_none(),
                    necessity: Necessity::Required,
                    latency_ms: started.elapsed().as_millis() as u64,
                    error,
                }
            });
        let mut out = future::join_all(pools).await;
        if let Some(client) = &self.nats {
            let state = client.connection_state();
            let ok = matches!(state, ConnectionState::Connected);
            out.push(ProbeResult {
                name: "nats".to_owned(),
                ok,
                necessity: Necessity::Required,
                latency_ms: 0,
                error: (!ok).then(|| format!("{state:?}")),
            });
        }
        if let Some(client) = &self.redis {
            let started = Instant::now();
            let error = client.ping().await.err();
            out.push(ProbeResult {
                name: "redis".to_owned(),
                ok: error.is_none(),
                necessity: Necessity::Optional,
                latency_ms: started.elapsed().as_millis() as u64,
                error,
            });
        }
        out
    }

    /// 各连接池当前占用(监控页 / 采样用)。
    #[must_use]
    pub fn pool_stats(&self) -> Vec<PoolStatus> {
        self.pools
            .iter()
            .map(|ProbePool { name, pool }| {
                let size = pool.size();
                let idle = u32::try_from(pool.num_idle()).unwrap_or(u32::MAX);
                PoolStatus {
                    name: (*name).to_owned(),
                    size,
                    idle,
                    in_use: size.saturating_sub(idle),
                    max: pool.options().get_max_connections(),
                }
            })
            .collect()
    }

    /// 报连接池占用到 `/metrics`(开了 metrics 时由采样任务定时调用)。
    pub fn record_pool_metrics(&self) {
        use crate::infra::telemetry::{DB_POOL_CONNECTIONS, DB_POOL_MAX};
        for ProbePool { name, pool } in &self.pools {
            let size = pool.size() as f64;
            let idle = pool.num_idle() as f64;
            let name = *name;
            metrics::gauge!(DB_POOL_CONNECTIONS, "pool" => name, "state" => "idle").set(idle);
            metrics::gauge!(DB_POOL_CONNECTIONS, "pool" => name, "state" => "in_use")
                .set(size - idle);
            metrics::gauge!(DB_POOL_MAX, "pool" => name)
                .set(pool.options().get_max_connections() as f64);
        }
    }
}
