//! 依赖探针:本进程持有的各 schema 连接池 + NATS 连接 + Redis 连接。`/readyz` 与后台监控页用它逐项检查依赖、
//! 读连接池占用(`app::monitoring`)。内存模式下为空(恒就绪)。

use std::time::{Duration, Instant};

use async_nats::connection::State as ConnectionState;
use async_nats::{Client, jetstream};
use futures_util::future;
use reqwest::Client as HttpClient;
use serde::Serialize;
use sqlx::PgPool;
use tokio::time;
use utoipa::ToSchema;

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
    object_storage: Option<ObjectStorageProbe>,
}

/// 对象存储(MinIO)的存活检查。
#[derive(Clone)]
struct ObjectStorageProbe {
    client: HttpClient,
    url: String,
}

/// Redis 用了多少。
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct RedisUsage {
    pub memory_bytes: u64,
    /// 空 = 不限。
    pub memory_limit_bytes: Option<u64>,
    /// 查缓存时查到了的比例(0~1),从 Redis 启动累计。还没有人查过时为空。
    pub hit_ratio: Option<f64>,
    /// 内存满了被挤掉的键数,从 Redis 启动累计。
    pub evicted_keys: u64,
}

/// NATS(JetStream)用了多少。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct NatsUsage {
    pub storage_bytes: u64,
    pub streams: u64,
    pub consumers: u64,
}

/// 单项检查超时:依赖慢到这个程度,对放流量来说就等于挂了。
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

impl Probes {
    #[must_use]
    pub fn new(pools: Vec<ProbePool>, nats: Option<Client>, redis: Option<RedisClient>) -> Self {
        Self {
            pools,
            nats,
            redis,
            object_storage: None,
        }
    }

    /// 加上对象存储的检查。`endpoint` = S3 接口的地址。
    #[must_use]
    pub fn with_object_storage(mut self, endpoint: &str) -> Self {
        self.object_storage = Some(ObjectStorageProbe {
            client: HttpClient::new(),
            url: format!("{}/minio/health/live", endpoint.trim_end_matches('/')),
        });
        self
    }

    /// Redis 的占用。没配、连不上都是空。
    pub async fn redis_usage(&self) -> Option<RedisUsage> {
        let info: String = self.redis.as_ref()?.query(&redis::cmd("INFO")).await.ok()?;
        Some(redis_usage(&info))
    }

    /// NATS 的占用。没配、连不上都是空。
    pub async fn nats_usage(&self) -> Option<NatsUsage> {
        let context = jetstream::new(self.nats.clone()?);
        let account = time::timeout(PROBE_TIMEOUT, context.query_account())
            .await
            .ok()?
            .ok()?;
        Some(NatsUsage {
            storage_bytes: account.storage,
            streams: account.streams as u64,
            consumers: account.consumers as u64,
        })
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
        if let Some(probe) = &self.object_storage {
            let started = Instant::now();
            let sent = probe.client.get(&probe.url).timeout(PROBE_TIMEOUT).send();
            // 只看它答不答:别家的 S3 没有这个地址,答 403 / 404 也是活着。
            let error = match sent.await {
                Ok(response) if response.status().is_server_error() => {
                    Some(format!("返回 HTTP {}", response.status().as_u16()))
                }
                Ok(_) => None,
                Err(error) if error.is_timeout() => Some("超时".to_owned()),
                Err(_) => Some("连接失败".to_owned()),
            };
            out.push(ProbeResult {
                name: "object_storage".to_owned(),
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

/// 解析 Redis 的 `INFO`(一行一个 `名字:值`)。
fn redis_usage(info: &str) -> RedisUsage {
    let number = |wanted: &str| -> u64 {
        info.lines()
            .filter_map(|line| line.trim_end().split_once(':'))
            .find(|(name, _)| *name == wanted)
            .and_then(|(_, value)| value.parse().ok())
            .unwrap_or_default()
    };
    let hits = number("keyspace_hits");
    let lookups = hits + number("keyspace_misses");
    let limit = number("maxmemory");
    RedisUsage {
        memory_bytes: number("used_memory"),
        memory_limit_bytes: (limit > 0).then_some(limit),
        hit_ratio: (lookups > 0).then(|| hits as f64 / lookups as f64),
        evicted_keys: number("evicted_keys"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_redis_info() {
        let info = "# Memory\r\nused_memory:2048\r\nused_memory_human:2.00K\r\nmaxmemory:4096\r\n\
                    # Stats\r\nkeyspace_hits:93\r\nkeyspace_misses:7\r\nevicted_keys:5\r\n";
        assert_eq!(
            redis_usage(info),
            RedisUsage {
                memory_bytes: 2048,
                memory_limit_bytes: Some(4096),
                hit_ratio: Some(0.93),
                evicted_keys: 5
            }
        );
        let fresh = redis_usage("maxmemory:0\r\n");
        assert_eq!((fresh.memory_limit_bytes, fresh.hit_ratio), (None, None));
    }
}
