//! 隐藏账号的 **远程实现**(分进程拓扑的 app 进程):app 连不到 idm / search 库,经 `IDM_INTERNAL_URL` 问 idm 的
//! `GET /internal/hidden-accounts`(容器网络内可达,nginx 不转发 `/internal`)。
//!
//! - **失败即关**:连不上 / 超时 / 非 2xx / 响应解析不了 → 记 WARN(原始细节只进日志),返回
//!   [`AppError::Unavailable`](503 `unavailable`)。绝不当成「没有隐藏账号」放行 —— 那等于把系统所有者露出去。
//! - **短缓存**:成功的结果留 [`DEFAULT_TTL`](60 秒;所有者极少变化),过期后下一次调用再问;失败不缓存(下一次立刻重试)。
//!   同一时刻只有一个请求去问 idm(异步锁),其余等它的结果。

use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::Client;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::app::hidden_accounts::{HIDDEN_ACCOUNTS_PATH, HiddenAccountsResponse};
use crate::kernel::app_error::AppError;
use crate::kernel::hidden_accounts::HiddenAccounts;

/// 问 idm 的超时(idm 本地查一次库,正常几毫秒)。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);
/// 成功结果的缓存时长。
pub const DEFAULT_TTL: Duration = Duration::from_secs(60);

/// [`RemoteHiddenAccounts`] 的超时与缓存时长(测试里缩短)。
#[derive(Debug, Clone, Copy)]
pub struct RemoteTiming {
    pub timeout: Duration,
    pub ttl: Duration,
}

impl Default for RemoteTiming {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            ttl: DEFAULT_TTL,
        }
    }
}

/// 一份缓存着的结果。
struct CachedIds {
    ids: Vec<Uuid>,
    fetched_at: Instant,
}

/// 经 idm 内部端点取隐藏账号 id(带短缓存,失败即关)。
pub struct RemoteHiddenAccounts {
    url: String,
    client: Client,
    timing: RemoteTiming,
    cache: Mutex<Option<CachedIds>>,
}

impl RemoteHiddenAccounts {
    /// `idm_base_url` = `IDM_INTERNAL_URL`(如 `http://idm:8080`),默认超时 / 缓存时长。
    #[must_use]
    pub fn new(idm_base_url: &str) -> Self {
        Self::new_with_timing(idm_base_url, RemoteTiming::default())
    }

    /// 指定超时与缓存时长。
    #[must_use]
    pub fn new_with_timing(idm_base_url: &str, timing: RemoteTiming) -> Self {
        Self {
            url: format!(
                "{}{HIDDEN_ACCOUNTS_PATH}",
                idm_base_url.trim_end_matches('/')
            ),
            client: Client::new(),
            timing,
            cache: Mutex::new(None),
        }
    }

    /// 问一次 idm。任何失败 → WARN + `Unavailable`。
    async fn fetch(&self) -> Result<Vec<Uuid>, AppError> {
        let response = self
            .client
            .get(&self.url)
            .timeout(self.timing.timeout)
            .send()
            .await
            .map_err(|error| {
                tracing::warn!(url = %self.url, error = %error, timeout = error.is_timeout(), "隐藏账号:请求 idm 失败");
                AppError::Unavailable
            })?;
        if !response.status().is_success() {
            tracing::warn!(url = %self.url, status = %response.status(), "隐藏账号:idm 返回错误状态");
            return Err(AppError::Unavailable);
        }
        let parsed: reqwest::Result<HiddenAccountsResponse> = response.json().await;
        match parsed {
            Ok(body) => Ok(body.user_ids),
            Err(error) => {
                tracing::warn!(url = %self.url, error = %error, "隐藏账号:idm 响应解析失败");
                Err(AppError::Unavailable)
            }
        }
    }
}

#[async_trait]
impl HiddenAccounts for RemoteHiddenAccounts {
    async fn hidden_account_ids(&self) -> Result<Vec<Uuid>, AppError> {
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.as_ref()
            && cached.fetched_at.elapsed() < self.timing.ttl
        {
            return Ok(cached.ids.clone());
        }
        let ids = self.fetch().await?;
        *cache = Some(CachedIds {
            ids: ids.clone(),
            fetched_at: Instant::now(),
        });
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tokio::net::TcpListener;
    use tokio::time;

    /// 本机假 idm:`/internal/hidden-accounts` 按 `reply` 回;返回 (基址, 被请求次数)。
    async fn fake_idm(reply: Reply) -> (String, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let app = Router::new().route(
            HIDDEN_ACCOUNTS_PATH,
            get(move || {
                let counter = counter.clone();
                let reply = reply.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    match reply {
                        Reply::Ids(ids) => (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({ "user_ids": ids })),
                        ),
                        Reply::Status(status) => (status, axum::Json(serde_json::json!({}))),
                        Reply::Garbage => (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({ "ids": "nope" })),
                        ),
                        Reply::Slow(delay) => {
                            time::sleep(delay).await;
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({ "user_ids": [] })),
                            )
                        }
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/"), hits)
    }

    #[derive(Clone)]
    enum Reply {
        Ids(Vec<Uuid>),
        Status(StatusCode),
        Garbage,
        Slow(Duration),
    }

    fn timing(timeout_ms: u64, ttl_ms: u64) -> RemoteTiming {
        RemoteTiming {
            timeout: Duration::from_millis(timeout_ms),
            ttl: Duration::from_millis(ttl_ms),
        }
    }

    #[tokio::test]
    async fn success_returns_ids_from_idm() {
        let owner = Uuid::now_v7();
        let (base, _) = fake_idm(Reply::Ids(vec![owner])).await;
        let remote = RemoteHiddenAccounts::new(&base);
        assert_eq!(remote.hidden_account_ids().await.unwrap(), vec![owner]);
    }

    /// 超时 / 5xx / 4xx / 响应形状不对 / 连不上 → 一律 `Unavailable`(503),不当成空列表。
    #[tokio::test]
    async fn failures_are_unavailable_never_empty() {
        let (slow, _) = fake_idm(Reply::Slow(Duration::from_secs(2))).await;
        let (broken, _) = fake_idm(Reply::Status(StatusCode::INTERNAL_SERVER_ERROR)).await;
        let (missing, _) = fake_idm(Reply::Status(StatusCode::NOT_FOUND)).await;
        let (garbage, _) = fake_idm(Reply::Garbage).await;
        // 绑了又放掉的端口:连不上
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        for base in [slow, broken, missing, garbage, closed] {
            let remote = RemoteHiddenAccounts::new_with_timing(&base, timing(200, 60_000));
            assert!(
                matches!(
                    remote.hidden_account_ids().await,
                    Err(AppError::Unavailable)
                ),
                "{base} 应失败即关"
            );
        }
    }

    /// 成功结果在缓存期内复用(只问 idm 一次),过期后再问;失败不缓存(下次立刻重试)。
    #[tokio::test]
    async fn caches_success_for_ttl_and_never_caches_failure() {
        let owner = Uuid::now_v7();
        let (base, hits) = fake_idm(Reply::Ids(vec![owner])).await;
        let remote = RemoteHiddenAccounts::new_with_timing(&base, timing(1_000, 300));
        for _ in 0..3 {
            assert_eq!(remote.hidden_account_ids().await.unwrap(), vec![owner]);
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1, "缓存期内只问一次");
        time::sleep(Duration::from_millis(400)).await;
        assert_eq!(remote.hidden_account_ids().await.unwrap(), vec![owner]);
        assert_eq!(hits.load(Ordering::SeqCst), 2, "过期后再问");

        let (broken, broken_hits) = fake_idm(Reply::Status(StatusCode::BAD_GATEWAY)).await;
        let remote = RemoteHiddenAccounts::new_with_timing(&broken, timing(1_000, 60_000));
        for _ in 0..2 {
            assert!(remote.hidden_account_ids().await.is_err());
        }
        assert_eq!(broken_hits.load(Ordering::SeqCst), 2, "失败不缓存");
    }
}
