//! 读多写少的数据的**共享缓存**:端口 [`CacheStore`](按键存取字节,带有效期)+ 读穿透用例 [`Cache`]。
//!
//! 实现在组合根按 `REDIS_URL` 二选一:Redis(多个实例共用一份)/ 进程内存(单实例、测试)。
//!
//! **缓存坏了不影响业务**:读不到、写不进、内容解析不了都按「没有缓存」处理,照常去源头取。所以只能放**丢了能重新取**的
//! 数据;钱、权限的最终判定、还没落库的数据不要放这里。

use std::collections::hash_map::DefaultHasher;
use std::fmt::{self, Display};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use super::app_error::AppError;
use super::tenant_id::TenantId;

/// 缓存存储端口。出错由实现自己记日志,返回 [`AppError::Unavailable`];要不要紧由调用方定。
#[async_trait]
pub trait CacheStore: Send + Sync {
    /// 取一个键;没有 / 过期 → `None`。
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError>;
    /// 写一个键,`ttl` 后过期(已有的覆盖)。
    async fn set(&self, key: &str, value: &[u8], ttl: Duration) -> Result<(), AppError>;
    /// 删一批键(不存在的跳过)。
    async fn delete(&self, keys: &[CacheKey]) -> Result<(), AppError>;
}

/// 缓存键:`种类:组织:标识`(不分组织的数据是 `种类:global:标识`)。环境 / 项目的前缀由存储实现加。
///
/// `kind` 是代码里的常量,带版本号(如 `site-host-v1`):缓存的结构变了就升版本,滚动更新时新旧两版各读各的。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheKey(String);

impl CacheKey {
    /// 某个组织的数据。
    #[must_use]
    pub fn new_with_tenant(kind: &'static str, tenant: TenantId, id: impl Display) -> Self {
        Self(format!("{kind}:{}:{id}", tenant.as_uuid()))
    }

    /// 不分组织的数据(如 域名 → 组织)。
    #[must_use]
    pub fn new_global(kind: &'static str, id: impl Display) -> Self {
        Self(format!("{kind}:global:{id}"))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for CacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 「同一个键正在取」的锁分多少片。不同的键碰巧同片只是多等一次,不影响结果。
const LOAD_LOCKS: usize = 256;

/// 读穿透缓存。`Clone` 廉价(只 clone Arc)。
#[derive(Clone)]
pub struct Cache {
    store: Arc<dyn CacheStore>,
    loading: Arc<[Mutex<()>]>,
}

impl Cache {
    #[must_use]
    pub fn new(store: Arc<dyn CacheStore>) -> Self {
        Self {
            store,
            loading: (0..LOAD_LOCKS).map(|_| Mutex::new(())).collect(),
        }
    }

    /// 有缓存就用缓存,没有就执行 `load` 并存起来(`ttl` 后过期)。`T` 用 `Option<_>` 时「查无此物」也会被缓存。
    ///
    /// - 同一个键没命中时,本进程只有一个请求去取,其余等它的结果 —— 热门的键过期那一刻不会一起压到数据库。
    /// - 存储出错 → 直接 `load`,不排队(排队会让请求一个接一个地等)。
    /// - `load` 出错原样返回,不缓存。
    ///
    /// 改了数据之后调 [`Self::invalidate`]。极少数情况下,改之前就开始的读会在删除之后把旧值写回来,所以 `ttl`
    /// 要按「最多能接受旧多久」来定,别因为有主动删除就给得很长。
    ///
    /// # Errors
    ///
    /// 只有 `load` 的错误;缓存本身的问题不会让它失败。
    pub async fn get_or_load<T>(
        &self,
        key: &CacheKey,
        ttl: Duration,
        load: impl Future<Output = Result<T, AppError>> + Send,
    ) -> Result<T, AppError>
    where
        T: Serialize + DeserializeOwned + Send + Sync,
    {
        match self.read(key).await {
            Lookup::Hit(value) => return Ok(value),
            Lookup::Unavailable => return load.await,
            Lookup::Miss => {}
        }
        let permit = self.load_lock(key).lock().await;
        // 等锁的时候别的请求可能已经取好了。
        match self.read(key).await {
            Lookup::Hit(value) => return Ok(value),
            Lookup::Unavailable => {
                drop(permit);
                return load.await;
            }
            Lookup::Miss => {}
        }
        let value = load.await?;
        match serde_json::to_vec(&value) {
            Ok(bytes) => {
                if let Err(error) = self.store.set(key.as_str(), &bytes, ttl).await {
                    tracing::debug!(%key, ?error, "写缓存失败");
                }
            }
            Err(error) => tracing::error!(%key, %error, "缓存的值序列化失败"),
        }
        drop(permit);
        Ok(value)
    }

    /// 数据改了:删掉对应的缓存。写库成功之后调。删不掉只记日志 —— 写操作已经成功,旧值最多再留一个 `ttl`。
    pub async fn invalidate(&self, keys: &[CacheKey]) {
        if keys.is_empty() {
            return;
        }
        if let Err(error) = self.store.delete(keys).await {
            tracing::warn!(?keys, ?error, "删缓存失败,旧值会留到过期");
        }
    }

    async fn read<T: DeserializeOwned>(&self, key: &CacheKey) -> Lookup<T> {
        let bytes = match self.store.get(key.as_str()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Lookup::Miss,
            Err(error) => {
                tracing::debug!(%key, ?error, "读缓存失败");
                return Lookup::Unavailable;
            }
        };
        let decoded: serde_json::Result<T> = serde_json::from_slice(&bytes);
        match decoded {
            Ok(value) => Lookup::Hit(value),
            Err(error) => {
                tracing::warn!(%key, %error, "缓存的内容解析不了,重新取(结构变了要升 kind 的版本号)");
                Lookup::Miss
            }
        }
    }

    fn load_lock(&self, key: &CacheKey) -> &Mutex<()> {
        let mut hasher = DefaultHasher::new();
        key.as_str().hash(&mut hasher);
        let index = hasher.finish() % LOAD_LOCKS as u64;
        &self.loading[index as usize]
    }
}

/// 查一次缓存的结果。
enum Lookup<T> {
    Hit(T),
    Miss,
    /// 存储出错,不知道有没有。
    Unavailable,
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
