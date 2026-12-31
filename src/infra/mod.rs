//! 基础设施层(适配器侧的横切件):配置、HTTP 适配(`http`)、OpenAPI、鉴权、消息、对象存储、
//! Postgres 小件(`pg`)。领域无关的**核心**共享件(错误 / 分页 / 排序 / 审计主体)不在这里,在 `kernel`。
//! 业务模块单向依赖此层;此层不依赖任何业务。

pub mod authorization;
pub mod bounded_hasher;
pub mod client_context;
pub mod config;
pub mod http;
pub mod jet_stream_publisher;
pub mod message_batches;
pub mod monitor;
#[cfg(test)]
pub(crate) mod offline_jet_stream;
pub mod offset_window;
pub mod openapi;
pub mod operation_permissions;
pub mod outbox;
pub mod page_gathering;
pub mod percent;
pub mod pg;
pub mod redis_cache_store;
pub mod redis_client;
pub mod request_limiter;
pub mod rollup_range;
pub mod s3_object_store;
pub mod table_retention;
pub mod telemetry;
