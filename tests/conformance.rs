//! **仓储 / 事件总线契约**分组根:同一份契约,内存实现直接跑,PG / NATS 实现按 feature 再跑一遍。
//!
//! 默认 `cargo test` 只编译内存那一半(零外部依赖);`just test-pg`(`--features pg-conformance`)加上打真 Postgres 的
//! 入口和 `rls_audit` / `policy_repo_test` / `avatar_repair_pg`,`just test-nats`(`--features nats-conformance`)加上
//! NATS 入口和 `jetstream_smoke` / `projector_delivery` / `relay_delivery`,`just test-redis`(`--features redis-conformance`)加上 Redis 入口和 `redis_conformance`,`just test-s3`(`--features s3-conformance`)跑 `s3_object_store_smoke`。分组的缘由见 `tests/api.rs` 的文件头;新文件要在这里登记一行 `mod`。
//! 单跑一个文件的测试:`cargo test --test conformance widget_repo_conformance::`。

// PG 侧辅助(临时库里复刻生产的建库),只有打真库的入口用。
#[cfg(feature = "pg-conformance")]
mod support;

mod auth_event_repo_conformance;
mod avatar_repair_pg;
mod database_inspector_pg;
mod event_bus_conformance;
/// 随机的索引事件序列(投影器投递、仓储契约共用)。
mod index_events;
mod jetstream_smoke;
mod member_platform_roles_conformance;
mod ops_store_conformance;
mod pg_pool;
mod phone_code_store_conformance;
mod policy_repo_test;
mod profile_repo_conformance;
mod projector_delivery;
mod random_conformance;
mod read_amplification;
mod redis_conformance;
mod relay_delivery;
mod rls_audit;
mod rollup_recount_pg;
mod s3_object_store_smoke;
mod search_rebuild_conformance;
mod search_repo_conformance;
mod table_retention_pg;
mod visible_row_counts_pg;
mod widget_http_conformance;
mod widget_repo_conformance;
