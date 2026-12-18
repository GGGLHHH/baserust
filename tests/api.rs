//! **进程内接口测试**分组根:axum oneshot 的 `*_api`、权限 / 路由 / OpenAPI 的规则测试、架构与覆盖率守卫。
//!
//! `tests/` 下的文件不再各自成一个测试二进制(`Cargo.toml` 的 `autotests = false`):每个二进制都要链接整个应用,
//! 几十个一起链接会把内存提交量打爆(Windows 上报「页面文件太小」),改一行代码也要全部重链。现在按
//! 「进程级全局状态能否共存」归成三组 —— `api`(本文件)、`http`(黑盒 HTTP)、`conformance`(仓储 / 总线契约)——
//! 各由一个根文件用 `mod` 引入;必须独占进程的测试(`seed_log_level` 等)仍是单独的二进制,见 `Cargo.toml` 的 `[[test]]`。
//!
//! **新加的测试文件要在某个分组根里登记一行 `mod`**,漏了由 `test_groups` 守卫报红。
//! 单跑一个文件的测试:`cargo test --test api users_api::`。

mod architecture;
mod auth_api;
mod auth_audit_api;
mod auth_audit_emit;
mod content_api;
mod http_coverage;
mod openapi_authz_test;
mod openapi_snapshot;
mod ops_batch_pacer;
mod ops_cloudflare_client;
mod ops_https_probe;
mod ops_one_panel_client;
mod ops_panel_certificate;
mod ops_secret_cipher;
mod profile_api;
mod rate_limit_test;
mod rbac_scope_test;
mod router_groups_api;
mod search_rebuild;
mod test_groups;
mod users_api;
mod widget_api;
