//! **黑盒 HTTP 验收**分组根:`tests/http_*.rs`(真实端口 + reqwest,测试体不认识 web 框架)合成一个测试二进制。
//!
//! 每个测试自己起一个服务(`http_support::TestServer`,绑 `127.0.0.1:0`),所以能在同一个进程里并行跑。
//! 进程级的全局状态(监控计数、前端错误上报的限流器)在这一组里只有 `http_monitoring` 断言,而且断言的是下限,
//! 不受别的测试的请求影响。分组的缘由见 `tests/api.rs` 的文件头;新文件要在这里登记一行 `mod`。
//! 单跑一个文件的测试:`cargo test --test http http_users::`。

mod http_support;

mod http_auth;
mod http_auth_audit;
mod http_auth_phone;
mod http_content;
mod http_hidden_accounts;
mod http_monitoring;
mod http_platform;
mod http_platform_admin;
mod http_pool_usage;
mod http_profile;
mod http_tenancy;
mod http_tenants;
mod http_users;
mod http_widget;
