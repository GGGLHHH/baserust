//! 授权(AuthZ)—— **归 app**。idm 只给身份事实(token 里的 roles),"role/scope 能干什么"全在这。
//!
//! 三份真相,各归其位:
//! - **权限词表**(有哪些 `Permission`)= [`Permission`] 封闭枚举(`permission.rs`),拼错=编译错;
//! - **role→权限映射** = `seed.toml` 的 `[[roles]].permissions`(唯一真相),启动期载进 [`Policy`];
//! - **user→role** = idm 库 → JWT claim(运行期事实,不进文件)。
//!
//! 判定全在 app 进程内存完成:token 带 roles,[`Policy`] 把 roles 展开成权限,**绝不查 idm 库**
//! —— 契合"app 进程只 decode JWT"的拓扑。`scope` 是 per-token 子集(只收窄、不放大)。
//!
//! 这里是授权的**核心**(词表 + 判定),纯 Rust。从请求里取 token scope、组闸中间件、
//! `/permissions/me` 端点、`Permission`/`RoleName` 的 OpenAPI schema 归 HTTP 适配 `infra::authorization`。
//!
//! 一个文件一个主要条目:`permission.rs`([`Permission`] + 作用域 [`PermissionScope`])、`role_name.rs`([`RoleName`] +
//! 独占权限与平台角色判定 / 防接管分级 / 隐藏账号判定)、`policy.rs`([`Policy`] 判定 + 入参结构体)、`access.rs`([`Access`] 数据可见域)。本文件只放声明与
//! 按名重新导出,`crate::kernel::authorization::…` 路径不变;单元测试(跨这几个类型)在 `tests.rs`。

mod access;
mod permission;
mod policy;
mod role_name;

pub use self::access::Access;
pub use self::permission::{Permission, PermissionScope};
pub use self::policy::{PermissionCheck, Policy, RoleNames, admin_entry_permissions};
pub use self::role_name::{
    HIDDEN_PLATFORM_ROLES, OWNER_ONLY, RoleName, SUPERADMIN_ONLY, hidden_role_names,
    holds_platform_role, is_hidden_account, platform_authority_required,
};

#[cfg(test)]
mod tests;
