//! 后台用户管理模块 —— 身份原语在 idm 领域库,本模块编排 + 读侧富化 app.profiles(强一致,零事件)。
//! 全挂 admin 组、gate 平台级 `users:admin`(平台管理员 + 超管 + 系统所有者);对持平台角色的账号动手另要分级的权限(平台管理员 → `platform:roles`,超管 / 所有者 → `platform:superadmins`)。
//!
//! **核心**(核心 crate;不依赖框架、数据库、HTTP):`model`(读模型/命令/排序/过滤)、
//! `ports`(富化目录、检索投影)、`UserAdminService`(用例)、`static_profile_directory`(富化目录替身)。
//! **适配器**(`adapters/`):`http`(handler + DTO)。
//!
//! **核心**(模型 / 端口 / 用例 / 内存适配器)在 `baserust-core`(`crates/core`),这里按名重新导出(不用 glob,见 CLAUDE.md「代码风格」),
//! 原有路径(`features::users::model` 等)不变;本 crate 只放适配器。

pub use baserust_core::features::users::{
    AdminUserView, ListUsers, ProfileBrief, ProfileDirectory, Role, StaticProfileDirectory,
    UserAdminService, UserSearchFilter, UserSearchIndex, UserSearchPage, UserSearchRow,
    UserSearchSort, UserSortField, model, ports, static_profile_directory,
};

pub mod adapters;

pub use adapters::http::admin_router;
