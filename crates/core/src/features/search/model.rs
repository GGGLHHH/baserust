//! search 的**领域模型**:CQRS 读模型行、查询条件、排序键、查询结果 —— 对应 `migrations/search` 的两张表:
//!
//! - `account_index`(账号目录,**全局**,一个账号一行):idm 账号列 + profile 显示名。`tenant.member_added`
//!   落成员行时从这里抄账号列(成员事件只带 tenant_id / user_id / 状态 / 角色)。
//! - `admin_user_index`(**租户成员索引**,主键 `(tenant_id, user_id)`,按租户 RLS):一个成员关系一行,
//!   账号列是账号目录的副本(`user.*` / `profile.updated` 更新该用户在所有租户里的行),成员列(租户角色 /
//!   状态 / 是否已移出)只由 `tenant.member_*` 写。后台「成员」列表读它(spec §4.5 / §6.3)。
//!
//! 三个来源(idm 账号、profile、idm 成员)的列**不相交**,各自独立水位(`idm_seq` / `profile_seq` /
//! `member_seq`)守卫乱序 / 重放,互不覆盖对方的字段(见 `ports::SearchIndexRepo`)。
//! 纯 Rust;数据库行映射在 `adapters::postgres`。

use time::OffsetDateTime;
use uuid::Uuid;

use crate::kernel::app_error::AppError;
use crate::kernel::pagination::{CursorAnchor, SortValue};
use crate::kernel::tenant_id::TenantId;

/// `account_index` 一行(账号目录,全局)。**idm 源列**(username/email/email_verified/roles/created_at/
/// account_updated_at/deleted + `idm_seq`)与 **profile 源列**(display_name + `profile_seq`)不相交。
/// `roles` = **平台角色**(`user.roles_set`)。
#[derive(Debug, Clone, PartialEq)]
pub struct AccountIndexRow {
    pub user_id: Uuid,
    pub username: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub roles: Vec<String>,
    pub created_at: Option<OffsetDateTime>,
    /// **账号**最后一次被改的时刻(idm `users.updated_at`:用户名 / 邮箱等账号行上的字段;改密码、改角色不算)。
    /// 列名是 `account_updated_at`:表上原有的 `updated_at` 是投影写入时刻,不是它。老行在 `rebuild_search` 回填前为空。
    pub account_updated_at: Option<OffsetDateTime>,
    pub deleted: bool,
    pub idm_sequence: Option<i64>,
    pub profile_sequence: Option<i64>,
}

/// idm `user.created` 带来的账号字段([`SearchIndexRepo::apply_user_created`](super::search_index_repo::SearchIndexRepo::apply_user_created) 的入参)。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AccountCreated<'fields> {
    pub user_id: Uuid,
    pub username: &'fields str,
    pub email: Option<&'fields str>,
    pub email_verified: bool,
    /// 平台角色。
    pub roles: &'fields [String],
    /// 建号时刻;也是账号更新时间的初值(新建时 idm 的 `updated_at` = `created_at`)。
    pub created_at: OffsetDateTime,
}

/// idm `user.updated` 带来的账号字段([`SearchIndexRepo::apply_user_updated`](super::search_index_repo::SearchIndexRepo::apply_user_updated) 的入参)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountUpdated<'fields> {
    pub user_id: Uuid,
    pub username: &'fields str,
    pub email: Option<&'fields str>,
    pub email_verified: bool,
    /// 改完后的账号更新时间(事件 payload 的 `updated_at`;老事件没有时投影器用事件时间代替)。
    pub updated_at: OffsetDateTime,
}

/// `admin_user_index` 一行(租户成员索引)。账号列(username … deleted + `idm_seq` / display_name +
/// `profile_seq`)是账号目录的副本;成员列(`roles` = **租户角色**、`status`、`added_at`、`removed` + `member_seq`)
/// 只由成员事件写。`removed` = 已移出该租户(墓碑,保住水位:旧的 `member_added` 重投不会把人加回来)。
#[derive(Debug, Clone, PartialEq)]
pub struct AdminUserIndexRow {
    pub tenant_id: TenantId,
    pub user_id: Uuid,
    pub username: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub created_at: Option<OffsetDateTime>,
    pub deleted: bool,
    pub idm_sequence: Option<i64>,
    pub profile_sequence: Option<i64>,
    /// 该租户内的租户角色名。
    pub roles: Vec<String>,
    /// 成员状态(idm `MemberStatus` 的线上串:`active` / `inactive`);只来过账号列、还没来成员事件时为 `None`。
    pub status: Option<String>,
    /// 加入该租户的时刻(`tenant.member_added` 的 `added_at`;老事件没有时是事件时间)。只来过别的成员事件、
    /// 或老行在 `rebuild_search` 回填前为空。
    pub added_at: Option<OffsetDateTime>,
    pub removed: bool,
    pub member_sequence: Option<i64>,
}

impl AdminUserIndexRow {
    /// 某租户里某账号的空行(成员行的起点:账号列从账号目录抄,没有就留空)。
    #[must_use]
    pub fn new(tenant_id: TenantId, user_id: Uuid) -> Self {
        Self {
            tenant_id,
            user_id,
            username: None,
            email: None,
            email_verified: false,
            display_name: None,
            created_at: None,
            deleted: false,
            idm_sequence: None,
            profile_sequence: None,
            roles: Vec::new(),
            status: None,
            added_at: None,
            removed: false,
            member_sequence: None,
        }
    }
}

/// `SearchIndexRepo::query` 的过滤条件。`username` 是**仅 username** 的模糊子串(大小写不敏感);
/// `q` 是 username/display_name 的模糊子串(大小写不敏感)——两者是不同的过滤,都给出时 AND 组合。
/// `roles_any`/`roles_none` 是(租户)roles 集合的交集判定;`created_from`/`created_to` 是闭区间。
/// 全部字段留空 = 不过滤(除固定的 `username IS NOT NULL AND !deleted AND !removed` 基线,见 repo 实现)。
///
/// `exclude_platform_roles`:持有其中任一**平台角色**的账号不出现(看账号目录 `account_index.roles`)——
/// 成员索引的 `roles` 是租户角色,所以成员列表(`query`)按 user_id 去账号目录 not exists(同一个 search schema,
/// 不跨 schema);平台账号列表(`query_accounts`)直接比本行的 roles(等同 `roles_none`)。用来排除隐藏账号
/// (调用方传 `HIDDEN_PLATFORM_ROLES`),是显式参数而不是写死在仓储里。
#[derive(Debug, Clone, Default)]
pub struct IndexQuery {
    pub username: Option<String>,
    pub query: Option<String>,
    pub roles_any: Vec<String>,
    pub roles_none: Vec<String>,
    pub created_from: Option<OffsetDateTime>,
    pub created_to: Option<OffsetDateTime>,
    pub exclude_platform_roles: Vec<String>,
}

/// 排序键白名单(防注入 —— 不接受任意列名字符串)。字符串列(Username/DisplayName/Email)排序时
/// PG 侧加 `COLLATE "C"`(字节序,与内存 `Ord` parity);时间列无需 collation。
/// 全部键 `None` 值一律落最后(`NULLS LAST`),不随方向翻转;同值按 user_id 兜底(方向随 order)。
///
/// `UpdatedAt`(账号更新时间)只有账号目录有、`AddedAt`(加入时间)只有成员索引有,查错表 → 422。
/// 这两个键的 cursor 分页是「排序值 + user_id」keyset(和 offset 同序);其余键的 cursor 恒按 user_id keyset。
#[derive(Debug, Clone, Copy)]
pub enum IndexSort {
    CreatedAt,
    Username,
    DisplayName,
    Email,
    /// 账号更新时间(`account_index.account_updated_at`),只用于平台账号列表。
    UpdatedAt,
    /// 加入该租户的时刻(`admin_user_index.added_at`),只用于成员列表。
    AddedAt,
}

impl IndexSort {
    /// cursor 分页是否按「时间排序值 + user_id」keyset(否则按 user_id keyset)。
    #[must_use]
    pub fn is_timestamp_keyset(self) -> bool {
        match self {
            IndexSort::UpdatedAt | IndexSort::AddedAt => true,
            IndexSort::CreatedAt
            | IndexSort::Username
            | IndexSort::DisplayName
            | IndexSort::Email => false,
        }
    }

    /// 成员列表(`query`)能用这个键吗:账号更新时间只在账号目录里 → 422。
    ///
    /// # Errors
    ///
    /// `UpdatedAt` → `Validation`。
    pub fn ensure_member_sort(self) -> Result<(), AppError> {
        match self {
            IndexSort::UpdatedAt => Err(AppError::Validation(
                "sort_by=updated_at is only available on the account list".into(),
            )),
            IndexSort::CreatedAt
            | IndexSort::Username
            | IndexSort::DisplayName
            | IndexSort::Email
            | IndexSort::AddedAt => Ok(()),
        }
    }

    /// 平台账号列表(`query_accounts`)能用这个键吗:加入时间只在成员索引里 → 422。
    ///
    /// # Errors
    ///
    /// `AddedAt` → `Validation`。
    pub fn ensure_account_sort(self) -> Result<(), AppError> {
        match self {
            IndexSort::AddedAt => Err(AppError::Validation(
                "sort_by=added_at is only available on the member list".into(),
            )),
            IndexSort::CreatedAt
            | IndexSort::Username
            | IndexSort::DisplayName
            | IndexSort::Email
            | IndexSort::UpdatedAt => Ok(()),
        }
    }

    /// 本页最后一行 → 下一页的锚点:时间 keyset 键带上那一行的排序值,其余键只带 user_id。
    #[must_use]
    pub fn next_anchor(self, user_id: Uuid, timestamp: Option<OffsetDateTime>) -> CursorAnchor {
        if self.is_timestamp_keyset() {
            CursorAnchor::new_with_sort_value(user_id, SortValue::Timestamp(timestamp))
        } else {
            CursorAnchor::new(user_id)
        }
    }
}

/// `query` 结果。`total` 仅 offset 分页 + `with_total` 时为 `Some`;`next_after` 仅 cursor 分页且
/// 还有下一页时为 `Some`(两者不会同时有值 —— 分页模式互斥;锚点形状见 [`IndexSort::next_anchor`])。
/// 行类型:成员列表(`query`)是 [`AdminUserIndexRow`],平台账号列表(`query_accounts`)是 [`AccountIndexRow`]。
#[derive(Debug)]
pub struct IndexQueryResult<T = AdminUserIndexRow> {
    pub rows: Vec<T>,
    pub total: Option<u64>,
    pub next_after: Option<CursorAnchor>,
}
