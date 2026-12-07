//! 数据可见域 [`Access`]:行级 ownership。模块总览见上一级 [`crate::kernel::authorization`]。

use uuid::Uuid;

/// **数据可见域(行级 ownership)**。RBAC∩scope 在边缘算出它(见 [`Policy::data_access`](super::Policy::data_access)),
/// 真正的过滤**在查询/service 里**执行——这是 ownership 与 RBAC/scope 的本质差异:它需要"那行的 owner"。
/// `All` = 看全部(不加 owner 过滤);`Own(id)` = 只看 `created_by == id` 的行。
#[derive(Clone, Copy, Debug)]
pub enum Access {
    All,
    Own(Uuid),
}

impl Access {
    /// 某行(owner = `created_by`)在本可见域内是否可见。list 用它过滤;**读路径**单条不可见 → 调用方通常返 404
    /// (不泄露存在);**写权型 ownership**(资源本就任意可读,如 profile PUT)可返 403,见 profile routes。
    #[must_use]
    pub fn allows(&self, owner: Uuid) -> bool {
        match self {
            Access::All => true,
            Access::Own(me) => *me == owner,
        }
    }

    /// 同 [`Access::allows`],但吃实体的 `created_by: Option<String>`(用户 id 字符串)。
    /// 非 UUID('system'/NULL/历史脏值)→ `Own` 下一律不可见(只有 `All` 放行)。
    #[must_use]
    pub fn allows_created_by(&self, created_by: Option<&str>) -> bool {
        match self {
            Access::All => true,
            Access::Own(_) => created_by
                .and_then(|s| Uuid::parse_str(s).ok())
                .is_some_and(|o| self.allows(o)),
        }
    }

    /// **list 用的 owner 过滤**:`All` → `None`(不过滤,看全部);`Own(id)` → `Some(id)`(查询里 `created_by = id`)。
    /// ownership 过滤落在**查询层**(repo)才对分页正确 —— 边缘只产出这个过滤,不在内存里事后筛。
    #[must_use]
    pub fn owner_filter(&self) -> Option<Uuid> {
        match self {
            Access::All => None,
            Access::Own(id) => Some(*id),
        }
    }
}
