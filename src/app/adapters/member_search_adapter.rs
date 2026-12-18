//! `tenants::MemberSearchIndex` 的适配器:桥接 search 模块的**租户成员索引**投影(`SearchIndexRepo::query`,
//! 方法内在租户事务里查,RLS 兜底)。薄翻译(map + 转调,无业务判断)。

use std::sync::Arc;

use async_trait::async_trait;

use crate::features::search::{IndexQuery, IndexSort, SearchIndexRepo};
use crate::features::tenants::{
    MemberSearchIndex, MemberSearchPage, MemberSearchRow, MemberSearchSort,
};
use crate::kernel::app_error::AppError;
use crate::kernel::pagination::PageParams;
use crate::kernel::sort_order::SortOrder;
use crate::kernel::tenant_id::TenantId;

/// 租户成员列表的搜索 / 排序 / 分页:读 search 的成员索引。
pub struct MemberSearchAdapter {
    inner: Arc<dyn SearchIndexRepo>,
}

impl MemberSearchAdapter {
    #[must_use]
    pub fn new(inner: Arc<dyn SearchIndexRepo>) -> Self {
        Self { inner }
    }
}

fn map_sort(sort: MemberSearchSort) -> IndexSort {
    match sort {
        MemberSearchSort::CreatedAt => IndexSort::CreatedAt,
        MemberSearchSort::AddedAt => IndexSort::AddedAt,
    }
}

#[async_trait]
impl MemberSearchIndex for MemberSearchAdapter {
    async fn query(
        &self,
        tenant: TenantId,
        query_text: Option<&str>,
        exclude_platform_roles: &[String],
        sort: MemberSearchSort,
        order: SortOrder,
        page: &PageParams,
    ) -> Result<MemberSearchPage, AppError> {
        let query = IndexQuery {
            query: query_text.map(str::to_owned),
            exclude_platform_roles: exclude_platform_roles.to_vec(),
            ..Default::default()
        };
        let result = self
            .inner
            .query(tenant, &query, map_sort(sort), order, page)
            .await?;
        let rows = result
            .rows
            .into_iter()
            // 基线过滤已保证 username 非空(半行不出现);防御性跳过,不 panic。
            .filter_map(|row| {
                Some(MemberSearchRow {
                    user_id: row.user_id,
                    username: row.username?,
                    email: row.email,
                    display_name: row.display_name,
                    roles: row.roles,
                    status: row.status,
                    added_at: row.added_at,
                })
            })
            .collect();
        Ok(MemberSearchPage {
            rows,
            total: result.total,
            next_after: result.next_after,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::search::{AccountCreated, InMemorySearchIndexRepo};
    use crate::kernel::tenant_id::DEFAULT_TENANT_ID;
    use time::macros::datetime;
    use uuid::Uuid;

    #[tokio::test]
    async fn query_reads_only_that_tenants_members_and_maps_fields() {
        let repo = Arc::new(InMemorySearchIndexRepo::new());
        let other = TenantId::try_new(Uuid::now_v7()).unwrap();
        let alice = Uuid::now_v7();
        let bob = Uuid::now_v7();
        for (id, name) in [(alice, "alice"), (bob, "bob")] {
            repo.apply_user_created(
                AccountCreated {
                    user_id: id,
                    username: name,
                    email: None,
                    email_verified: false,
                    roles: &[],
                    created_at: datetime!(2026-01-01 00:00 UTC),
                },
                1,
            )
            .await
            .unwrap();
        }
        let joined = datetime!(2026-02-01 00:00 UTC);
        repo.apply_member_added(
            DEFAULT_TENANT_ID,
            alice,
            "active",
            &["admin".into()],
            joined,
            1,
        )
        .await
        .unwrap();
        repo.apply_member_added(other, bob, "inactive", &["user".into()], joined, 1)
            .await
            .unwrap();

        let adapter = MemberSearchAdapter::new(repo);
        let page = PageParams::Offset {
            page: 1,
            size: 10,
            with_total: true,
        };
        let sort = MemberSearchSort::CreatedAt;
        let got = adapter
            .query(DEFAULT_TENANT_ID, None, &[], sort, SortOrder::Desc, &page)
            .await
            .unwrap();
        assert_eq!(got.total, Some(1));
        let row = &got.rows[0];
        assert_eq!((row.user_id, row.username.as_str()), (alice, "alice"));
        assert_eq!(row.roles, vec!["admin".to_string()]);
        assert_eq!(row.status.as_deref(), Some("active"));
        assert_eq!(row.added_at, Some(joined));
        // q 透传
        let none = adapter
            .query(
                DEFAULT_TENANT_ID,
                Some("bob"),
                &[],
                sort,
                SortOrder::Desc,
                &page,
            )
            .await
            .unwrap();
        assert!(none.rows.is_empty());
    }

    /// 排序透传:按加入时间两个方向,cursor 带「加入时间 + id」锚点、翻页和 offset 同序。
    #[tokio::test]
    async fn added_at_sort_passes_through_with_timestamp_cursor() {
        let repo = Arc::new(InMemorySearchIndexRepo::new());
        let mut expected = Vec::new();
        for (index, joined) in [
            datetime!(2026-03-01 00:00 UTC),
            datetime!(2026-01-01 00:00 UTC),
            datetime!(2026-02-01 00:00 UTC),
        ]
        .into_iter()
        .enumerate()
        {
            let id = Uuid::now_v7();
            repo.apply_user_created(
                AccountCreated {
                    user_id: id,
                    username: &format!("member{index}"),
                    email: None,
                    email_verified: false,
                    roles: &[],
                    created_at: datetime!(2025-01-01 00:00 UTC),
                },
                1,
            )
            .await
            .unwrap();
            repo.apply_member_added(DEFAULT_TENANT_ID, id, "active", &[], joined, 2)
                .await
                .unwrap();
            expected.push((joined, id));
        }
        expected.sort();
        let ascending: Vec<Uuid> = expected.iter().map(|(_, id)| *id).collect();

        let adapter = MemberSearchAdapter::new(repo);
        let offset = PageParams::Offset {
            page: 1,
            size: 10,
            with_total: false,
        };
        let ids = |page: MemberSearchPage| page.rows.iter().map(|r| r.user_id).collect::<Vec<_>>();
        let sort = MemberSearchSort::AddedAt;
        let got = adapter
            .query(DEFAULT_TENANT_ID, None, &[], sort, SortOrder::Asc, &offset)
            .await
            .unwrap();
        assert_eq!(ids(got), ascending);

        let first = adapter
            .query(
                DEFAULT_TENANT_ID,
                None,
                &[],
                sort,
                SortOrder::Desc,
                &PageParams::Cursor {
                    after: None,
                    limit: 2,
                },
            )
            .await
            .unwrap();
        let anchor = first.next_after.expect("还有下一页");
        assert!(anchor.sort_value.is_some(), "锚点带加入时间");
        let second = adapter
            .query(
                DEFAULT_TENANT_ID,
                None,
                &[],
                sort,
                SortOrder::Desc,
                &PageParams::Cursor {
                    after: Some(anchor),
                    limit: 2,
                },
            )
            .await
            .unwrap();
        assert!(second.next_after.is_none());
        let mut walked = ids(first);
        walked.extend(ids(second));
        let descending: Vec<Uuid> = ascending.into_iter().rev().collect();
        assert_eq!(walked, descending);
    }
}
