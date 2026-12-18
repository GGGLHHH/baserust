//! 薄用例层:列表查询透传 + stats 时间窗缺省/clamp + **排除隐藏账号**(系统所有者)的事件。
//! HTTP 适配只做鉴权 + 接线判 404(`AppState.auth_audit = None` = 未接审计后端)+ 线格式互转。

use std::iter;
use std::sync::Arc;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::auth_event_repo::AuthEventRepo;
use super::hidden_account_directory::HiddenAccountDirectory;
use super::model::{AuthEventExclusion, AuthEventQuery, AuthEventRow, AuthStats};
use crate::kernel::app_error::AppError;
use crate::kernel::pagination::{Page, PageParams};
use crate::kernel::time_range::{RequestedTimeRange, TimeRange};

/// 认证审计的查询用例(列表 / 某用户的历史 / 仪表盘统计)。`Clone` 廉价(只 clone `Arc`)。
///
/// 隐藏账号(`HIDDEN_PLATFORM_ROLES`,系统所有者)的事件不出现在任何结果里(列表、统计的每一个数字、实时流),
/// 对任何调用者都一样;按 id 查它的认证记录 → 404。口径见 [`AuthEventExclusion`]。
#[derive(Clone)]
pub struct AuthAuditService {
    repo: Arc<dyn AuthEventRepo>,
    hidden: Arc<dyn HiddenAccountDirectory>,
}

impl AuthAuditService {
    pub fn new(repo: Arc<dyn AuthEventRepo>, hidden: Arc<dyn HiddenAccountDirectory>) -> Self {
        Self { repo, hidden }
    }

    /// 现在要排除的隐藏账号事件(每次现查:所有者可能改过用户名 / 邮箱)。SSE 端点也用它逐帧过滤。
    ///
    /// # Errors
    ///
    /// 隐藏账号来源故障 → 原样上抛(不放行)。
    pub async fn exclusion(&self) -> Result<AuthEventExclusion, AppError> {
        let accounts = self.hidden.hidden_accounts().await?;
        let user_ids = accounts.iter().map(|account| account.user_id).collect();
        let identifiers = accounts
            .into_iter()
            .flat_map(|account| iter::once(account.username).chain(account.email));
        Ok(AuthEventExclusion::new(user_ids, identifiers))
    }

    /// 某用户的认证事件历史(`query.user_id` 被覆盖为该用户)。隐藏账号 → 404。
    pub async fn list_for_user(
        &self,
        user_id: Uuid,
        mut query: AuthEventQuery,
        page: PageParams,
    ) -> Result<Page<AuthEventRow>, AppError> {
        let exclusion = self.exclusion().await?;
        if exclusion.user_ids.contains(&user_id) {
            return Err(AppError::NotFound);
        }
        query.user_id = Some(user_id);
        query.exclude = exclusion;
        self.repo.list(&query, page).await
    }

    /// 全局认证审计流(不含隐藏账号的事件)。
    pub async fn list(
        &self,
        mut query: AuthEventQuery,
        page: PageParams,
    ) -> Result<Page<AuthEventRow>, AppError> {
        query.exclude = self.exclusion().await?;
        self.repo.list(&query, page).await
    }

    /// 仪表盘统计(每个数字都不含隐藏账号的事件)。缺省最近 24h;clamp 92d(防 generate_series 巨量小时桶,
    /// ≥ 90d 留存期不截真实数据);from >= to 退化成 1h 窗口而非报错。
    pub async fn stats(&self, requested: RequestedTimeRange) -> Result<AuthStats, AppError> {
        let now = OffsetDateTime::now_utc();
        let to = requested.to.unwrap_or(now);
        let from = requested.from.unwrap_or(now - Duration::hours(24));
        let from = from.max(to - Duration::days(92));
        let from = if from < to {
            from
        } else {
            to - Duration::hours(1)
        };
        let exclusion = self.exclusion().await?;
        self.repo.stats(TimeRange { from, to }, &exclusion).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::auth_audit::{
        AuthEventRepo, HiddenAccount, InMemoryAuthEventRepo, NewAuthEvent,
        StaticHiddenAccountDirectory,
    };
    use crate::kernel::time_range::RequestedTimeRange;

    fn event(sequence: i64, user_id: Option<Uuid>, identifier: Option<&str>) -> NewAuthEvent {
        let failed = user_id.is_none();
        NewAuthEvent {
            id: Uuid::now_v7(),
            event_type: if failed {
                "auth.login_failed"
            } else {
                "auth.login_succeeded"
            }
            .into(),
            occurred_at: OffsetDateTime::now_utc(),
            channel: "admin".into(),
            auth_method: "password".into(),
            user_id,
            identifier_attempted: identifier.map(str::to_owned),
            session_id: None,
            actor: identifier.map(str::to_owned),
            outcome: if failed { "failure" } else { "success" }.into(),
            failure_reason: failed.then(|| "bad_password".to_owned()),
            ip: Some("203.0.113.9".parse().unwrap()),
            forwarded_chain: None,
            user_agent: None,
            request_id: None,
            tenant_id: None,
            event_sequence: sequence,
        }
    }

    /// 所有者(id + 用户名 + 邮箱)的事件:成功登录(按 id)、别人拿它的用户名 / 邮箱(大小写不同)试密码失败
    /// (按尝试的账号名)—— 列表、统计都看不到;别人的事件照常。按所有者 id 查认证记录 → 404。
    #[tokio::test]
    async fn hidden_account_events_never_show_up() {
        let owner = Uuid::now_v7();
        let other = Uuid::now_v7();
        let repo = Arc::new(InMemoryAuthEventRepo::new());
        for row in [
            event(1, Some(owner), Some("owner")),
            event(2, None, Some("OWNER")),
            event(3, None, Some("Boss@Example.com")),
            event(4, Some(other), Some("alice")),
            event(5, None, Some("alice")),
        ] {
            repo.insert(&row).await.unwrap();
        }
        let service = AuthAuditService::new(
            repo,
            Arc::new(StaticHiddenAccountDirectory::new(vec![HiddenAccount {
                user_id: owner,
                username: "owner".into(),
                email: Some("boss@example.com".into()),
            }])),
        );
        let page = PageParams::Offset {
            page: 1,
            size: 50,
            with_total: true,
        };
        let listed = service
            .list(AuthEventQuery::default(), page.clone())
            .await
            .unwrap();
        assert_eq!(listed.items.len(), 2);
        assert!(listed.items.iter().all(|row| row.user_id != Some(owner)
            && row.identifier_attempted.as_deref() == Some("alice")));
        // 搜「owner」也搜不出来
        let searched = service
            .list(
                AuthEventQuery {
                    query: Some("owner".into()),
                    ..Default::default()
                },
                page.clone(),
            )
            .await
            .unwrap();
        assert!(searched.items.is_empty());

        assert!(matches!(
            service
                .list_for_user(owner, AuthEventQuery::default(), page.clone())
                .await,
            Err(AppError::NotFound)
        ));
        let others = service
            .list_for_user(other, AuthEventQuery::default(), page)
            .await
            .unwrap();
        assert_eq!(others.items.len(), 1);

        let stats = service
            .stats(RequestedTimeRange {
                from: None,
                to: None,
            })
            .await
            .unwrap();
        assert_eq!(stats.kpi.total_events, 2, "统计也不含所有者的事件");
        assert_eq!(stats.kpi.failed_count, 1);
        let bucket_total: i64 = stats
            .activity
            .iter()
            .map(|bucket| bucket.success + bucket.failure)
            .sum();
        assert_eq!(bucket_total, 2);
        let type_total: i64 = stats.types.iter().map(|entry| entry.count).sum();
        assert_eq!(type_total, 2);
        let reason_total: i64 = stats.reasons.iter().map(|entry| entry.count).sum();
        assert_eq!(reason_total, 1);
        assert_eq!(stats.top_ips.len(), 1);
        assert_eq!(stats.top_ips[0].total, 2);
    }
}
