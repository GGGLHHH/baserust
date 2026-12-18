//! 认证审计的 **HTTP 适配器**(admin 组,归 idm 进程)。线格式 ↔ 领域互转见 `dto`。镜像 `features::users` 的 `list_users` handler
//! 的守卫 + 分页范式:`require_scoped(AuditRead)` + `PageQuery` + 过滤 DTO。
//! `AppState.auth_audit` 为 `None`(非 needs_idm 进程 / 无 search pool)时 → 404。
//!
//! **隐藏账号**(系统所有者)的事件不出现在任何一个端点里(列表、统计、实时流),对任何调用者都一样;
//! 按它的 id 查认证记录 → 404。排除口径在核心 `AuthEventExclusion`(按 user_id + 尝试的账号名)。

use std::convert::Infallible;
use std::time::Duration;

use tokio::time::Instant;

use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::{Stream, stream};
use tokio::sync::broadcast::error::RecvError;
use uuid::Uuid;

use super::dto::{AuthEventFilter, AuthEventRow, AuthStats, StatsQuery};
use crate::app::app_state::AppState;
use crate::features::auth_audit::{
    AuthAuditService, AuthEventExclusion, AuthEventRow as CoreAuthEventRow,
};
use crate::infra::authorization::TokenScope;
use crate::infra::http::audit::CurrentUser;
use crate::infra::http::error::{ApiError, ErrorBody};
use crate::infra::http::extract::{Json, Path, Query};
use crate::infra::http::pagination::{Page, PageQuery};
use crate::infra::telemetry::SseConnectionGuard;
use crate::kernel::app_error::AppError;
use crate::kernel::authorization::Permission;
use crate::kernel::time_range::RequestedTimeRange;

/// 某用户的认证事件历史(后台用户详情页 / 排障用)。
#[utoipa::path(
    get,
    path = "/users/{id}/auth-events",
    tag = "users",
    params(("id" = Uuid, Path), PageQuery, AuthEventFilter),
    responses(
        (status = 200, description = "该用户的认证事件分页列表", body = Page<AuthEventRow>),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 audit:read 权限(超管与系统所有者)", body = ErrorBody),
        (status = 404, description = "审计后端未接线(无 search 投影库)/ 目标是隐藏账号(系统所有者)", body = ErrorBody),
        (status = 422, description = "page 与 cursor 互斥", body = ErrorBody),
    )
)]
pub async fn list_user_auth_events(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Path(id): Path<Uuid>,
    Query(page): Query<PageQuery>,
    Query(filter): Query<AuthEventFilter>,
) -> Result<Json<Page<AuthEventRow>>, ApiError> {
    state
        .policy
        .require_scoped(&user.0, &scope.0, Permission::AuditRead)?;
    let service = state.auth_audit.as_ref().ok_or(AppError::NotFound)?;
    let page = service
        .list_for_user(id, filter.into(), page.resolve()?)
        .await?;
    Ok(Json(Page::from(page)))
}

/// 全局认证审计流(后台安全排障用)。
#[utoipa::path(
    get,
    path = "/auth-events",
    tag = "users",
    params(PageQuery, AuthEventFilter),
    responses(
        (status = 200, description = "认证事件分页列表", body = Page<AuthEventRow>),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 audit:read 权限(超管与系统所有者)", body = ErrorBody),
        (status = 404, description = "审计后端未接线(无 search 投影库)", body = ErrorBody),
        (status = 422, description = "page 与 cursor 互斥", body = ErrorBody),
    )
)]
pub async fn list_auth_events(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Query(page): Query<PageQuery>,
    Query(filter): Query<AuthEventFilter>,
) -> Result<Json<Page<AuthEventRow>>, ApiError> {
    state
        .policy
        .require_scoped(&user.0, &scope.0, Permission::AuditRead)?;
    let service = state.auth_audit.as_ref().ok_or(AppError::NotFound)?;
    let page = service.list(filter.into(), page.resolve()?).await?;
    Ok(Json(Page::from(page)))
}

/// 认证审计仪表盘(时间序列 + 各维度 group-by 计数 + KPI)。默认区间最近 24h。
#[utoipa::path(
    get,
    path = "/auth-events/stats",
    tag = "users",
    params(StatsQuery),
    responses(
        (status = 200, description = "认证审计统计(时间序列、各维度分组计数、KPI)", body = AuthStats),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 audit:read 权限(超管与系统所有者)", body = ErrorBody),
        (status = 404, description = "审计后端未接线(无 search 投影库)", body = ErrorBody),
    )
)]
pub async fn stats_auth_events(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Query(range): Query<StatsQuery>,
) -> Result<Json<AuthStats>, ApiError> {
    state
        .policy
        .require_scoped(&user.0, &scope.0, Permission::AuditRead)?;
    let service = state.auth_audit.as_ref().ok_or(AppError::NotFound)?;
    let requested = RequestedTimeRange {
        from: range.from,
        to: range.to,
    };
    Ok(Json(service.stats(requested).await?.into()))
}

/// 认证事件实时推送(SSE)。projector 落库成功后立即推送;镜像 `widget` 的 `widget_events` handler
/// 的鉴权/心跳范式。best-effort 无回放:断线期间的事件丢失,EventSource 自动重连拿新订阅。
/// ponytail:总线是单 idm 实例内广播,见 `AuthEventBus` 头注(多实例扇出需换 JetStream 直连)。
#[utoipa::path(
    get,
    path = "/auth-events/stream",
    tag = "users",
    responses(
        (status = 200, description = "SSE 事件流;event = auth_event,data = AuthEventRow JSON", content_type = "text/event-stream", body = AuthEventRow),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 audit:read 权限(超管与系统所有者)", body = ErrorBody),
        (status = 404, description = "审计后端未接线(无 search 投影库)", body = ErrorBody),
    )
)]
pub async fn stream_auth_events(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    state
        .policy
        .require_scoped(&user.0, &scope.0, Permission::AuditRead)?;
    let bus = state.auth_events_bus.as_ref().ok_or(AppError::NotFound)?;
    // 隐藏账号的事件逐帧跳过:先订阅再取排除名单(取名单期间发布的帧也收得到、也照样过滤);
    // 取不到名单 → 报错,不开流(不放行)。名单每 EXCLUSION_REFRESH 重取一次(所有者可能改了用户名 / 邮箱)。
    let receiver = bus.subscribe();
    let service = state.auth_audit.clone().ok_or(AppError::NotFound)?;
    let exclusion = service.exclusion().await?;
    let guard = SseConnectionGuard::new("auth_events");
    let filter = HiddenEventFilter {
        service,
        exclusion,
        fetched_at: Instant::now(),
    };
    let events = stream::unfold(
        (receiver, guard, filter),
        |(mut receiver, guard, mut filter)| async move {
            loop {
                match receiver.recv().await {
                    Ok(row) => {
                        if filter.hides(&row).await {
                            continue;
                        }
                        let frame = Event::default()
                            .event("auth_event")
                            .json_data(AuthEventRow::from(row))
                            .ok()?;
                        return Some((Ok::<_, Infallible>(frame), (receiver, guard, filter)));
                    }
                    // 慢消费者掉队:跳过丢失的继续收,不断流(同 widget 事件总线契约)。
                    Err(RecvError::Lagged(_)) => continue,
                    // 总线关(进程关闭中):流结束,浏览器 EventSource 自动重连。
                    Err(RecvError::Closed) => return None,
                }
            }
        },
    );
    Ok(Sse::new(events).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

/// SSE 逐帧过滤隐藏账号事件时,排除名单多久重取一次。
const EXCLUSION_REFRESH: Duration = Duration::from_secs(60);

/// 一条 SSE 连接上的隐藏账号过滤器:持一份排除名单,过期了在下一帧前重取。
struct HiddenEventFilter {
    service: AuthAuditService,
    exclusion: AuthEventExclusion,
    fetched_at: Instant,
}

impl HiddenEventFilter {
    /// 这一帧要不要跳过。名单过期就先重取;重取失败记 WARN、沿用旧名单(旧名单仍按 id 排除所有者,不会放行它的事件)。
    async fn hides(&mut self, row: &CoreAuthEventRow) -> bool {
        if self.fetched_at.elapsed() >= EXCLUSION_REFRESH {
            match self.service.exclusion().await {
                Ok(exclusion) => {
                    self.exclusion = exclusion;
                    self.fetched_at = Instant::now();
                }
                Err(error) => {
                    tracing::warn!(error = %error, "认证事件流:重取隐藏账号名单失败,沿用旧名单");
                }
            }
        }
        self.exclusion.hides_row(row)
    }
}
