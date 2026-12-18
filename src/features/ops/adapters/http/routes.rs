//! ops 的 handler。都先 `require_scoped(OpsManage)`(系统所有者独占);用例的错误经 `AppError` 映射(见核心 `OpsError`)。

use axum::extract::State;
use axum::http::StatusCode;
use uuid::Uuid;

use super::dto::{
    CreateSiteBatchRequest, PanelCertificateResponse, PanelConnectionResponse,
    PanelSettingsResponse, PreviewSiteBatchRequest, ReadPanelCertificateRequest,
    SiteBatchListQuery, SiteBatchPreviewResponse, SiteBatchResponse, SiteBatchSummaryItem,
    UpdatePanelSettingsRequest,
};
use crate::app::app_state::AppState;
use crate::features::ops::{
    Actor, CloudflareToken, ListSiteBatchesInput, OpsError, PanelApiKey, PanelSettingsUseCase as _,
    SiteBatchUseCase as _, SubmitSiteBatchInput, UpdatePanelSettingsInput,
};
use crate::infra::authorization::TokenScope;
use crate::infra::http::audit::CurrentUser;
use crate::infra::http::error::{ApiError, ErrorBody};
use crate::infra::http::extract::{Json, Path, Query};
use crate::infra::http::pagination::Page;
use crate::kernel::app_error::AppError;
use crate::kernel::authorization::Permission;

fn require_ops_manage(
    state: &AppState,
    user: &CurrentUser,
    scope: &TokenScope,
) -> Result<(), ApiError> {
    state
        .policy
        .require_scoped(&user.0, &scope.0, Permission::OpsManage)?;
    Ok(())
}

fn actor(user: &CurrentUser) -> Actor {
    Actor {
        user_id: user.0.id,
        account: user.0.username.clone(),
    }
}

/// 读 1Panel 连接设置。密钥只给状态,不给内容。
#[utoipa::path(
    get,
    path = "/ops/panel-settings",
    tag = "ops",
    responses(
        (status = 200, description = "1Panel 连接设置", body = PanelSettingsResponse),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 ops:manage 权限(系统所有者独占)", body = ErrorBody),
    )
)]
pub async fn get_panel_settings(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
) -> Result<Json<PanelSettingsResponse>, ApiError> {
    require_ops_manage(&state, &user, &scope)?;
    let output = state
        .ops
        .panel_settings
        .get_settings()
        .await
        .map_err(AppError::from)?;
    Ok(Json(PanelSettingsResponse::from_output(
        output,
        state.ops.master_key_configured,
    )))
}

/// 保存 1Panel 连接设置(全量替换;`api_key` 留空 = 沿用存着的那把)。
#[utoipa::path(
    put,
    path = "/ops/panel-settings",
    tag = "ops",
    request_body = UpdatePanelSettingsRequest,
    responses(
        (status = 200, description = "保存后的设置", body = PanelSettingsResponse),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 ops:manage 权限(系统所有者独占)", body = ErrorBody),
        (status = 409, description = "服务端没配主密钥 OPS_SECRET_KEY,存不了面板密钥", body = ErrorBody),
        (status = 422, description = "面板地址 / 证书指纹 / 检测主机 / 反代地址不合法", body = ErrorBody),
    )
)]
pub async fn update_panel_settings(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Json(body): Json<UpdatePanelSettingsRequest>,
) -> Result<Json<PanelSettingsResponse>, ApiError> {
    require_ops_manage(&state, &user, &scope)?;
    let api_key = body
        .api_key
        .map(|key| key.trim().to_owned())
        .filter(|key| !key.is_empty())
        .map(PanelApiKey::new);
    let cloudflare_token = body
        .cloudflare_token
        .map(|token| token.trim().to_owned())
        .filter(|token| !token.is_empty())
        .map(CloudflareToken::new);
    let output = state
        .ops
        .panel_settings
        .update_settings(UpdatePanelSettingsInput {
            address: body.address,
            trusted_certificate: body.trusted_certificate,
            api_key,
            cloudflare_token,
            https_check_host: body.https_check_host,
            acme_account_email: body.acme_account_email,
            allowed_proxies: body.allowed_proxies,
            actor: actor(&user),
        })
        .await
        .map_err(AppError::from)?;
    Ok(Json(PanelSettingsResponse::from_output(
        output,
        state.ops.master_key_configured,
    )))
}

/// 用存着的设置真的连一次面板,顺带确认建站需要的条件(OpenResty、ACME 账户、网站分组)都在。
/// 连不上不算请求失败:200 + `connected: false` + 原因。
#[utoipa::path(
    post,
    path = "/ops/panel-settings/test",
    tag = "ops",
    responses(
        (status = 200, description = "连接结果", body = PanelConnectionResponse),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 ops:manage 权限(系统所有者独占)", body = ErrorBody),
        (status = 409, description = "还没填面板地址 / 密钥,或主密钥没配、存着的密钥解不开", body = ErrorBody),
    )
)]
pub async fn test_panel_connection(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
) -> Result<Json<PanelConnectionResponse>, ApiError> {
    require_ops_manage(&state, &user, &scope)?;
    match state.ops.panel_settings.test_connection().await {
        Ok(report) => Ok(Json(PanelConnectionResponse::connected(report))),
        // 连不上正是这个接口要回答的问题,不是请求失败。
        Err(OpsError::Panel(reason)) => Ok(Json(PanelConnectionResponse::unreachable(
            reason.to_string(),
        ))),
        Err(error) => Err(AppError::from(error).into()),
    }
}

/// 读出这个地址的面板此刻出示的证书(只握手,不发任何请求、不交出密钥),给人核对指纹后再决定信不信任。
#[utoipa::path(
    post,
    path = "/ops/panel-settings/certificate",
    tag = "ops",
    request_body = ReadPanelCertificateRequest,
    responses(
        (status = 200, description = "面板出示的证书", body = PanelCertificateResponse),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 ops:manage 权限(系统所有者独占)", body = ErrorBody),
        (status = 409, description = "连不上面板,或握手失败", body = ErrorBody),
        (status = 422, description = "地址不合法,或不是 https", body = ErrorBody),
    )
)]
pub async fn read_panel_certificate(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Json(body): Json<ReadPanelCertificateRequest>,
) -> Result<Json<PanelCertificateResponse>, ApiError> {
    require_ops_manage(&state, &user, &scope)?;
    let fingerprint = state
        .ops
        .panel_settings
        .read_certificate(&body.address)
        .await
        .map_err(AppError::from)?;
    Ok(Json(PanelCertificateResponse { fingerprint }))
}

/// 预览一批:逐个域名列出现状和要做的事(删除重建的要标红),什么都不改。
#[utoipa::path(
    post,
    path = "/ops/site-batches/preview",
    tag = "ops",
    request_body = PreviewSiteBatchRequest,
    responses(
        (status = 200, description = "这批会改什么", body = SiteBatchPreviewResponse),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 ops:manage 权限(系统所有者独占)", body = ErrorBody),
        (status = 409, description = "面板没配好、连不上,或面板缺建站条件", body = ErrorBody),
        (status = 422, description = "没有可用的域名、超过 100 个,或反代地址不在允许的清单里", body = ErrorBody),
    )
)]
pub async fn preview_site_batch(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Json(body): Json<PreviewSiteBatchRequest>,
) -> Result<Json<SiteBatchPreviewResponse>, ApiError> {
    require_ops_manage(&state, &user, &scope)?;
    let preview = state
        .ops
        .site_batches
        .preview(body.into())
        .await
        .map_err(AppError::from)?;
    Ok(Json(preview.into()))
}

/// 提交一批:收下就返回,实际在后台执行。同一时间只能跑一批;面板现状和预览时不一样就拒绝。
#[utoipa::path(
    post,
    path = "/ops/site-batches",
    tag = "ops",
    request_body = CreateSiteBatchRequest,
    responses(
        (status = 201, description = "已收下,后台执行中", body = SiteBatchResponse),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 ops:manage 权限(系统所有者独占)", body = ErrorBody),
        (status = 409, description = "预览过期、已有一批在跑,或面板没配好", body = ErrorBody),
        (status = 422, description = "没有可用的域名、超过 100 个,或反代地址不在允许的清单里", body = ErrorBody),
    )
)]
pub async fn create_site_batch(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Json(body): Json<CreateSiteBatchRequest>,
) -> Result<(StatusCode, Json<SiteBatchResponse>), ApiError> {
    require_ops_manage(&state, &user, &scope)?;
    let (batch, fingerprint) = body.into_parts();
    let created = state
        .ops
        .site_batches
        .submit(SubmitSiteBatchInput {
            batch,
            fingerprint,
            actor: actor(&user),
        })
        .await
        .map_err(AppError::from)?;
    Ok((StatusCode::CREATED, Json(created.into())))
}

/// 提交过的批次,新的在前。
#[utoipa::path(
    get,
    path = "/ops/site-batches",
    tag = "ops",
    params(SiteBatchListQuery),
    responses(
        (status = 200, description = "批次分页列表", body = Page<SiteBatchSummaryItem>),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 ops:manage 权限(系统所有者独占)", body = ErrorBody),
    )
)]
pub async fn list_site_batches(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Query(query): Query<SiteBatchListQuery>,
) -> Result<Json<Page<SiteBatchSummaryItem>>, ApiError> {
    require_ops_manage(&state, &user, &scope)?;
    let page = state
        .ops
        .site_batches
        .list(ListSiteBatchesInput {
            page: query.page,
            size: query.size,
        })
        .await
        .map_err(AppError::from)?;
    Ok(Json(Page::from_core(page, SiteBatchSummaryItem::from)))
}

/// 一批的进度与每个域名的结果。
#[utoipa::path(
    get,
    path = "/ops/site-batches/{id}",
    tag = "ops",
    params(("id" = Uuid, Path)),
    responses(
        (status = 200, description = "批次详情", body = SiteBatchResponse),
        (status = 401, description = "未认证", body = ErrorBody),
        (status = 403, description = "无 ops:manage 权限(系统所有者独占)", body = ErrorBody),
        (status = 404, description = "没有这一批", body = ErrorBody),
    )
)]
pub async fn get_site_batch(
    State(state): State<AppState>,
    user: CurrentUser,
    scope: TokenScope,
    Path(id): Path<Uuid>,
) -> Result<Json<SiteBatchResponse>, ApiError> {
    require_ops_manage(&state, &user, &scope)?;
    let batch = state
        .ops
        .site_batches
        .get(id)
        .await
        .map_err(AppError::from)?;
    Ok(Json(batch.into()))
}
