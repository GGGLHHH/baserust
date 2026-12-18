//! 手机号 + 短信验证码登录的端点(public:发码 / 登录;frontend:给手机号注册的账号设第一份密码)。
//!
//! 验证码的发放 / 校验 / 限流在 `phone_login::PhoneCodeService`(idm 进程);验证码对了才调 idm 的
//! `login_with_verified_phone` / `register_with_verified_phone` —— idm 不验所有权,所有权只由这里的验证码证明。
//! cookie、审计事件同 `routes` 里的密码登录 / 注册。

use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::cookie::CookieJar;
use garde::Validate;
use idm::IdmError;
use uuid::Uuid;

use super::auth_surface::AuthSurface;
use super::dto::{
    PhoneLoginRequest, PhoneLoginResponse, SendPhoneCodeRequest, SetInitialPasswordRequest,
};
use super::routes::set_auth_cookies;
use crate::app::app_state::AppState;
use crate::features::auth::adapters::emit::{
    FailureEventData, SuccessEventData, emit_auth_event, failure_data, success_data,
};
use crate::features::auth_audit::{AuthChannel, AuthEventType, FailureReason};
use crate::infra::client_context::ClientContext;
use crate::infra::http::audit::{Audit, CurrentUser};
use crate::infra::http::error::{ApiError, ErrorBody};
use crate::infra::http::extract::Json;
use crate::kernel::app_error::AppError;

#[utoipa::path(
    post, path = "/auth/phone/code", tag = "auth",
    request_body = SendPhoneCodeRequest,
    responses(
        (status = 204, description = "验证码已发出(5 分钟有效,新发的顶掉旧的)。`SMS_PROVIDER=dev` 时不发短信,验证码只写进服务日志,任意 6 位数字都能登录"),
        (status = 422, description = "手机号不是 E.164", body = ErrorBody),
        (status = 429, description = "发送太频繁(`rate_limited`):同一号码 60 秒一次、24 小时最多 10 次;同一 IP 每小时最多 30 次", body = ErrorBody),
        (status = 503, description = "验证码存储(Redis)暂时不可用(`unavailable`),稍后重试", body = ErrorBody),
    )
)]
pub async fn send_phone_code(
    State(state): State<AppState>,
    ctx: ClientContext,
    Json(request): Json<SendPhoneCodeRequest>,
) -> Result<StatusCode, ApiError> {
    request.validate()?;
    state.phone_codes.send_code(&request.phone, ctx.ip).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post, path = "/auth/phone/login", tag = "auth",
    request_body = PhoneLoginRequest,
    responses(
        (status = 200, description = "登录成功,token 写入 httponly cookie。号码没有账号时自动注册(`created = true`,用户名自动生成、没有密码),同样 200", body = PhoneLoginResponse),
        (status = 401, description = "验证码不对 / 过期 / 没发过 / 错满 5 次(`invalid_credentials`,不细分)", body = ErrorBody),
        (status = 422, description = "校验失败(手机号不是 E.164、验证码不是 6 位数字)", body = ErrorBody),
        (status = 503, description = "验证码存储(Redis)暂时不可用(`unavailable`),稍后重试", body = ErrorBody),
    )
)]
pub async fn phone_login(
    State(state): State<AppState>,
    ctx: ClientContext,
    jar: CookieJar,
    Audit(audit): Audit,
    Json(request): Json<PhoneLoginRequest>,
) -> Result<(CookieJar, Json<PhoneLoginResponse>), ApiError> {
    request.validate()?;
    match state
        .phone_codes
        .verify_code(&request.phone, &request.code)
        .await
    {
        Ok(()) => {}
        Err(AppError::InvalidCredentials) => {
            emit_auth_event(
                state.idm_outbox.as_deref(),
                AuthEventType::LoginFailed,
                Uuid::nil(),
                failure_data(
                    &ctx,
                    FailureEventData {
                        channel: AuthChannel::Public,
                        user_id: None,
                        identifier: Some(&request.phone),
                        reason: FailureReason::BadCode,
                        tenant_id: None,
                    },
                ),
            )
            .await;
            return Err(AppError::InvalidCredentials.into());
        }
        Err(error) => return Err(error.into()),
    }
    let (outcome, created) = match state.auth.login_with_verified_phone(&request.phone).await {
        Ok(outcome) => (outcome, false),
        Err(IdmError::NotFound) => match state
            .auth
            .register_with_verified_phone(&request.phone, audit.audit_id().as_deref())
            .await
        {
            Ok(outcome) => (outcome, true),
            // 并发:同一号码的另一个请求刚注册完 → 账号已在,照常登录。
            Err(IdmError::Conflict(_)) => (
                state.auth.login_with_verified_phone(&request.phone).await?,
                false,
            ),
            Err(error) => return Err(error.into()),
        },
        Err(error) => return Err(error.into()),
    };
    let event_type = if created {
        AuthEventType::Registered
    } else {
        AuthEventType::LoginSucceeded
    };
    emit_auth_event(
        state.idm_outbox.as_deref(),
        event_type,
        outcome.user.id,
        success_data(
            &ctx,
            SuccessEventData {
                channel: AuthChannel::Public,
                user_id: outcome.user.id,
                session_id: Some(outcome.session_id),
                actor: Some(&outcome.user.username),
                tenant_id: outcome.tenant_id,
            },
        ),
    )
    .await;
    let jar = set_auth_cookies(jar, AuthSurface::Frontend, &outcome, state.cookie_secure);
    Ok((
        jar,
        Json(PhoneLoginResponse {
            user: outcome.user.into(),
            created,
        }),
    ))
}

#[utoipa::path(
    post, path = "/auth/me/password/initial", tag = "me",
    request_body = SetInitialPasswordRequest,
    responses(
        (status = 204, description = "已设置(之后也能用用户名 + 密码登录);现有会话不受影响"),
        (status = 401, description = "未认证 / 账号已不在", body = ErrorBody),
        (status = 409, description = "账号已经有密码(改密走 `POST /auth/me/password`)", body = ErrorBody),
        (status = 422, description = "校验失败", body = ErrorBody),
    )
)]
pub async fn set_initial_password(
    State(state): State<AppState>,
    ctx: ClientContext,
    user: CurrentUser,
    Json(request): Json<SetInitialPasswordRequest>,
) -> Result<StatusCode, ApiError> {
    request.validate()?;
    match state
        .auth
        .set_initial_password(user.0.id, request.password)
        .await
    {
        Ok(()) => {}
        // 账号已删(token 还没过期):同改密,按会话失效处理。
        Err(IdmError::NotFound) => return Err(AppError::Unauthorized.into()),
        Err(error) => return Err(error.into()),
    }
    // 审计:第一次设密码也记 password_changed(从「没有密码」变成有)。
    emit_auth_event(
        state.idm_outbox.as_deref(),
        AuthEventType::PasswordChanged,
        user.0.id,
        success_data(
            &ctx,
            SuccessEventData {
                channel: AuthChannel::Public,
                user_id: user.0.id,
                session_id: None,
                actor: Some(&user.0.username),
                tenant_id: user.0.tenant_id,
            },
        ),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
