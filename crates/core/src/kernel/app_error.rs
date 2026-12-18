//! 核心错误类型。HTTP 映射(状态码 / 机器码 / 安全消息 / 落日志)见 `infra::http::error`。

use content::ContentError;
use idm::IdmError;

/// 应用统一错误类型(核心侧)。范式:
/// - 变体表达**业务语义**(不存在 / 校验失败 / 冲突 / 无权限 …),不含任何 HTTP 概念。
/// - 业务/仓储层返回它;handler 用 `?` 传播。变体 → HTTP 状态码 / 机器码 / 响应体的映射
///   归 HTTP 适配层(`infra::http::error`),核心不知道自己会被翻成 404 还是别的。
///
/// **统一错误契约(关键)**:任何携带底层原始错误的变体,原始细节只进**日志**
/// (`log_detail`),响应体只给刻意写的**安全消息**(`client_message`)。不管来源是
/// uuid 解析、sqlx、还是 io,都绝不会把原始措辞漏给客户端 —— 加新错误来源时只要走
/// 这套契约,就天然不泄露。加错误种类 = 加变体 + 在下面四个 match 各补一行。
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("resource not found")]
    NotFound,

    /// 业务校验失败(garde)。消息是为用户写的、安全的,可回传给客户端。
    #[error("invalid request: {0}")]
    Validation(String),

    /// 请求格式错误(路径参数类型不匹配、body 非法 JSON 等)→ 400。
    /// 内含的字符串是**原始提取错误**(库措辞),只进日志、不进响应体。
    #[error("malformed request")]
    BadRequest(String),

    /// 未认证 / 会话失效(没带 token、token 无效或过期、refresh 失效、账号已不在)→ 401。
    /// `client_message` 刻意通用。前端见此码走刷新 / 会话过期流程。
    #[error("authentication failed")]
    Unauthorized,

    /// 凭据错(登录密码错 / 用户不存在、改密旧密码错、注销密码确认错)→ 401,机器码 `invalid_credentials`。
    /// 与 `Unauthorized` 分开:会话本身还有效,前端**不能**当会话过期去刷新 / 跳登录页,而是把错误交给调用方。
    /// `client_message` 与 `Unauthorized` 一样通用,**绝不区分"用户不存在"与"密码错误"**(防账号枚举)。
    #[error("invalid credentials")]
    InvalidCredentials,

    /// 资源冲突(注册时 email 已占用)→ 409。消息写给用户、可回传(不含内部措辞)。
    #[error("conflict: {0}")]
    Conflict(String),

    /// 已认证但**无权限**(RBAC/scope gate 不通过)→ 403。与 401 区分:401=没认证/token 无效,
    /// 403=认证了但权限不够。文案刻意通用,不暴露"缺哪个权限"。
    #[error("forbidden")]
    Forbidden,

    /// 已认证但**没有当前租户**(平台上下文的 token 访问租户级接口 / 要租户级权限)→ 403,
    /// 机器码 `tenant_required`(前端据此显示「还没加入任何组织」/ 让用户先进入一个租户)。
    /// 缺租户绝不悄悄落到默认租户(spec §1「绝不能出现」)。
    #[error("tenant required")]
    TenantRequired,

    /// 按用户名找不到账号 → 404,机器码 `account_not_found`(租户管理员按完整用户名把已有账号加进租户,spec §4.5:
    /// 查不到就提示「账号不存在」;租户管理员借此能确认某用户名是否存在,这个代价是接受的)。
    #[error("account not found")]
    AccountNotFound,

    /// 请求体 / 上传的文件超过上限 → 413,机器码 `payload_too_large`。和 `BadRequest` 分开:请求本身格式没错,
    /// 调用方要做的是换个小一点的文件,前端据此给出「文件太大」而不是「请求有误」。
    #[error("payload too large")]
    PayloadTooLarge,

    /// 超出业务限额(如短信验证码:同一号码 60 秒一次、每天 10 次,同一 IP 每小时 30 次)→ 429,机器码 `rate_limited`
    /// (和路由层按 IP 的令牌桶限流同一个码)。稍后再试即可,不是请求本身有错。
    #[error("rate limited")]
    RateLimited,

    /// 依赖的内部服务这一刻不可用(连不上 / 超时 / 回了错误)→ 503,机器码 `unavailable`(和连接池满同一个码)。
    /// 稍后重试即可。原始细节由产生它的适配器自己记 WARN,响应体给通用措辞。
    /// 用于**失败即关**的场景:如 app 进程经 `IDM_INTERNAL_URL` 问隐藏账号失败 —— 绝不当成「没有」放行。
    #[error("dependency unavailable")]
    Unavailable,

    /// 兜底:任何 anyhow 错误(DB、IO、依赖)→ 500。原始 source chain 只进日志。
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// garde 校验失败 → `Validation`,让 service 能用 `?` 直接传播。
impl From<garde::Report> for AppError {
    fn from(report: garde::Report) -> Self {
        AppError::Validation(report.to_string())
    }
}

/// idm 库的领域错误 `IdmError` 接进 app 错误体系(领域语义对领域语义;HTTP 形状再由适配层决定)。
/// idm 是零 HTTP 的纯库,只暴露少数几个领域变体;校验(422)/坏请求(400)是 app 自己的边界产物
/// (garde / Json 提取器 → `AppError::Validation`/`BadRequest`),不经此映射。
impl From<IdmError> for AppError {
    fn from(error: IdmError) -> Self {
        match error {
            IdmError::NotFound => AppError::NotFound,
            IdmError::Unauthorized => AppError::Unauthorized,
            // 失败原因只供审计(handler 发事件时读),HTTP 仍统一 401、文案通用,防枚举不变;
            // 机器码与会话失效分开(invalid_credentials ≠ unauthorized)。
            IdmError::InvalidCredentials(_) => AppError::InvalidCredentials,
            IdmError::Conflict(message) => AppError::Conflict(message),
            // 已认证但不是目标租户的有效成员(切换租户)→ 403。
            IdmError::Forbidden => AppError::Forbidden,
            // 输入不合法(如手机号不是 E.164):消息是 idm 写给用户的 → 422 校验错误(同 garde)。
            IdmError::InvalidInput(message) => AppError::Validation(message),
            IdmError::Internal(source) => AppError::Internal(source),
            // IdmError 是 #[non_exhaustive]:已知变体都列在上面,通配只兜 idm 以后新加的变体 —— 先按内部错误
            // (500,细节只进日志)处理,升级 idm 时再给它定映射(指南「Don't omit patterns on non_exhaustive
            // enums when matching」)。
            other => AppError::Internal(anyhow::anyhow!("unmapped idm error: {other}")),
        }
    }
}

/// content 库的领域错误 `ContentError` 接进 app 错误体系(领域语义对领域语义;HTTP 形状再由适配层决定)。
/// content 是零 HTTP 的纯库,只暴露领域语义;映射对齐其文档分组(见 content::error):
/// not-found→404;not-ready / invalid-state / conflict→409(状态/冲突类);
/// invalid-status / storage / internal→500(invalid-status = DB 存了无法解析的状态串,是数据完整性
/// 故障而非客户端可修的校验错;原始值/source 含 key/backend/脏值,只进日志、绝不进响应体)。
/// 校验(422)/坏请求(400)是 app 边界产物(garde / 提取器 → Validation/BadRequest),不经此映射。
impl From<ContentError> for AppError {
    fn from(error: ContentError) -> Self {
        match error {
            ContentError::NotFound => AppError::NotFound,
            ContentError::NotReady(message)
            | ContentError::InvalidState(message)
            | ContentError::Conflict(message) => AppError::Conflict(message),
            // 调用方入参不合法(如 nil 租户作用域)→ 400。
            ContentError::InvalidInput(message) => AppError::BadRequest(message),
            // DB 边界解析失败(脏状态串):内部数据完整性故障 → 500,原始脏值只进日志不回传。
            ContentError::InvalidStatus(message) => AppError::Internal(anyhow::anyhow!(
                "content status 解析失败(DB 脏值): {message}"
            )),
            ContentError::Storage(source) | ContentError::Internal(source) => {
                AppError::Internal(source)
            }
            // ContentError 是 #[non_exhaustive]:已知变体都列在上面,通配只兜 content 以后新加的变体 —— 先按
            // 内部错误(500,细节只进日志)处理(指南「Don't omit patterns on non_exhaustive enums when matching」)。
            other => AppError::Internal(anyhow::anyhow!("unmapped content error: {other}")),
        }
    }
}
