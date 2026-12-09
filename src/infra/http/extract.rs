//! 自定义提取器:把 axum 默认的边界拒绝(纯文本 400)统一成 AppError 的 {code, error} 契约。
//! 业务 handler 用 `crate::infra::http::extract::{Path, Json, Query}` 替代 axum 同名提取器即可。
//!
//! 加新提取需求时照此包一层:调 axum 原提取器,失败分支映射进 AppError。

use axum::Json as AxumJson;
use axum::extract::multipart::{Field, MultipartError};
use axum::extract::{
    DefaultBodyLimit, FromRequest, FromRequestParts, Multipart as AxumMultipart, Path as AxumPath,
    Request,
};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
// serde_html_form 基座:支持重复 key 解进 Vec(如 `?role=a&role=b`),serde_urlencoded 不能。
// 标量解析与 serde_urlencoded 等价,现有 Query<...> 调用点无感。
use axum_extra::extract::Query as AxumQuery;
use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::infra::http::error::ApiError;
use crate::kernel::app_error::AppError;

/// 路径参数提取器。失败(类型不匹配,如 `123` 不是 UUID)→ `AppError::BadRequest`(400 + 统一 JSON)。
pub struct Path<T>(pub T);

impl<T, S> FromRequestParts<S> for Path<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match AxumPath::<T>::from_request_parts(parts, state).await {
            Ok(AxumPath(value)) => Ok(Self(value)),
            Err(rejection) => Err(AppError::BadRequest(rejection.to_string()).into()),
        }
    }
}

/// 查询参数提取器。失败(类型不匹配 / 反序列化失败)→ `AppError::BadRequest`。
pub struct Query<T>(pub T);

impl<T, S> FromRequestParts<S> for Query<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match AxumQuery::<T>::from_request_parts(parts, state).await {
            Ok(AxumQuery(value)) => Ok(Self(value)),
            Err(rejection) => Err(AppError::BadRequest(rejection.to_string()).into()),
        }
    }
}

/// JSON body 提取器。失败(body 不是合法 JSON / content-type 不对)→ `AppError::BadRequest`。
pub struct Json<T>(pub T);

impl<T, S> FromRequest<S> for Json<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match AxumJson::<T>::from_request(request, state).await {
            Ok(AxumJson(value)) => Ok(Self(value)),
            Err(rejection) => Err(AppError::BadRequest(rejection.to_string()).into()),
        }
    }
}

/// 上传的**单个文件**最大字节数(头像自助 / 后台代传、`contents/upload` 共用,对外契约)。超过 → 413
/// `payload_too_large`。更大的文件走两步上传(`contents/upload-url` 签直传凭证,字节不过 app)。
pub const MAX_UPLOAD_FILE_BYTES: usize = 10 * 1024 * 1024;

/// 上传路由肯读的**请求体**硬上限(经 [`upload_body_limit`] 挂到路由上)。比文件上限多 2 MiB:
/// - multipart 的分隔、part 头和其它表单字段要占一点;
/// - **故意留宽**:文件超过 [`MAX_UPLOAD_FILE_BYTES`] 但整个请求没超过这里时,服务端把请求体读完再回 413。读到一半
///   就回的话,连接会在对方还在发的时候被关掉,客户端拿到的是连接中断、前面的反向代理可能回 502,而不是 413。
///
/// 反向代理的请求体上限(nginx 的 `client_max_body_size`)不要大于它:放得过代理、却超过这里的请求会走上面说的
/// 「读到一半就回」那条路。
pub const MAX_UPLOAD_BODY_BYTES: usize = MAX_UPLOAD_FILE_BYTES + 2 * 1024 * 1024;

/// 上传路由的请求体上限层:`.routes(routes!(handler).layer(upload_body_limit()))`。
/// 不挂它的路由仍是 axum 默认的 2 MB(JSON 接口用不到更大的)。
pub fn upload_body_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES)
}

/// multipart 的读取错误:请求体超过路由的上限 → 413;其余(表单格式坏了、连接断了)→ 400,原始措辞只进日志。
fn multipart_error(error: MultipartError) -> AppError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AppError::PayloadTooLarge
    } else {
        AppError::BadRequest(error.to_string())
    }
}

/// multipart 表单提取器。边界/Content-Type 拒绝(如 InvalidBoundary)→ `AppError::BadRequest`
/// (400 + 统一 JSON),不再漏 axum 的纯文本响应。逐个取字段用本模块的 [`next_field`] / [`read_upload`] /
/// [`read_text`] / [`skip_field`]:它们把「超过上限」映射成 413,别直接调 axum 的同名方法再手写 `map_err`。
pub struct Multipart(pub AxumMultipart);

impl<S> FromRequest<S> for Multipart
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match AxumMultipart::from_request(request, state).await {
            Ok(multipart) => Ok(Self(multipart)),
            Err(rejection) => Err(AppError::BadRequest(rejection.to_string()).into()),
        }
    }
}

/// multipart 里第一个 `file` 部分(文件名 / MIME / 字节)。
pub struct FilePart {
    pub file_name: Option<String>,
    pub mime_type: Option<String>,
    pub data: Bytes,
}

/// 取 multipart 的下一个部分;没有了 → `Ok(None)`。
pub async fn next_field(multipart: &mut AxumMultipart) -> Result<Option<Field<'_>>, AppError> {
    multipart.next_field().await.map_err(multipart_error)
}

/// 把一个文件部分读成字节。超过 [`MAX_UPLOAD_FILE_BYTES`] → 413(正好等于上限的文件放行)。
pub async fn read_upload(field: Field<'_>) -> Result<Bytes, AppError> {
    let data = field.bytes().await.map_err(multipart_error)?;
    if data.len() > MAX_UPLOAD_FILE_BYTES {
        return Err(AppError::PayloadTooLarge);
    }
    Ok(data)
}

/// 把一个标量部分读成 String。
pub async fn read_text(field: Field<'_>) -> Result<String, AppError> {
    field.text().await.map_err(multipart_error)
}

/// 读掉一个不关心的部分(未知字段、重复的 `file`),好让流推进到下一个部分。
pub async fn skip_field(field: Field<'_>) -> Result<(), AppError> {
    field.bytes().await.map(drop).map_err(multipart_error)
}

/// 读出 multipart 中名为 `file` 的部分,排空其余部分(推进流)。
/// 无 `file` 部分 → `Ok(None)`(调用方按自己的语义回 422);文件超过上限 → 413;读取失败 → 400。
/// 单文件表单(如头像上传)直接用;多字段表单(如 contents/upload)仍手写循环。
pub async fn file_part(multipart: &mut AxumMultipart) -> Result<Option<FilePart>, ApiError> {
    let mut out = None;
    while let Some(field) = next_field(multipart).await? {
        if field.name() == Some("file") && out.is_none() {
            let file_name = field.file_name().map(str::to_owned);
            let mime_type = field.content_type().map(str::to_owned);
            let data = read_upload(field).await?;
            out = Some(FilePart {
                file_name,
                mime_type,
                data,
            });
        } else {
            skip_field(field).await?;
        }
    }
    Ok(out)
}

/// 同名 `Json` 既是提取器(上面 FromRequest),也是响应体:委托 axum::Json 序列化。
/// 这样 handler 的参数和返回值都能统一用 `crate::infra::http::extract::Json`。
impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        AxumJson(self.0).into_response()
    }
}
