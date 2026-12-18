use super::{PanelError, ProxyTargetError};
use crate::kernel::app_error::AppError;

/// 运维用例的错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpsError {
    #[error("invalid panel address: {0}")]
    InvalidPanelAddress(ProxyTargetError),
    #[error("invalid certificate fingerprint")]
    InvalidCertificateFingerprint,
    /// 明文地址没有证书可读。
    #[error("the panel address does not use https")]
    AddressNotHttps,
    #[error("invalid https check host")]
    InvalidCheckHost,
    #[error("invalid proxy target {raw}: {reason}")]
    InvalidProxy {
        raw: String,
        reason: ProxyTargetError,
    },
    #[error("no valid domain")]
    NoValidDomain,
    #[error("too many domains")]
    TooManyDomains,
    #[error("proxy target is not in the allowed list")]
    ProxyNotAllowed,
    /// 面板地址或密钥还没填。
    #[error("panel connection is not configured")]
    NotConfigured,
    /// 服务端没配加密用的主密钥,密钥存不了也读不了。
    #[error("the master key is not configured")]
    MasterKeyMissing,
    /// 存着的密钥解不开:主密钥换过了,要重新填一次。
    #[error("the stored panel key cannot be decrypted")]
    KeyUnreadable,
    #[error("the panel changed after the preview")]
    PreviewOutdated,
    #[error("another batch is running")]
    BatchRunning,
    #[error("batch not found")]
    BatchNotFound,
    /// 这批要走 Cloudflare,但还没存 Token。
    #[error("the cloudflare token is not configured")]
    CloudflareNotConfigured,
    #[error("cloudflare: {0}")]
    Cloudflare(String),
    #[error("panel error: {0}")]
    Panel(#[from] PanelError),
    #[error("unavailable: {0}")]
    Unavailable(String),
}

/// 接进基座的错误体系。这是系统所有者一个人用的运维页,原因直接写给他看(中文,和面板、执行结果的说明一致):
/// 输入不对 → 422;面板 / 配置的状况不允许 → 409(文案说清楚去哪处理);找不到批次 → 404;存储出错 → 500(细节只进日志)。
impl From<OpsError> for AppError {
    fn from(error: OpsError) -> Self {
        match error {
            OpsError::InvalidPanelAddress(reason) => {
                AppError::Validation(format!("面板地址不对:{reason}"))
            }
            OpsError::InvalidCertificateFingerprint => {
                AppError::Validation("证书指纹必须是 64 位十六进制".to_owned())
            }
            OpsError::AddressNotHttps => {
                AppError::Validation("面板地址不是 https,没有证书可读".to_owned())
            }
            OpsError::InvalidCheckHost => AppError::Validation(
                "HTTPS 检测主机只填主机名或 IP,不带协议、端口和路径".to_owned(),
            ),
            OpsError::InvalidProxy { raw, reason } => {
                AppError::Validation(format!("反代地址 {raw} 不对:{reason}"))
            }
            OpsError::NoValidDomain => AppError::Validation("没有可用的域名".to_owned()),
            OpsError::TooManyDomains => {
                AppError::Validation("一批最多 100 个域名,请分批提交".to_owned())
            }
            OpsError::ProxyNotAllowed => {
                AppError::Validation("反代地址不在允许的清单里,请先到「面板设置」添加".to_owned())
            }
            OpsError::NotConfigured => AppError::Conflict(
                "还没有填写面板地址和 API 密钥,请先到「面板设置」填写".to_owned(),
            ),
            OpsError::MasterKeyMissing => AppError::Conflict(
                "服务端没有配置主密钥 OPS_SECRET_KEY,面板密钥存不了也读不了".to_owned(),
            ),
            OpsError::KeyUnreadable => AppError::Conflict(
                "存着的面板密钥解不开(主密钥换过了),请到「面板设置」重新填写".to_owned(),
            ),
            OpsError::PreviewOutdated => {
                AppError::Conflict("预览之后面板上的情况变了,请重新预览".to_owned())
            }
            OpsError::BatchRunning => {
                AppError::Conflict("已经有一批在执行,请等它结束再提交".to_owned())
            }
            OpsError::BatchNotFound => AppError::NotFound,
            OpsError::CloudflareNotConfigured => AppError::Conflict(
                "还没有填 Cloudflare API Token,请先到「面板设置」填写".to_owned(),
            ),
            OpsError::Cloudflare(reason) => AppError::Conflict(format!("Cloudflare:{reason}")),
            OpsError::Panel(reason) => AppError::Conflict(format!("面板:{reason}")),
            OpsError::Unavailable(detail) => {
                AppError::Internal(anyhow::anyhow!("ops unavailable: {detail}"))
            }
        }
    }
}
