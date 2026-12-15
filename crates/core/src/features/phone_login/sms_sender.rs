//! 短信通道端口。

use async_trait::async_trait;

use crate::kernel::app_error::AppError;

/// 短信通道:把验证码发到手机上。实现在组合根按 `SMS_PROVIDER` 选(现在只有开发用的
/// [`DevSmsSender`](super::DevSmsSender));接真通道 = 加一个实现 + `SmsProvider` 加一个取值。
#[async_trait]
pub trait SmsSender: Send + Sync {
    /// 把验证码 `code` 发给 `phone`(E.164,已校验过格式)。
    ///
    /// # Errors
    ///
    /// 通道不可用 / 被拒 → `AppError::Internal`(原因只进日志,不进响应体)。
    async fn send_code(&self, phone: &str, code: &str) -> Result<(), AppError>;
}
