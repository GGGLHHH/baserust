//! 开发用短信通道(`SMS_PROVIDER=dev`)。

use async_trait::async_trait;

use super::sms_sender::SmsSender;
use crate::kernel::app_error::AppError;

/// 不发短信,只打一条 info 日志:验证码原样写(方便联调),手机号打码(只留开头 3 个字符和末 4 位)。
/// 配这个通道时验证码按 [`CodeVerification::AnySixDigits`](super::CodeVerification::AnySixDigits) 校验。
#[derive(Clone, Copy, Debug, Default)]
pub struct DevSmsSender;

#[async_trait]
impl SmsSender for DevSmsSender {
    async fn send_code(&self, phone: &str, code: &str) -> Result<(), AppError> {
        tracing::info!(
            phone = %masked_phone(phone),
            code,
            "SMS_PROVIDER=dev:没有真发短信(dev 下任意 6 位数字验证码都能通过)"
        );
        Ok(())
    }
}

/// 号码打码:留开头 3 个字符(`+` 和国家码的开头)和末 4 位,中间换成 `*`;太短的整个打码。
fn masked_phone(phone: &str) -> String {
    const HEAD: usize = 3;
    const TAIL: usize = 4;
    let characters: Vec<char> = phone.chars().collect();
    if characters.len() <= HEAD + TAIL {
        return "*".repeat(characters.len());
    }
    let head: String = characters[..HEAD].iter().collect();
    let tail: String = characters[characters.len() - TAIL..].iter().collect();
    let hidden = "*".repeat(characters.len() - HEAD - TAIL);
    format!("{head}{hidden}{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_the_middle_of_the_number() {
        assert_eq!(masked_phone("+8613800001234"), "+86*******1234");
        assert_eq!(masked_phone("+1234567"), "+12*4567");
        assert_eq!(masked_phone("+123456"), "*******");
    }

    #[tokio::test]
    async fn never_fails() {
        assert!(
            DevSmsSender
                .send_code("+8613800001234", "123456")
                .await
                .is_ok()
        );
    }
}
