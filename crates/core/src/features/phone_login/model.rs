//! 手机号登录的值类型:手机号 / 验证码的格式、验证码的校验方式、发放与校验的限额。

use std::time::Duration;

/// 验证码位数。
pub const CODE_LENGTH: usize = 6;

/// 手机号是否是 E.164:`+` 加 8~15 位数字(如 `+8613800000000`)。和 idm 落库前的校验同一口径;
/// idm 会先去掉首尾空白,这里不去 —— 边界上带空白的直接 422,进限流表、审计事件的号码就是 idm 落库的号码。
#[must_use]
pub fn is_e164_phone(phone: &str) -> bool {
    phone.strip_prefix('+').is_some_and(|digits| {
        (8..=15).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// 验证码是否是 [`CODE_LENGTH`] 位数字。
#[must_use]
pub fn is_verification_code(code: &str) -> bool {
    code.len() == CODE_LENGTH && code.bytes().all(|byte| byte.is_ascii_digit())
}

/// 怎么校验验证码。由短信通道决定(组合根按 `SMS_PROVIDER` 选):真通道只认发出去的那个码,
/// 开发通道不真发短信,只能任意码都放行。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeVerification {
    /// 只认发给这个号码、没过期、没用过、没错满次数的那个验证码。
    IssuedCodeOnly,
    /// 任意 6 位数字都算对(`SMS_PROVIDER=dev`:不发短信,开发 / 联调用)。拿到号码就能登录,**生产不能用**。
    AnySixDigits,
}

/// 发放 / 校验验证码的限额。默认值见 [`PhoneCodeLimits::default`]。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhoneCodeLimits {
    /// 验证码有效期。
    pub code_ttl: Duration,
    /// 一个验证码最多错几次,错满即作废(要重新发)。
    pub max_attempts: u32,
    /// 同一号码两次发送的最小间隔。
    pub resend_interval: Duration,
    /// 同一号码的发送次数按多长的滑动窗口算。
    pub per_phone_window: Duration,
    /// 同一号码在 [`Self::per_phone_window`] 里最多发几次。
    pub per_phone_sends: usize,
    /// 同一 IP 的发送次数按多长的滑动窗口算。
    pub per_ip_window: Duration,
    /// 同一 IP(IPv6 按 /64)在 [`Self::per_ip_window`] 里最多发几次。
    pub per_ip_sends: usize,
}

impl Default for PhoneCodeLimits {
    /// 5 分钟有效、最多错 5 次;同一号码 60 秒一次、24 小时最多 10 次;同一 IP 1 小时最多 30 次。
    fn default() -> Self {
        Self {
            code_ttl: Duration::from_secs(5 * 60),
            max_attempts: 5,
            resend_interval: Duration::from_secs(60),
            per_phone_window: Duration::from_secs(24 * 60 * 60),
            per_phone_sends: 10,
            per_ip_window: Duration::from_secs(60 * 60),
            per_ip_sends: 30,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e164_is_plus_and_8_to_15_digits() {
        assert!(is_e164_phone("+8613800000000"));
        assert!(is_e164_phone("+12345678"));
        assert!(is_e164_phone("+123456789012345"));
        for bad in [
            "8613800000000",
            "+1234567",
            "+1234567890123456",
            "+86 13800000000",
            " +8613800000000",
            "+86138000000a0",
            "",
            "+",
        ] {
            assert!(!is_e164_phone(bad), "{bad:?} 不该算 E.164");
        }
    }

    #[test]
    fn verification_code_is_six_ascii_digits() {
        assert!(is_verification_code("000000"));
        assert!(is_verification_code("123456"));
        for bad in ["12345", "1234567", "12345a", "１２３４５６", ""] {
            assert!(!is_verification_code(bad), "{bad:?} 不该算验证码");
        }
    }
}
