//! 短信验证码的发放(限流)与校验(有效期 / 错误次数)。状态在 [`PhoneCodeStore`] 里:配了 Redis 时多个 idm 实例共用,
//! 没配时在进程内存。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use super::in_memory_phone_code_store::InMemoryPhoneCodeStore;
use super::model::{CodeVerification, PhoneCodeLimits, is_e164_phone, is_verification_code};
use super::phone_code_store::{CodeReservation, PhoneCodeStore};
use super::sms_sender::SmsSender;
use crate::kernel::app_error::AppError;

/// 手机号格式不对时 `Validation` 的消息(同 garde 的「字段: 规则」写法,不带值)。
const INVALID_PHONE: &str = "phone: must be E.164, + followed by 8 to 15 digits";
/// 验证码格式不对时 `Validation` 的消息。
const INVALID_CODE: &str = "code: must be 6 digits";

/// 短信验证码用例:[`Self::send_code`] 发码(三道限额)、[`Self::verify_code`] 验码(用掉即作废)。
pub struct PhoneCodeService {
    sender: Arc<dyn SmsSender>,
    verification: CodeVerification,
    limits: PhoneCodeLimits,
    store: Arc<dyn PhoneCodeStore>,
}

impl PhoneCodeService {
    /// 默认限额([`PhoneCodeLimits::default`])、状态在进程内存的用例。
    #[must_use]
    pub fn new(sender: Arc<dyn SmsSender>, verification: CodeVerification) -> Self {
        Self::new_with_store(
            sender,
            verification,
            Arc::new(InMemoryPhoneCodeStore::new()),
        )
    }

    /// 指定状态存储的用例(限额同 [`Self::new`])。
    #[must_use]
    pub fn new_with_store(
        sender: Arc<dyn SmsSender>,
        verification: CodeVerification,
        store: Arc<dyn PhoneCodeStore>,
    ) -> Self {
        Self {
            sender,
            verification,
            limits: PhoneCodeLimits::default(),
            store,
        }
    }

    /// 验证码怎么校验(组合根按短信通道定)。
    #[must_use]
    pub fn verification(&self) -> CodeVerification {
        self.verification
    }

    /// 给 `phone` 发一个新验证码(之前发的作废)。`client_ip` = 请求方 IP(限流键,IPv6 按 /64;
    /// 取不到的请求共用一个桶)。三道限额:同一 IP 每小时、同一号码两次之间的间隔、同一号码 24 小时内的次数
    /// (默认 30 / 60 秒 / 10,见 [`PhoneCodeLimits`]);被拒的请求不计数。
    ///
    /// # Errors
    ///
    /// 号码不是 E.164 → `Validation`;超出任一限额 → `RateLimited`;状态存储不可用 → `Unavailable`;
    /// 短信通道失败 → 通道的错误(这次的验证码作废,但仍计入限额 —— 不让反复失败的发送绕过频率限制)。
    ///
    /// # Panics
    ///
    /// 操作系统的随机数源不可用时 panic(那种机器上不该发出任何验证码)。
    pub async fn send_code(&self, phone: &str, client_ip: Option<IpAddr>) -> Result<(), AppError> {
        if !is_e164_phone(phone) {
            return Err(AppError::Validation(INVALID_PHONE.to_owned()));
        }
        let code = random_code();
        let reservation = CodeReservation {
            phone,
            ip_key: limit_key(client_ip),
            code: &code,
        };
        self.store.reserve(reservation, &self.limits).await?;
        if let Err(error) = self.sender.send_code(phone, &code).await {
            // 作废不了也回通道的错误(那才是原因);没送出去的码没人知道,到期自己失效。
            if let Err(discard_error) = self.store.discard(phone, &code).await {
                tracing::warn!(error = ?discard_error, "作废没发出去的验证码失败");
            }
            return Err(error);
        }
        Ok(())
    }

    /// 校验 `phone` 的验证码。对了就用掉(一个验证码只能登录一次)。
    ///
    /// # Errors
    ///
    /// 号码 / 验证码格式不对 → `Validation`;没发过、过期、不对、错满次数 → `InvalidCredentials`
    /// (同一个错误,不告诉对方是哪一种);状态存储不可用 → `Unavailable`(绝不放行)。
    pub async fn verify_code(&self, phone: &str, code: &str) -> Result<(), AppError> {
        if !is_e164_phone(phone) {
            return Err(AppError::Validation(INVALID_PHONE.to_owned()));
        }
        if !is_verification_code(code) {
            return Err(AppError::Validation(INVALID_CODE.to_owned()));
        }
        match self.verification {
            CodeVerification::AnySixDigits => Ok(()),
            CodeVerification::IssuedCodeOnly => {
                self.store
                    .redeem(phone, code, self.limits.max_attempts)
                    .await
            }
        }
    }
}

/// 限流按谁算:IPv4 按地址;IPv6 按 /64 网段(一个用户通常拿到一整段,按单个地址算等于不限);
/// 取不到 IP 的请求共用一个桶(`0.0.0.0`)。
fn limit_key(ip: Option<IpAddr>) -> IpAddr {
    match ip {
        Some(IpAddr::V6(v6)) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        Some(v4 @ IpAddr::V4(_)) => v4,
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    }
}

/// 6 位数字的验证码(操作系统随机数)。拒绝采样:只收小于 4_294_000_000(10^6 的整数倍)的值再取模,
/// 免得取模偏向小的数。
fn random_code() -> String {
    use rand::TryRng as _;
    use rand::rngs::SysRng;

    const CODE_SPACE: u32 = 1_000_000;
    const UNBIASED_BELOW: u32 = u32::MAX / CODE_SPACE * CODE_SPACE;

    loop {
        let mut bytes = [0u8; 4];
        SysRng
            .try_fill_bytes(&mut bytes)
            .expect("操作系统的随机数源不可用");
        let value = u32::from_le_bytes(bytes);
        if value < UNBIASED_BELOW {
            return format!("{:06}", value % CODE_SPACE);
        }
    }
}

#[cfg(test)]
#[path = "phone_code_service_tests.rs"]
mod tests;
