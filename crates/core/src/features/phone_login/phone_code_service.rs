//! 短信验证码的发放(限流)与校验(有效期 / 错误次数)。状态只在进程内存里 —— 归 idm 进程,
//! 按单实例设计(多个 idm 实例各算各的,限额相应放大);重启即清空(已发出的验证码作废、限额重新计)。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::model::{CodeVerification, PhoneCodeLimits, is_e164_phone, is_verification_code};
use super::sms_sender::SmsSender;
use crate::kernel::app_error::AppError;

/// 过期的验证码、滑出窗口的发送记录多久清一次(由发送请求顺带清,不另起后台任务)。
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// 手机号格式不对时 `Validation` 的消息(同 garde 的「字段: 规则」写法,不带值)。
const INVALID_PHONE: &str = "phone: must be E.164, + followed by 8 to 15 digits";
/// 验证码格式不对时 `Validation` 的消息。
const INVALID_CODE: &str = "code: must be 6 digits";

/// 短信验证码用例:[`Self::send_code`] 发码(三道限额)、[`Self::verify_code`] 验码(用掉即作废)。
pub struct PhoneCodeService {
    sender: Arc<dyn SmsSender>,
    verification: CodeVerification,
    limits: PhoneCodeLimits,
    state: Mutex<CodeState>,
}

/// 进程内状态。各表的键数都有界:发送记录只留窗口内的(每个键最多 `per_*_sends` 条),验证码只留没过期的,
/// 过期的由 [`CodeState::prune_if_due`] 定时清掉。
#[derive(Default)]
struct CodeState {
    /// 号码 → 当前有效的验证码(新发的顶掉旧的)。
    issued: HashMap<String, IssuedCode>,
    /// 号码 → 窗口内的发送时刻(旧的在前)。
    sends_by_phone: HashMap<String, VecDeque<Instant>>,
    /// 限流键(IPv4 地址 / IPv6 的 /64)→ 窗口内的发送时刻。
    sends_by_ip: HashMap<IpAddr, VecDeque<Instant>>,
    last_pruned: Option<Instant>,
}

/// 发出去的一个验证码。
struct IssuedCode {
    code: String,
    expires_at: Instant,
    failed_attempts: u32,
}

impl PhoneCodeService {
    /// 默认限额([`PhoneCodeLimits::default`])的用例。
    #[must_use]
    pub fn new(sender: Arc<dyn SmsSender>, verification: CodeVerification) -> Self {
        Self::new_with_limits(sender, verification, PhoneCodeLimits::default())
    }

    /// 指定限额的用例。
    #[must_use]
    pub fn new_with_limits(
        sender: Arc<dyn SmsSender>,
        verification: CodeVerification,
        limits: PhoneCodeLimits,
    ) -> Self {
        Self {
            sender,
            verification,
            limits,
            state: Mutex::new(CodeState::default()),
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
    /// 号码不是 E.164 → `Validation`;超出任一限额 → `RateLimited`;短信通道失败 → 通道的错误
    /// (这次的验证码作废,但仍计入限额 —— 不让反复失败的发送绕过频率限制)。
    ///
    /// # Panics
    ///
    /// 操作系统的随机数源不可用时 panic(那种机器上不该发出任何验证码)。
    pub async fn send_code(&self, phone: &str, client_ip: Option<IpAddr>) -> Result<(), AppError> {
        self.send_code_at(phone, client_ip, Instant::now()).await
    }

    /// 校验 `phone` 的验证码。对了就用掉(一个验证码只能登录一次)。
    ///
    /// # Errors
    ///
    /// 号码 / 验证码格式不对 → `Validation`;没发过、过期、不对、错满次数 → `InvalidCredentials`
    /// (同一个错误,不告诉对方是哪一种)。
    pub fn verify_code(&self, phone: &str, code: &str) -> Result<(), AppError> {
        self.verify_code_at(phone, code, Instant::now())
    }

    async fn send_code_at(
        &self,
        phone: &str,
        client_ip: Option<IpAddr>,
        now: Instant,
    ) -> Result<(), AppError> {
        if !is_e164_phone(phone) {
            return Err(AppError::Validation(INVALID_PHONE.to_owned()));
        }
        let code = random_code();
        self.reserve(phone, limit_key(client_ip), &code, now)?;
        // 锁在 reserve 里已经放掉了:发短信是网络调用,不能拿着锁等。
        if let Err(error) = self.sender.send_code(phone, &code).await {
            self.discard(phone, &code)?;
            return Err(error);
        }
        Ok(())
    }

    /// 过三道限额,记一次发送,存下验证码。
    fn reserve(
        &self,
        phone: &str,
        ip_key: IpAddr,
        code: &str,
        now: Instant,
    ) -> Result<(), AppError> {
        let limits = &self.limits;
        let mut guard = self.lock()?;
        let state = &mut *guard;
        state.prune_if_due(now, limits);
        if count_within(state.sends_by_ip.get(&ip_key), now, limits.per_ip_window)
            >= limits.per_ip_sends
        {
            return Err(AppError::RateLimited);
        }
        let phone_sends = state.sends_by_phone.get(phone);
        let sent_recently = phone_sends
            .and_then(VecDeque::back)
            .is_some_and(|last| now.duration_since(*last) < limits.resend_interval);
        if sent_recently
            || count_within(phone_sends, now, limits.per_phone_window) >= limits.per_phone_sends
        {
            return Err(AppError::RateLimited);
        }
        record(
            state.sends_by_ip.entry(ip_key).or_default(),
            now,
            limits.per_ip_window,
        );
        record(
            state.sends_by_phone.entry(phone.to_owned()).or_default(),
            now,
            limits.per_phone_window,
        );
        state.issued.insert(
            phone.to_owned(),
            IssuedCode {
                code: code.to_owned(),
                expires_at: now + limits.code_ttl,
                failed_attempts: 0,
            },
        );
        Ok(())
    }

    /// 短信没发出去:作废这次的验证码(只在它还是当前那个时;发送记录照留)。
    fn discard(&self, phone: &str, code: &str) -> Result<(), AppError> {
        let mut state = self.lock()?;
        if state
            .issued
            .get(phone)
            .is_some_and(|issued| issued.code == code)
        {
            state.issued.remove(phone);
        }
        Ok(())
    }

    fn verify_code_at(&self, phone: &str, code: &str, now: Instant) -> Result<(), AppError> {
        if !is_e164_phone(phone) {
            return Err(AppError::Validation(INVALID_PHONE.to_owned()));
        }
        if !is_verification_code(code) {
            return Err(AppError::Validation(INVALID_CODE.to_owned()));
        }
        match self.verification {
            CodeVerification::AnySixDigits => Ok(()),
            CodeVerification::IssuedCodeOnly => {
                let mut state = self.lock()?;
                let Some(issued) = state.issued.get_mut(phone) else {
                    return Err(AppError::InvalidCredentials);
                };
                if now >= issued.expires_at {
                    state.issued.remove(phone);
                    return Err(AppError::InvalidCredentials);
                }
                if same_code(&issued.code, code) {
                    state.issued.remove(phone);
                    return Ok(());
                }
                issued.failed_attempts += 1;
                if issued.failed_attempts >= self.limits.max_attempts {
                    state.issued.remove(phone);
                }
                Err(AppError::InvalidCredentials)
            }
        }
    }

    /// 锁中毒(只可能来自临界区里的 panic,而临界区里只有集合操作)时不读里面的数据:状态管着限流和验证码,
    /// 丢了等于放开限额 —— 宁可让发码 / 验码都失败(500,细节进日志)。
    fn lock(&self) -> Result<MutexGuard<'_, CodeState>, AppError> {
        self.state
            .lock()
            .map_err(|_| AppError::Internal(anyhow::anyhow!("短信验证码状态的锁中毒了")))
    }
}

impl CodeState {
    /// 距上次清理满 [`PRUNE_INTERVAL`] 就清掉过期的验证码和滑出窗口的发送记录(空了的键整个删掉)。
    fn prune_if_due(&mut self, now: Instant, limits: &PhoneCodeLimits) {
        if self
            .last_pruned
            .is_some_and(|last| now.duration_since(last) < PRUNE_INTERVAL)
        {
            return;
        }
        self.last_pruned = Some(now);
        self.issued.retain(|_, issued| now < issued.expires_at);
        self.sends_by_phone.retain(|_, sends| {
            drop_expired(sends, now, limits.per_phone_window);
            !sends.is_empty()
        });
        self.sends_by_ip.retain(|_, sends| {
            drop_expired(sends, now, limits.per_ip_window);
            !sends.is_empty()
        });
    }
}

/// 窗口内的发送次数。
fn count_within(sends: Option<&VecDeque<Instant>>, now: Instant, window: Duration) -> usize {
    sends.map_or(0, |sends| {
        sends
            .iter()
            .filter(|sent| now.duration_since(**sent) < window)
            .count()
    })
}

/// 记一次发送,顺带丢掉滑出窗口的旧记录。
fn record(sends: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    drop_expired(sends, now, window);
    sends.push_back(now);
}

fn drop_expired(sends: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while sends
        .front()
        .is_some_and(|sent| now.duration_since(*sent) >= window)
    {
        sends.pop_front();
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

/// 逐字节比完再下结论(不因第一个不同的字节提前返回)。两边都已校验过是 6 位数字。
fn same_code(expected: &str, given: &str) -> bool {
    expected.len() == given.len()
        && expected
            .bytes()
            .zip(given.bytes())
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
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
