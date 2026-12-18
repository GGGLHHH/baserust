//! 短信验证码状态的**进程内存**实现:没配 `REDIS_URL` 时用。按单实例设计(多个 idm 实例各算各的,限额相应放大,
//! 而且这个实例发的码到另一个实例验不过);重启即清空(已发出的验证码作废、限额重新计)。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use super::model::PhoneCodeLimits;
use super::phone_code_store::{CodeReservation, PhoneCodeStore};
use crate::kernel::app_error::AppError;

/// 过期的验证码、滑出窗口的发送记录多久清一次(由发送请求顺带清,不另起后台任务)。
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// 进程内存里的验证码状态。
#[derive(Default)]
pub struct InMemoryPhoneCodeStore {
    state: Mutex<CodeState>,
}

/// 各表的键数都有界:发送记录只留窗口内的(每个键最多 `per_*_sends` 条),验证码只留没过期的,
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

impl InMemoryPhoneCodeStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 锁中毒(只可能来自临界区里的 panic,而临界区里只有集合操作)时不读里面的数据:状态管着限流和验证码,
    /// 丢了等于放开限额 —— 宁可让发码 / 验码都失败(500,细节进日志)。
    fn lock(&self) -> Result<MutexGuard<'_, CodeState>, AppError> {
        self.state
            .lock()
            .map_err(|_| AppError::Internal(anyhow::anyhow!("短信验证码状态的锁中毒了")))
    }
}

#[async_trait]
impl PhoneCodeStore for InMemoryPhoneCodeStore {
    async fn reserve(
        &self,
        reservation: CodeReservation<'_>,
        limits: &PhoneCodeLimits,
    ) -> Result<(), AppError> {
        let CodeReservation {
            phone,
            ip_key,
            code,
        } = reservation;
        let now = Instant::now();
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

    async fn discard(&self, phone: &str, code: &str) -> Result<(), AppError> {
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

    async fn redeem(&self, phone: &str, code: &str, max_attempts: u32) -> Result<(), AppError> {
        let now = Instant::now();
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
        if issued.failed_attempts >= max_attempts {
            state.issued.remove(phone);
        }
        Err(AppError::InvalidCredentials)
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

/// 逐字节比完再下结论(不因第一个不同的字节提前返回)。两边都已校验过是 6 位数字。
fn same_code(expected: &str, given: &str) -> bool {
    expected.len() == given.len()
        && expected
            .bytes()
            .zip(given.bytes())
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::time;

    use super::*;

    const PHONE: &str = "+8613800000000";
    const OTHER_PHONE: &str = "+8613900000000";

    fn reservation(phone: &str, last_octet: u8) -> CodeReservation<'_> {
        CodeReservation {
            phone,
            ip_key: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet)),
            code: "123456",
        }
    }

    #[tokio::test(start_paused = true)]
    async fn prune_drops_expired_codes_and_old_sends() {
        let store = InMemoryPhoneCodeStore::new();
        let limits = PhoneCodeLimits::default();
        store.reserve(reservation(PHONE, 1), &limits).await.unwrap();
        time::advance(Duration::from_secs(24 * 60 * 60)).await;
        store
            .reserve(reservation(OTHER_PHONE, 2), &limits)
            .await
            .unwrap();
        let state = store.lock().unwrap();
        assert!(!state.issued.contains_key(PHONE));
        assert!(!state.sends_by_phone.contains_key(PHONE));
        assert!(
            !state
                .sends_by_ip
                .contains_key(&reservation(PHONE, 1).ip_key)
        );
        assert!(state.issued.contains_key(OTHER_PHONE));
    }

    #[test]
    fn same_code_compares_every_byte() {
        assert!(same_code("123456", "123456"));
        assert!(!same_code("123456", "123457"));
        assert!(!same_code("123456", "023456"));
        assert!(!same_code("123456", "12345"));
    }
}
