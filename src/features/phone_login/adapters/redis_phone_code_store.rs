//! 短信验证码状态([`PhoneCodeStore`])的 **Redis 实现**:多个 idm 实例共用 —— 哪个实例发的码,到哪个实例都能验,
//! 限额也是一份。每个操作是一个脚本,在 Redis 里原子执行;时间用 Redis 的,不受各实例时钟差影响。

use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use redis::Script;
use uuid::Uuid;

use crate::features::phone_login::{CodeReservation, PhoneCodeLimits, PhoneCodeStore};
use crate::infra::redis_client::RedisClient;
use crate::kernel::app_error::AppError;

/// 过三道限额 → 记一次发送、存验证码。返回 1 = 过了,0 = 超限(什么都没写)。
/// 发送记录是有序集合(分数 = 毫秒时刻,成员 = 每次发送唯一的编号),整个集合在窗口之后过期。
static RESERVE: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local clock = redis.call('TIME')
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
local code_key, phone_key, ip_key = KEYS[1], KEYS[2], KEYS[3]
local code, send_id = ARGV[1], ARGV[2]
local code_ttl, resend_interval = tonumber(ARGV[3]), tonumber(ARGV[4])
local phone_window, phone_sends = tonumber(ARGV[5]), tonumber(ARGV[6])
local ip_window, ip_sends = tonumber(ARGV[7]), tonumber(ARGV[8])
local function stamp(value) return string.format('%.0f', value) end

redis.call('ZREMRANGEBYSCORE', ip_key, '-inf', stamp(now - ip_window))
if redis.call('ZCARD', ip_key) >= ip_sends then return 0 end
redis.call('ZREMRANGEBYSCORE', phone_key, '-inf', stamp(now - phone_window))
local last = redis.call('ZRANGE', phone_key, -1, -1, 'WITHSCORES')
if last[2] and now - tonumber(last[2]) < resend_interval then return 0 end
if redis.call('ZCARD', phone_key) >= phone_sends then return 0 end

redis.call('ZADD', ip_key, stamp(now), send_id)
redis.call('PEXPIRE', ip_key, ip_window)
redis.call('ZADD', phone_key, stamp(now), send_id)
redis.call('PEXPIRE', phone_key, phone_window)
redis.call('DEL', code_key)
redis.call('HSET', code_key, 'code', code, 'failed', 0)
redis.call('PEXPIRE', code_key, code_ttl)
return 1
",
    )
});

/// 还是这个号码当前的验证码才删。
static DISCARD: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
if redis.call('HGET', KEYS[1], 'code') == ARGV[1] then redis.call('DEL', KEYS[1]) end
return 1
",
    )
});

/// 对了就删掉,返回 1;不对记一次,错满就作废,返回 0;没有 → 0。
static REDEEM: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local code = redis.call('HGET', KEYS[1], 'code')
if not code then return 0 end
if code == ARGV[1] then
  redis.call('DEL', KEYS[1])
  return 1
end
if redis.call('HINCRBY', KEYS[1], 'failed', 1) >= tonumber(ARGV[2]) then redis.call('DEL', KEYS[1]) end
return 0
",
    )
});

/// Redis 里的验证码状态。
pub struct RedisPhoneCodeStore {
    client: RedisClient,
}

impl RedisPhoneCodeStore {
    #[must_use]
    pub fn new(client: RedisClient) -> Self {
        Self { client }
    }

    fn code_key(&self, phone: &str) -> String {
        self.client.key(&format!("phone-code:code:{phone}"))
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[async_trait]
impl PhoneCodeStore for RedisPhoneCodeStore {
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
        let mut script = RESERVE.prepare_invoke();
        script
            .key(self.code_key(phone))
            .key(self.client.key(&format!("phone-code:sends-phone:{phone}")))
            .key(self.client.key(&format!("phone-code:sends-ip:{ip_key}")))
            .arg(code)
            .arg(Uuid::new_v4().to_string())
            .arg(millis(limits.code_ttl))
            .arg(millis(limits.resend_interval))
            .arg(millis(limits.per_phone_window))
            .arg(limits.per_phone_sends)
            .arg(millis(limits.per_ip_window))
            .arg(limits.per_ip_sends);
        let accepted: bool = self.client.invoke(&script).await?;
        if accepted {
            Ok(())
        } else {
            Err(AppError::RateLimited)
        }
    }

    async fn discard(&self, phone: &str, code: &str) -> Result<(), AppError> {
        let mut script = DISCARD.prepare_invoke();
        script.key(self.code_key(phone)).arg(code);
        self.client.invoke(&script).await
    }

    async fn redeem(&self, phone: &str, code: &str, max_attempts: u32) -> Result<(), AppError> {
        let mut script = REDEEM.prepare_invoke();
        script.key(self.code_key(phone)).arg(code).arg(max_attempts);
        let accepted: bool = self.client.invoke(&script).await?;
        if accepted {
            Ok(())
        } else {
            Err(AppError::InvalidCredentials)
        }
    }
}
