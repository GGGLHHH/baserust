//! 短信验证码的状态存储端口:发送记录(限流)+ 发出去还没用的验证码。

use std::net::IpAddr;

use async_trait::async_trait;

use super::model::PhoneCodeLimits;
use crate::kernel::app_error::AppError;

/// 一次发码:给 `phone` 发 `code`,算在 `ip_key` 头上(IPv4 地址 / IPv6 的 /64)。
#[derive(Clone, Copy, Debug)]
pub struct CodeReservation<'a> {
    pub phone: &'a str,
    pub ip_key: IpAddr,
    pub code: &'a str,
}

/// 验证码状态。实现在组合根按 `REDIS_URL` 选:Redis(多个 idm 实例共用)/ 进程内存(单实例)。
///
/// **每个方法都是原子的**:同一个号码、同一个验证码的并发请求,限额不会超发,验证码只会被用掉一次。
/// 存储不可用 → [`AppError::Unavailable`](503):发码、验码都失败,**绝不放行**。
#[async_trait]
pub trait PhoneCodeStore: Send + Sync {
    /// 过三道限额(同一 IP 的次数、同一号码的间隔和次数);过了就记一次发送、存下验证码(顶掉这个号码之前的)。
    ///
    /// # Errors
    ///
    /// 超出任一限额 → `RateLimited`(这次不计数)。
    async fn reserve(
        &self,
        reservation: CodeReservation<'_>,
        limits: &PhoneCodeLimits,
    ) -> Result<(), AppError>;

    /// 短信没发出去:作废这个验证码(只在它还是这个号码当前那个时;发送记录照留)。
    async fn discard(&self, phone: &str, code: &str) -> Result<(), AppError>;

    /// 核对验证码,对了就用掉。错了记一次,错满 `max_attempts` 次作废。
    ///
    /// # Errors
    ///
    /// 没发过、过期、不对、已经作废 → `InvalidCredentials`。
    async fn redeem(&self, phone: &str, code: &str, max_attempts: u32) -> Result<(), AppError>;
}
