//! 浏览器上报接口(前端错误、页面打开时间)的进程内限流([`ReportLimiter`])。它们免登录,谁都能往里写库。

use std::collections::HashMap;
use std::mem;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::infra::monitor::lock_or_reset;

const WINDOW: Duration = Duration::from_secs(60);

/// 每分钟每个 IP、全站各收多少条。超出的由调用方丢弃。
pub struct ReportLimiter {
    per_ip: u32,
    global: u32,
    window: Mutex<Window>,
}

/// 一次 [`ReportLimiter::admit`] 的结果。
#[derive(Debug, PartialEq, Eq)]
pub struct Admission {
    /// 这次能收几条。
    pub admitted: usize,
    /// 是不是这一分钟第一次丢弃(只在第一次丢弃时打 WARN)。
    pub first_drop: bool,
}

/// 固定窗口计数(一分钟一清)。表里只记这一分钟真收过的 IP,最多 `global` 个,不会无限长。
#[derive(Default)]
struct Window {
    start: Option<Instant>,
    used_global: u32,
    used_by_ip: HashMap<IpAddr, u32>,
    dropped: bool,
}

impl ReportLimiter {
    #[must_use]
    pub fn new(per_ip: u32, global: u32) -> Self {
        Self {
            per_ip,
            global,
            window: Mutex::default(),
        }
    }

    /// `ip` 现在想收 `want` 条,返回能收几条。
    ///
    /// 锁中毒(只可能来自本函数内部 panic,纯计数,实际不会发生)时按 [`lock_or_reset`] 的策略清零重来:
    /// 最坏多收一分钟的量。
    pub fn admit(&self, ip: IpAddr, want: usize) -> Admission {
        self.admit_at(ip, want, Instant::now())
    }

    fn admit_at(&self, ip: IpAddr, want: usize, now: Instant) -> Admission {
        let ip = limit_key(ip);
        let mut window = lock_or_reset(&self.window, Window::default);
        if window
            .start
            .is_none_or(|start| now.duration_since(start) >= WINDOW)
        {
            *window = Window {
                start: Some(now),
                ..Window::default()
            };
        }
        let used_ip = window.used_by_ip.get(&ip).copied().unwrap_or(0);
        let room = (self.per_ip - used_ip).min(self.global - window.used_global);
        let granted = u32::try_from(want).unwrap_or(u32::MAX).min(room);
        if granted > 0 {
            window.used_global += granted;
            window.used_by_ip.insert(ip, used_ip + granted);
        }
        let admitted = granted as usize;
        let first_drop = admitted < want && !mem::replace(&mut window.dropped, true);
        Admission {
            admitted,
            first_drop,
        }
    }
}

/// 限流按谁算:IPv4 按地址;IPv6 按 /64 网段(一个用户通常就拿到一整段,按单个地址算等于不限)。
fn limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn ip(last_octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet))
    }

    fn admission(admitted: usize, first_drop: bool) -> Admission {
        Admission {
            admitted,
            first_drop,
        }
    }

    #[test]
    fn caps_per_ip_and_globally_then_resets() {
        let limiter = ReportLimiter::new(3, 5);
        let start = Instant::now();
        assert_eq!(limiter.admit_at(ip(1), 2, start), admission(2, false));
        assert_eq!(
            limiter.admit_at(ip(1), 2, start),
            admission(1, true),
            "同一 IP 本分钟只剩 1 条,第一次丢弃"
        );
        assert_eq!(
            limiter.admit_at(ip(1), 1, start),
            admission(0, false),
            "本分钟已经报过丢弃"
        );
        assert_eq!(
            limiter.admit_at(ip(2), 3, start),
            admission(2, false),
            "全站只剩 2 条"
        );
        assert_eq!(limiter.admit_at(ip(3), 1, start), admission(0, false));
        assert_eq!(
            limiter.admit_at(ip(1), 3, start + WINDOW),
            admission(3, false),
            "下一分钟清零"
        );
        assert_eq!(
            limiter.admit_at(ip(1), 1, start + WINDOW),
            admission(0, true),
            "新窗口重新报"
        );
    }

    #[test]
    fn ipv6_is_limited_per_64() {
        let first_address: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let second_address: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(limit_key(first_address), limit_key(second_address));
        assert_ne!(limit_key(first_address), limit_key(other));
        assert_eq!(limit_key(ip(1)), ip(1));
    }
}
