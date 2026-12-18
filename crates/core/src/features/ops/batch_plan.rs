use std::time::Duration;

use super::{DomainName, ProxyTarget};

use super::PanelEnvironment;

/// 域名已有可用证书时怎么办。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingCertificate {
    /// 重新申请一张，签下来后替换。
    Replace,
    /// 沿用，不重新申请。
    Reuse,
}

/// 一批要做的事。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPlan {
    pub domains: Vec<DomainName>,
    pub proxy: ProxyTarget,
    pub existing_certificate: ExistingCertificate,
    pub environment: PanelEnvironment,
}

/// 并发与等待的上限。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchLimits {
    /// 同时处理几个域名。
    pub concurrency: usize,
    /// 一张证书最多等多久。
    pub certificate_timeout: Duration,
    /// 面板多久还没开始申请就算失败。
    pub start_grace: Duration,
    pub poll_interval: Duration,
    /// 删网站、建网站的请求被接受后，最多等多久看到结果。
    pub site_timeout: Duration,
}

impl Default for BatchLimits {
    fn default() -> Self {
        Self {
            concurrency: 5,
            certificate_timeout: Duration::from_secs(300),
            start_grace: Duration::from_secs(30),
            poll_interval: Duration::from_secs(2),
            site_timeout: Duration::from_secs(60),
        }
    }
}
