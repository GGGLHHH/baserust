use super::DomainName;
use async_trait::async_trait;

/// 实测没通过的原因，直接给人看。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ProbeError(pub String);

/// 真的连一次 HTTPS，确认对外出示的就是指定的那张证书。
#[async_trait]
pub trait HttpsProbe: Send + Sync {
    async fn serves(&self, domain: &DomainName, port: u16, pem: &str) -> Result<(), ProbeError>;
}
