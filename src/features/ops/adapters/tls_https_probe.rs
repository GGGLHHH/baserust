use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::features::ops::{DomainName, HttpsProbe, ProbeError};
use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio::time as tokio_time;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{CertificateError, ClientConfig, Error as TlsError};

use super::certificate_verifier::{self, CertificateVerifier, ExpectedCertificate};

const ATTEMPTS: u32 = 5;
const RETRY_DELAY: Duration = Duration::from_secs(1);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// 真的握一次手，确认 `OpenResty` 对这个域名出示的就是刚绑定的那张证书。
#[derive(Debug, Clone)]
pub struct TlsHttpsProbe {
    host: String,
}

impl TlsHttpsProbe {
    /// `host` 是跑着 `OpenResty` 的那台机器，不是域名本身：域名可能还没解析过来。
    #[must_use]
    pub const fn new(host: String) -> Self {
        Self { host }
    }

    async fn attempt(
        &self,
        config: &Arc<ClientConfig>,
        domain: &DomainName,
        port: u16,
    ) -> Result<(), String> {
        let name =
            ServerName::try_from(domain.as_str().to_owned()).map_err(|error| error.to_string())?;
        let handshake = async {
            let stream = TcpStream::connect((self.host.as_str(), port))
                .await
                .map_err(|error| format!("连不上 {}:{port}（{error}）", self.host))?;
            TlsConnector::from(Arc::clone(config))
                .connect(name, stream)
                .await
                .map(drop)
                .map_err(|error| describe_handshake_error(&error))
        };
        tokio_time::timeout(ATTEMPT_TIMEOUT, handshake)
            .await
            .unwrap_or_else(|_elapsed| Err(format!("连接 {}:{port} 超时", self.host)))
    }
}

#[async_trait]
impl HttpsProbe for TlsHttpsProbe {
    async fn serves(&self, domain: &DomainName, port: u16, pem: &str) -> Result<(), ProbeError> {
        let expected = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|_error| ProbeError("面板没有返回证书内容，无法实测".to_owned()))?;
        let fingerprint = certificate_verifier::fingerprint_of(&expected);
        let config = CertificateVerifier::client_config(ExpectedCertificate::Exactly(fingerprint))
            .map(Arc::new)
            .map_err(|error| ProbeError(error.to_string()))?;
        let mut last_error = String::new();
        // OpenResty 重载配置需要一点时间。
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                tokio_time::sleep(RETRY_DELAY).await;
            }
            match self.attempt(&config, domain, port).await {
                Ok(()) => return Ok(()),
                Err(error) => last_error = error,
            }
        }
        Err(ProbeError(last_error))
    }
}

fn describe_handshake_error(error: &io::Error) -> String {
    let tls_error = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<TlsError>());
    if matches!(
        tls_error,
        Some(TlsError::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure
        ))
    ) {
        "OpenResty 对这个域名出示的不是刚绑定的证书".to_owned()
    } else {
        format!("握手失败（{error}）")
    }
}
