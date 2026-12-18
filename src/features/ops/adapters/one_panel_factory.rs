use std::sync::Arc;
use std::time::Duration;

use crate::features::ops::{
    CertificateFingerprint, HostingPanelFactory, PanelAddress, PanelConnection, PanelError,
    PanelHandles,
};
use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio::time as tokio_time;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

use super::certificate_verifier::{self, CertificateVerifier, ExpectedCertificate};
use crate::features::ops::{OnePanelClient, TlsHttpsProbe};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 按当前设置连 1Panel。
#[derive(Debug, Clone, Copy, Default)]
pub struct OnePanelFactory;

#[async_trait]
impl HostingPanelFactory for OnePanelFactory {
    fn connect(&self, connection: &PanelConnection) -> Result<PanelHandles, PanelError> {
        Ok(PanelHandles {
            panel: Arc::new(OnePanelClient::try_new(connection)?),
            probe: Arc::new(TlsHttpsProbe::new(connection.https_check_host.clone())),
        })
    }

    async fn presented_certificate(
        &self,
        address: &PanelAddress,
    ) -> Result<CertificateFingerprint, PanelError> {
        tokio_time::timeout(HANDSHAKE_TIMEOUT, shake_hands(address))
            .await
            .unwrap_or_else(|_elapsed| Err(PanelError::Unreachable("连接超时".to_owned())))
    }
}

async fn shake_hands(address: &PanelAddress) -> Result<CertificateFingerprint, PanelError> {
    let name = ServerName::try_from(address.host().to_owned())
        .map_err(|error| PanelError::Unreachable(error.to_string()))?;
    let config = CertificateVerifier::client_config(ExpectedCertificate::Any)
        .map_err(|error| PanelError::Unreachable(error.to_string()))?;
    let stream = TcpStream::connect((address.host(), address.port()))
        .await
        .map_err(|error| PanelError::Unreachable(error.to_string()))?;
    let connection = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|error| {
            PanelError::Unreachable(format!("HTTPS 握手失败，面板可能没有开启 SSL（{error}）"))
        })?;
    let (_, session) = connection.get_ref();
    session
        .peer_certificates()
        .and_then(<[_]>::first)
        .map(certificate_verifier::fingerprint_of)
        .ok_or_else(|| PanelError::Unreachable("面板没有出示证书".to_owned()))
}
