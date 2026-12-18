use std::fmt;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use super::{CertificateFingerprint, PanelAddress};
use async_trait::async_trait;

use super::{HostingPanel, HttpsProbe, PanelApiKey, PanelError};

/// 连面板要用的全部东西，密钥已解密。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelConnection {
    pub address: PanelAddress,
    pub trusted_certificate: Option<CertificateFingerprint>,
    pub api_key: PanelApiKey,
    pub https_check_host: String,
}

/// 一份连接对应的两个端口。
#[derive(Clone)]
pub struct PanelHandles {
    pub panel: Arc<dyn HostingPanel>,
    pub probe: Arc<dyn HttpsProbe>,
}

impl Debug for PanelHandles {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PanelHandles").finish_non_exhaustive()
    }
}

/// 设置随时能改，所以每次用的时候按当前设置建连接，不在启动时建好。
#[async_trait]
pub trait HostingPanelFactory: Send + Sync {
    fn connect(&self, connection: &PanelConnection) -> Result<PanelHandles, PanelError>;

    /// 面板此刻出示的是哪张证书。只握手，不发任何请求，也就不会把密钥交给没确认过的对方。
    async fn presented_certificate(
        &self,
        address: &PanelAddress,
    ) -> Result<CertificateFingerprint, PanelError>;
}
