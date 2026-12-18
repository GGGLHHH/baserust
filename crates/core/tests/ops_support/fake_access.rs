//! 设置与建站用例共用的假件：可换主密钥的假加密、总是连到同一个假面板的工厂。

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use baserust_core::features::ops::{
    CertificateFingerprint, CipherError, HostingPanelFactory, HttpsProbe, PanelAddress,
    PanelApiKey, PanelConnection, PanelError, PanelHandles, SecretCipher,
};

use crate::fake_panel::{FakePanel, FakeProbe};

/// 密文就是「主密钥编号 + 明文」：换了编号就解不开。
pub(crate) struct FakeCipher {
    pub(crate) master_key: Mutex<Option<u8>>,
}

impl FakeCipher {
    pub(crate) const fn new(master_key: Option<u8>) -> Self {
        Self {
            master_key: Mutex::new(master_key),
        }
    }

    fn master_key(&self) -> Result<u8, CipherError> {
        self.master_key
            .lock()
            .expect("master key")
            .ok_or(CipherError::MasterKeyMissing)
    }
}

impl SecretCipher for FakeCipher {
    fn encrypt(&self, key: &PanelApiKey) -> Result<Vec<u8>, CipherError> {
        let mut ciphertext = vec![self.master_key()?];
        ciphertext.extend(key.expose().bytes());
        Ok(ciphertext)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<PanelApiKey, CipherError> {
        match ciphertext.split_first() {
            Some((master_key, plain)) if *master_key == self.master_key()? => Ok(PanelApiKey::new(
                String::from_utf8(plain.to_vec()).expect("utf8"),
            )),
            _ => Err(CipherError::Unreadable),
        }
    }
}

pub(crate) struct FakeFactory {
    pub(crate) panel: Arc<FakePanel>,
    pub(crate) connections: Mutex<Vec<PanelConnection>>,
}

impl FakeFactory {
    pub(crate) fn new(panel: &Arc<FakePanel>) -> Self {
        Self {
            panel: Arc::clone(panel),
            connections: Mutex::default(),
        }
    }
}

#[async_trait]
impl HostingPanelFactory for FakeFactory {
    fn connect(&self, connection: &PanelConnection) -> Result<PanelHandles, PanelError> {
        self.connections
            .lock()
            .expect("connections")
            .push(connection.clone());
        let panel = Arc::clone(&self.panel);
        let probe: Arc<dyn HttpsProbe> = Arc::new(FakeProbe::default());
        Ok(PanelHandles { panel, probe })
    }

    /// 指纹的每个字节都是端口的低八位，好认出问的是哪个地址。
    async fn presented_certificate(
        &self,
        address: &PanelAddress,
    ) -> Result<CertificateFingerprint, PanelError> {
        Ok(CertificateFingerprint::new(
            [address.port().to_be_bytes()[1]; 32],
        ))
    }
}
