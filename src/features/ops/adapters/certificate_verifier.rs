use std::sync::Arc;

use crate::features::ops::CertificateFingerprint;
use sha2::{Digest as _, Sha256};
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{self, CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};

/// 认哪张证书。
#[derive(Debug, Clone, Copy)]
pub(crate) enum ExpectedCertificate {
    Exactly(CertificateFingerprint),
    /// 哪张都接受。**只用来看对方出示的是哪一张**，握完手就断开，不能在上面发任何数据。
    Any,
}

/// 按指纹认证书，不看签发机构、名字与有效期。
///
/// 要回答的是「是不是这一张」，所以自签的、测试机构签的都能过。握手签名照常验证，
/// 对方必须真的持有它的私钥，光拿到证书内容冒充不了。
#[derive(Debug)]
pub(crate) struct CertificateVerifier {
    expected: ExpectedCertificate,
    provider: Arc<CryptoProvider>,
}

impl CertificateVerifier {
    pub(crate) fn client_config(expected: ExpectedCertificate) -> Result<ClientConfig, TlsError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier = Self {
            expected,
            provider: Arc::clone(&provider),
        };
        Ok(ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth())
    }
}

pub(crate) fn fingerprint_of(certificate: &CertificateDer<'_>) -> CertificateFingerprint {
    CertificateFingerprint::new(Sha256::digest(certificate.as_ref()).into())
}

impl ServerCertVerifier for CertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let is_expected = match self.expected {
            ExpectedCertificate::Exactly(fingerprint) => fingerprint == fingerprint_of(end_entity),
            ExpectedCertificate::Any => true,
        };
        if is_expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
