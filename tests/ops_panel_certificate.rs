//! 面板证书：读出来给人核对，以及只认信任的那一张。对着本地起的 TLS 服务。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use baserust::features::ops::{
    CertificateFingerprint, HostingPanel as _, HostingPanelFactory as _, OnePanelClient,
    OnePanelFactory, PanelAddress, PanelApiKey, PanelConnection, PanelError,
};
use rcgen::{CertifiedKey, KeyPair};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs as crypto_provider;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey as ServedKey;

/// 名字和连接用的地址对不上，和面板自签的证书一样。
fn certificate() -> CertifiedKey<KeyPair> {
    rcgen::generate_simple_self_signed(["elsewhere".to_owned()]).expect("certificate")
}

fn fingerprint(certificate: &CertifiedKey<KeyPair>) -> CertificateFingerprint {
    CertificateFingerprint::new(Sha256::digest(certificate.cert.der()).into())
}

/// 出示 `shown` 的内容，却用 `signer` 的私钥签名。两者可以不是一对。
#[derive(Debug)]
struct Presented(Arc<ServedKey>);

impl ResolvesServerCert for Presented {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<ServedKey>> {
        Some(Arc::clone(&self.0))
    }
}

struct Panel {
    address: PanelAddress,
    /// 握完手之后收到过多少字节。
    received: Arc<AtomicUsize>,
}

async fn start(shown: &CertifiedKey<KeyPair>, signer: &CertifiedKey<KeyPair>) -> Panel {
    let provider = Arc::new(crypto_provider::default_provider());
    let key = PrivateKeyDer::try_from(signer.signing_key.serialize_der()).expect("key");
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .expect("signing key");
    let served = ServedKey::new(vec![shown.cert.der().clone()], signing_key);
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Presented(Arc::new(served))));
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let received = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&received);
    drop(tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            // 对方不认证书时握手会失败，那正是被测的情形。
            let Ok(mut connection) = acceptor.accept(stream).await else {
                continue;
            };
            let mut buffer = [0_u8; 4096];
            let count = connection.read(&mut buffer).await.unwrap_or(0);
            counter.fetch_add(count, Ordering::SeqCst);
            if count > 0 {
                let body = r#"{"code":200,"message":"","data":{"isExist":false}}"#;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(connection.write_all(reply.as_bytes()).await);
                drop(connection.shutdown().await);
            }
        }
    }));
    Panel {
        address: format!("https://127.0.0.1:{port}")
            .parse()
            .expect("address"),
        received,
    }
}

fn client(panel: &Panel, trusted_certificate: Option<CertificateFingerprint>) -> OnePanelClient {
    OnePanelClient::try_new(&PanelConnection {
        address: panel.address.clone(),
        trusted_certificate,
        api_key: PanelApiKey::new("top-secret".to_owned()),
        https_check_host: String::new(),
    })
    .expect("client")
}

#[tokio::test]
async fn reading_the_certificate_gives_its_fingerprint_and_sends_nothing() {
    let own = certificate();
    let panel = start(&own, &own).await;
    assert_eq!(
        OnePanelFactory.presented_certificate(&panel.address).await,
        Ok(fingerprint(&own))
    );
    assert_eq!(panel.received.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_trusted_certificate_is_accepted_whoever_signed_it() {
    let own = certificate();
    let panel = start(&own, &own).await;
    assert_eq!(
        client(&panel, Some(fingerprint(&own))).open_resty().await,
        Ok(None)
    );
}

#[tokio::test]
async fn any_other_certificate_is_refused_before_a_request_is_sent() {
    let own = certificate();
    let panel = start(&own, &own).await;
    let Err(PanelError::Unreachable(reason)) = client(&panel, Some(fingerprint(&certificate())))
        .open_resty()
        .await
    else {
        panic!("only the trusted certificate may be accepted");
    };
    assert!(reason.contains("不是你信任的那张证书"), "{reason}");
    assert_eq!(panel.received.load(Ordering::SeqCst), 0);
}

/// 证书是公开的，谁都能拿来出示；没有它的私钥就不算数。
#[tokio::test]
async fn showing_the_trusted_certificate_without_its_key_is_not_enough() {
    let own = certificate();
    let panel = start(&own, &certificate()).await;
    client(&panel, Some(fingerprint(&own)))
        .open_resty()
        .await
        .expect_err("an impostor");
    OnePanelFactory
        .presented_certificate(&panel.address)
        .await
        .expect_err("an impostor has nothing worth trusting");
    assert_eq!(panel.received.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn without_a_trusted_certificate_a_self_signed_one_is_still_refused() {
    let own = certificate();
    let panel = start(&own, &own).await;
    let Err(PanelError::Unreachable(reason)) = client(&panel, None).open_resty().await else {
        panic!("verification must never be skipped");
    };
    assert!(reason.contains("面板设置"), "{reason}");
    assert_eq!(panel.received.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_panel_without_tls_is_reported_as_such() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    drop(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        drop(stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await);
    }));
    let address = format!("https://127.0.0.1:{port}")
        .parse()
        .expect("address");
    assert!(matches!(
        OnePanelFactory.presented_certificate(&address).await,
        Err(PanelError::Unreachable(reason)) if reason.contains("SSL")
    ));
}
