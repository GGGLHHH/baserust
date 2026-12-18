//! HTTPS 实测：对着本地起的 TLS 服务，看认不认得出「是不是这一张证书」。

use std::iter;
use std::sync::Arc;
use std::time::{Duration, Instant};

use baserust::features::ops::{DomainName, HttpsProbe as _, TlsHttpsProbe};
use rcgen::{CertifiedKey, KeyPair};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs as crypto_provider;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;

fn certificate(domain: &str) -> CertifiedKey<KeyPair> {
    rcgen::generate_simple_self_signed([domain.to_owned()]).expect("certificate")
}

/// 起一个出示指定证书的 TLS 服务，返回端口。
async fn serve(certificate: &CertifiedKey<KeyPair>) -> u16 {
    serve_in_turn(&[certificate]).await
}

fn acceptor(certificate: &CertifiedKey<KeyPair>) -> TlsAcceptor {
    let key = PrivateKeyDer::try_from(certificate.signing_key.serialize_der()).expect("key");
    let config = ServerConfig::builder_with_provider(Arc::new(crypto_provider::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key)
        .expect("config");
    TlsAcceptor::from(Arc::new(config))
}

/// 每来一个连接换下一张证书，到最后一张就一直用它。
async fn serve_in_turn(certificates: &[&CertifiedKey<KeyPair>]) -> u16 {
    let acceptors: Vec<TlsAcceptor> = certificates.iter().copied().map(acceptor).collect();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    drop(tokio::spawn(async move {
        let mut turns = acceptors
            .iter()
            .chain(iter::repeat(acceptors.last().expect("one")));
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            let acceptor = turns.next().expect("endless");
            // 对方不认证书时握手会失败，那正是被测的情形。
            drop(acceptor.accept(stream).await);
        }
    }));
    port
}

fn domain() -> DomainName {
    "a.com".parse().expect("domain")
}

#[tokio::test]
async fn accepts_the_exact_certificate() {
    let bound = certificate("a.com");
    let port = serve(&bound).await;
    let started = Instant::now();
    TlsHttpsProbe::new("127.0.0.1".to_owned())
        .serves(&domain(), port, &bound.cert.pem())
        .await
        .expect("the certificate is served");
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "no needless wait"
    );
}

/// 刚绑完那一下 `OpenResty` 可能还在用旧证书：隔一会儿再试，别一次就下结论。
#[tokio::test]
async fn a_server_that_is_still_reloading_gets_another_chance() {
    let bound = certificate("a.com");
    let port = serve_in_turn(&[&certificate("a.com"), &bound]).await;
    let started = Instant::now();
    TlsHttpsProbe::new("127.0.0.1".to_owned())
        .serves(&domain(), port, &bound.cert.pem())
        .await
        .expect("the second attempt");
    assert!(started.elapsed() >= Duration::from_secs(1));
}

/// 面板给的是整条链，第一张才是网站自己的。
#[tokio::test]
async fn the_first_certificate_of_a_chain_is_the_one_that_counts() {
    let bound = certificate("a.com");
    let port = serve(&bound).await;
    let chain = format!("{}{}", bound.cert.pem(), certificate("issuer").cert.pem());
    TlsHttpsProbe::new("127.0.0.1".to_owned())
        .serves(&domain(), port, &chain)
        .await
        .expect("the leaf is served");
}

#[tokio::test]
async fn another_certificate_for_the_same_name_is_not_good_enough() {
    let port = serve(&certificate("a.com")).await;
    let error = TlsHttpsProbe::new("127.0.0.1".to_owned())
        .serves(&domain(), port, &certificate("a.com").cert.pem())
        .await
        .expect_err("a different certificate");
    assert!(error.0.contains("不是刚绑定的证书"), "{}", error.0);
}

#[tokio::test]
async fn nothing_listening_is_reported_with_the_address() {
    let error = TlsHttpsProbe::new("127.0.0.1".to_owned())
        .serves(&domain(), 1, &certificate("a.com").cert.pem())
        .await
        .expect_err("nothing listens there");
    assert!(error.0.contains("127.0.0.1:1"), "{}", error.0);
}

#[tokio::test]
async fn a_missing_certificate_body_is_reported() {
    let error = TlsHttpsProbe::new("127.0.0.1".to_owned())
        .serves(&domain(), 1, "")
        .await
        .expect_err("no certificate");
    assert!(error.0.contains("没有返回证书内容"), "{}", error.0);
}
