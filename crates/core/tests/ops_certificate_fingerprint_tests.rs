//! 证书指纹。

use baserust_core::features::ops::{CertificateFingerprint, CertificateFingerprintError};

#[test]
fn every_common_notation_means_the_same_fingerprint() {
    let expected = CertificateFingerprint::new([0xab; 32]);
    let plain = "ab".repeat(32);
    let colons = vec!["AB"; 32].join(":");
    for text in [plain.clone(), colons, format!(" {} \n", "aB ".repeat(32))] {
        assert_eq!(text.parse(), Ok(expected), "{text:?}");
    }
    assert_eq!(expected.to_string(), plain);
}

#[test]
fn bytes_keep_their_order_and_leading_zeros() {
    let text = format!("01f0{}", "0".repeat(60));
    let parsed: CertificateFingerprint = text.parse().expect("fingerprint");
    assert_eq!(parsed.to_string(), text);
}

#[test]
fn anything_else_is_refused() {
    for text in [
        String::new(),
        "ab".repeat(31),
        "ab".repeat(33),
        "a".repeat(63),
        format!("{}zz", "ab".repeat(31)),
        // 40 位是 SHA-1 指纹，浏览器里常和 SHA-256 并排列着。
        "ab".repeat(20),
    ] {
        assert_eq!(
            text.parse::<CertificateFingerprint>(),
            Err(CertificateFingerprintError),
            "{text:?}"
        );
    }
}
