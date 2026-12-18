use std::fmt;
use std::fmt::{Debug, Display, Formatter};
use std::str::FromStr;

const LENGTH: usize = 32;

/// 一张证书的 SHA-256 指纹，写成 64 位小写十六进制。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CertificateFingerprint([u8; LENGTH]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("证书指纹必须是 64 位十六进制")]
pub struct CertificateFingerprintError;

impl CertificateFingerprint {
    #[must_use]
    pub const fn new(digest: [u8; LENGTH]) -> Self {
        Self(digest)
    }
}

impl Display for CertificateFingerprint {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl Debug for CertificateFingerprint {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "CertificateFingerprint({self})")
    }
}

impl FromStr for CertificateFingerprint {
    type Err = CertificateFingerprintError;

    /// 浏览器和 openssl 会写成 `AB:CD:…`，冒号、空白与大小写都不计较。
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits: Vec<u8> = text
            .chars()
            .filter(|char| *char != ':' && !char.is_whitespace())
            .map(|char| char.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
            .collect::<Option<_>>()
            .ok_or(CertificateFingerprintError)?;
        let (pairs, rest) = digits.as_chunks::<2>();
        if !rest.is_empty() {
            return Err(CertificateFingerprintError);
        }
        let bytes: Vec<u8> = pairs.iter().map(|[high, low]| (high << 4) | low).collect();
        <[u8; LENGTH]>::try_from(bytes)
            .map(Self)
            .map_err(|_bytes| CertificateFingerprintError)
    }
}
