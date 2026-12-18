use super::PanelApiKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CipherError {
    #[error("the master key is not configured")]
    MasterKeyMissing,
    /// 密文被改过，或者不是用现在这把主密钥加密的。
    #[error("the ciphertext cannot be decrypted")]
    Unreadable,
    #[error("encryption failed")]
    EncryptionFailed,
}

/// 密钥落库前加密、用之前解密。
pub trait SecretCipher: Send + Sync {
    fn encrypt(&self, key: &PanelApiKey) -> Result<Vec<u8>, CipherError>;

    fn decrypt(&self, ciphertext: &[u8]) -> Result<PanelApiKey, CipherError>;
}
