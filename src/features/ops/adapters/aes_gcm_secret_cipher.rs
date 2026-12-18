use std::fmt;
use std::fmt::{Debug, Formatter};

use crate::features::ops::{CipherError, PanelApiKey, SecretCipher};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};

/// 用主密钥加密面板密钥。密文的布局：12 字节 nonce + AES-256-GCM 密文（含校验标签）。
///
/// 主密钥没配时照样能构造：服务要能启动，只是存取密钥的操作会返回
/// [`CipherError::MasterKeyMissing`]。
pub struct AesGcmSecretCipher {
    key: Option<LessSafeKey>,
    random: SystemRandom,
}

impl Debug for AesGcmSecretCipher {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmSecretCipher")
            .field("configured", &self.key.is_some())
            .finish_non_exhaustive()
    }
}

impl AesGcmSecretCipher {
    /// `master_key` 必须是 32 字节。
    pub fn try_new(master_key: Option<&[u8; 32]>) -> Result<Self, CipherError> {
        let key = master_key
            .map(|bytes| UnboundKey::new(&AES_256_GCM, bytes).map(LessSafeKey::new))
            .transpose()
            .map_err(|_error| CipherError::EncryptionFailed)?;
        Ok(Self {
            key,
            random: SystemRandom::new(),
        })
    }

    fn key(&self) -> Result<&LessSafeKey, CipherError> {
        self.key.as_ref().ok_or(CipherError::MasterKeyMissing)
    }
}

impl SecretCipher for AesGcmSecretCipher {
    fn encrypt(&self, key: &PanelApiKey) -> Result<Vec<u8>, CipherError> {
        let master = self.key()?;
        let mut nonce = [0_u8; NONCE_LEN];
        self.random
            .fill(&mut nonce)
            .map_err(|_error| CipherError::EncryptionFailed)?;
        let mut sealed = key.expose().as_bytes().to_vec();
        master
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut sealed,
            )
            .map_err(|_error| CipherError::EncryptionFailed)?;
        let mut ciphertext = nonce.to_vec();
        ciphertext.append(&mut sealed);
        Ok(ciphertext)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<PanelApiKey, CipherError> {
        let master = self.key()?;
        let (nonce, sealed) = ciphertext
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CipherError::Unreadable)?;
        let mut buffer = sealed.to_vec();
        let plain = master
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut buffer,
            )
            .map_err(|_error| CipherError::Unreadable)?;
        String::from_utf8(plain.to_vec())
            .map(PanelApiKey::new)
            .map_err(|_error| CipherError::Unreadable)
    }
}
