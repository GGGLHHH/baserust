//! 面板密钥的加密。

use baserust::features::ops::{AesGcmSecretCipher, CipherError, PanelApiKey, SecretCipher as _};

fn cipher(master_key: u8) -> AesGcmSecretCipher {
    AesGcmSecretCipher::try_new(Some(&[master_key; 32])).expect("cipher")
}

fn api_key() -> PanelApiKey {
    PanelApiKey::new("top-secret".to_owned())
}

#[test]
fn encrypting_twice_gives_different_ciphertext_and_both_decrypt() {
    let cipher = cipher(1);
    let first = cipher.encrypt(&api_key()).expect("encrypt");
    let second = cipher.encrypt(&api_key()).expect("encrypt");
    assert_ne!(first, second);
    for ciphertext in [first, second] {
        assert!(!ciphertext.windows(10).any(|window| window == b"top-secret"));
        assert_eq!(cipher.decrypt(&ciphertext), Ok(api_key()));
    }
}

#[test]
fn a_tampered_truncated_or_foreign_ciphertext_is_unreadable() {
    let ciphertext = cipher(1).encrypt(&api_key()).expect("encrypt");
    assert_eq!(cipher(2).decrypt(&ciphertext), Err(CipherError::Unreadable));
    let mut tampered = ciphertext.clone();
    *tampered.last_mut().expect("a byte") ^= 1;
    assert_eq!(cipher(1).decrypt(&tampered), Err(CipherError::Unreadable));
    for broken in [&[][..], &ciphertext[..12], &ciphertext[..20]] {
        assert_eq!(cipher(1).decrypt(broken), Err(CipherError::Unreadable));
    }
}

#[test]
fn without_a_master_key_both_directions_say_so() {
    let cipher = AesGcmSecretCipher::try_new(None).expect("cipher");
    assert_eq!(
        cipher.encrypt(&api_key()),
        Err(CipherError::MasterKeyMissing)
    );
    assert_eq!(cipher.decrypt(&[0; 40]), Err(CipherError::MasterKeyMissing));
}
