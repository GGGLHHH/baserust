//! 面板设置：保存、密钥的去向、测试连接。

#![expect(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::significant_drop_tightening,
    clippy::unwrap_in_result,
    dead_code,
    reason = "测试代码：越界、取不到值就该让测试失败；锁粒度不影响生产；\
              共用的假件在这个文件里没有全用到"
)]

#[path = "ops_support/fake_access.rs"]
mod fake_access;
#[path = "ops_support/fake_panel.rs"]
mod fake_panel;

use std::sync::Arc;

use baserust_core::features::ops::{
    AcmeAccount, Actor, ApiKeyState, CLOUDFLARE_DNS_ACCOUNT, CloudflareCheck, CloudflareToken,
    DnsAccount, InMemoryPanelSettingsRepository, OpsError, PanelAccess, PanelApiKey, PanelError,
    PanelSettingsService, PanelSettingsUseCase as _, SystemClock, UpdatePanelSettingsInput,
};
use fake_access::{FakeCipher, FakeFactory};
use fake_panel::{FakeCloudflare, FakePanel};
use uuid::Uuid;

struct Setup {
    service: PanelSettingsService,
    cipher: Arc<FakeCipher>,
    factory: Arc<FakeFactory>,
}

fn setup(master_key: Option<u8>) -> Setup {
    let panel = Arc::new(FakePanel::new());
    let cipher = Arc::new(FakeCipher::new(master_key));
    let factory = Arc::new(FakeFactory::new(&panel));
    let access_cipher = Arc::clone(&cipher);
    let access_factory = Arc::clone(&factory);
    let access = PanelAccess::new(
        Arc::new(InMemoryPanelSettingsRepository::default()),
        access_cipher,
        access_factory,
        Arc::new(FakeCloudflare::default()),
    );
    Setup {
        service: PanelSettingsService::new(access, Arc::new(SystemClock)),
        cipher,
        factory,
    }
}

fn input(api_key: Option<&str>) -> UpdatePanelSettingsInput {
    UpdatePanelSettingsInput {
        address: "http://127.0.0.1:27086/entrance".to_owned(),
        trusted_certificate: String::new(),
        api_key: api_key.map(|key| PanelApiKey::new(key.to_owned())),
        cloudflare_token: None,
        https_check_host: String::new(),
        acme_account_email: String::new(),
        allowed_proxies: vec!["127.0.0.1:8868".to_owned()],
        actor: Actor {
            user_id: Uuid::from_u128(2),
            account: "owner".to_owned(),
        },
    }
}

#[tokio::test]
async fn an_unconfigured_system_shows_empty_settings() {
    let output = setup(Some(1))
        .service
        .get_settings()
        .await
        .expect("settings");
    assert_eq!(output.address, "");
    assert_eq!(output.api_key_state, ApiKeyState::Missing);
    assert_eq!(output.updated_at, None);
}

#[tokio::test]
async fn saved_settings_come_back_normalized_and_without_the_key() {
    let setup = setup(Some(1));
    setup
        .service
        .update_settings(input(Some("top-secret")))
        .await
        .expect("save");
    let output = setup.service.get_settings().await.expect("settings");
    assert_eq!(output.address, "http://127.0.0.1:27086");
    assert_eq!(output.https_check_host, "127.0.0.1");
    assert_eq!(output.allowed_proxies, ["http://127.0.0.1:8868"]);
    assert_eq!(output.api_key_state, ApiKeyState::Set);
    assert_eq!(output.updated_by_account.as_deref(), Some("owner"));
    assert!(!format!("{output:?}").contains("top-secret"));
}

#[test]
fn debug_output_never_contains_the_api_key() {
    assert!(!format!("{:?}", input(Some("top-secret"))).contains("top-secret"));
    assert_eq!(
        format!("{:?}", PanelApiKey::new("top-secret".to_owned())),
        "PanelApiKey(<redacted>)"
    );
}

#[tokio::test]
async fn omitting_the_api_key_keeps_the_stored_one() {
    let setup = setup(Some(1));
    setup
        .service
        .update_settings(input(Some("first")))
        .await
        .expect("save");
    setup
        .service
        .update_settings(input(None))
        .await
        .expect("save again");
    setup.service.test_connection().await.expect("connect");
    let connections = setup.factory.connections.lock().expect("connections");
    assert_eq!(connections[0].api_key.expose(), "first");
}

#[tokio::test]
async fn a_key_encrypted_under_another_master_key_reports_unreadable() {
    let setup = setup(Some(1));
    setup
        .service
        .update_settings(input(Some("first")))
        .await
        .expect("save");
    *setup.cipher.master_key.lock().expect("master key") = Some(2);

    let output = setup
        .service
        .get_settings()
        .await
        .expect("the page still opens");
    assert_eq!(output.api_key_state, ApiKeyState::Unreadable);
    assert_eq!(
        setup.service.test_connection().await,
        Err(OpsError::KeyUnreadable)
    );

    setup
        .service
        .update_settings(input(Some("second")))
        .await
        .expect("fill it again");
    setup.service.test_connection().await.expect("connect");
}

#[tokio::test]
async fn without_a_master_key_the_api_key_is_refused_but_the_rest_can_be_saved() {
    let setup = setup(None);
    assert_eq!(
        setup.service.update_settings(input(Some("key"))).await,
        Err(OpsError::MasterKeyMissing)
    );
    setup
        .service
        .update_settings(input(None))
        .await
        .expect("save the rest");
    assert_eq!(
        setup.service.test_connection().await,
        Err(OpsError::NotConfigured)
    );
}

#[tokio::test]
async fn unusable_input_is_rejected_and_nothing_is_saved() {
    let setup = setup(Some(1));
    let bad_address = UpdatePanelSettingsInput {
        address: "ftp://x".to_owned(),
        ..input(None)
    };
    let bad_host = UpdatePanelSettingsInput {
        https_check_host: "127.0.0.1:443".to_owned(),
        ..input(None)
    };
    let bad_proxy = UpdatePanelSettingsInput {
        allowed_proxies: vec!["127.0.0.1:0".to_owned()],
        ..input(None)
    };
    assert!(matches!(
        setup.service.update_settings(bad_address).await,
        Err(OpsError::InvalidPanelAddress(_))
    ));
    assert_eq!(
        setup.service.update_settings(bad_host).await,
        Err(OpsError::InvalidCheckHost)
    );
    assert!(matches!(
        setup.service.update_settings(bad_proxy).await,
        Err(OpsError::InvalidProxy { raw, .. }) if raw == "127.0.0.1:0"
    ));
    assert_eq!(
        setup
            .service
            .get_settings()
            .await
            .expect("settings")
            .address,
        ""
    );
}

#[tokio::test]
async fn the_connection_test_says_what_the_panel_is_missing() {
    let setup = setup(Some(1));
    setup
        .service
        .update_settings(input(Some("key")))
        .await
        .expect("save");
    let environment = setup
        .service
        .test_connection()
        .await
        .expect("connect")
        .environment;
    assert_eq!(environment.acme_account_email, "acme@1paneldev.com");
    assert_eq!(environment.site_group_id, 7);

    setup.factory.panel.state().accounts.clear();
    assert!(matches!(
        setup.service.test_connection().await,
        Err(OpsError::Panel(PanelError::NotReady(reason))) if reason.contains("ACME")
    ));
    if let Some(open_resty) = &mut setup.factory.panel.state().open_resty {
        "Stopped".clone_into(&mut open_resty.status);
    }
    assert!(matches!(
        setup.service.test_connection().await,
        Err(OpsError::Panel(PanelError::NotReady(reason))) if reason.contains("Stopped")
    ));
    setup.factory.panel.state().open_resty = None;
    assert!(matches!(
        setup.service.test_connection().await,
        Err(OpsError::Panel(PanelError::NotReady(reason))) if reason.contains("应用商店")
    ));
}

fn https_input(trusted_certificate: &str) -> UpdatePanelSettingsInput {
    UpdatePanelSettingsInput {
        address: "https://127.0.0.1:27086".to_owned(),
        trusted_certificate: trusted_certificate.to_owned(),
        ..input(Some("key"))
    }
}

#[tokio::test]
async fn the_trusted_certificate_is_stored_normalized_and_used_to_connect() {
    let setup = setup(Some(1));
    let output = setup
        .service
        .update_settings(https_input(&vec!["AB"; 32].join(":")))
        .await
        .expect("save");
    assert_eq!(output.trusted_certificate, "ab".repeat(32));
    let stored = setup.service.get_settings().await.expect("settings");
    assert_eq!(stored.trusted_certificate, "ab".repeat(32));
    setup.service.test_connection().await.expect("connect");

    setup
        .service
        .update_settings(https_input(" "))
        .await
        .expect("stop trusting it");
    setup.service.test_connection().await.expect("connect");

    let connections = setup.factory.connections.lock().expect("connections");
    let trusted: Vec<Option<String>> = connections
        .iter()
        .map(|connection| {
            connection
                .trusted_certificate
                .map(|fingerprint| fingerprint.to_string())
        })
        .collect();
    assert_eq!(trusted, [Some("ab".repeat(32)), None]);
}

/// 明文连接没有证书：留着指纹会让人以为连接是受保护的。
#[tokio::test]
async fn a_plain_http_address_drops_the_trusted_certificate() {
    let setup = setup(Some(1));
    let output = setup
        .service
        .update_settings(UpdatePanelSettingsInput {
            trusted_certificate: "ab".repeat(32),
            ..input(None)
        })
        .await
        .expect("save");
    assert_eq!(output.trusted_certificate, "");
}

/// 写错了不能当成没填：那会悄悄退回另一种校验方式。
#[tokio::test]
async fn a_malformed_fingerprint_is_refused_and_nothing_is_saved() {
    let setup = setup(Some(1));
    assert_eq!(
        setup.service.update_settings(https_input("abcd")).await,
        Err(OpsError::InvalidCertificateFingerprint)
    );
    let stored = setup.service.get_settings().await.expect("settings");
    assert_eq!(stored.address, "");
}

#[tokio::test]
async fn reading_the_certificate_uses_the_given_address_and_saves_nothing() {
    let setup = setup(Some(1));
    assert_eq!(
        setup.service.read_certificate("https://panel:26/x").await,
        Ok("1a".repeat(32))
    );
    assert_eq!(
        setup.service.read_certificate("http://panel:26").await,
        Err(OpsError::AddressNotHttps)
    );
    assert!(matches!(
        setup.service.read_certificate("ftp://panel").await,
        Err(OpsError::InvalidPanelAddress(_))
    ));
    let stored = setup.service.get_settings().await.expect("settings");
    assert_eq!(
        (stored.address, stored.trusted_certificate),
        Default::default()
    );
}

/// 指定了账户就用它签；指定的不在面板里，要说清楚是哪个，不能悄悄换成别的。
#[tokio::test]
async fn a_named_acme_account_is_the_one_that_is_used() {
    let setup = setup(Some(1));
    setup.factory.panel.state().accounts.push(AcmeAccount {
        id: 42,
        kind: "custom".to_owned(),
        email: "lab@x.com".to_owned(),
    });
    let save = |email: &str| {
        setup.service.update_settings(UpdatePanelSettingsInput {
            acme_account_email: email.to_owned(),
            ..input(Some("key"))
        })
    };
    let output = save("  lab@x.com ").await.expect("saved");
    assert_eq!(output.acme_account_email, "lab@x.com");
    let environment = setup
        .service
        .test_connection()
        .await
        .expect("connected")
        .environment;
    assert_eq!(environment.acme_account_id, 42);

    save("gone@x.com").await.expect("saved");
    assert!(matches!(
        setup.service.test_connection().await,
        Err(OpsError::Panel(PanelError::NotReady(reason))) if reason.contains("gone@x.com")
    ));

    save("").await.expect("saved");
    let default = setup
        .service
        .test_connection()
        .await
        .expect("connected")
        .environment;
    assert_ne!(default.acme_account_id, 42);
}

// ---- Cloudflare API Token

fn with_cloudflare(api_key: Option<&str>, token: &str) -> UpdatePanelSettingsInput {
    UpdatePanelSettingsInput {
        cloudflare_token: Some(CloudflareToken::new(token.to_owned())),
        ..input(api_key)
    }
}

#[tokio::test]
async fn the_cloudflare_token_is_stored_encrypted_and_only_its_state_is_shown() {
    let setup = setup(Some(1));
    let output = setup
        .service
        .update_settings(input(Some("key")))
        .await
        .expect("save");
    assert_eq!(output.cloudflare_token_state, ApiKeyState::Missing);
    let output = setup
        .service
        .update_settings(with_cloudflare(Some("key"), "cf-token"))
        .await
        .expect("save");
    assert_eq!(output.cloudflare_token_state, ApiKeyState::Set);
    assert!(!format!("{output:?}").contains("cf-token"));

    // 留空 = 沿用。
    let output = setup
        .service
        .update_settings(input(None))
        .await
        .expect("save again");
    assert_eq!(output.cloudflare_token_state, ApiKeyState::Set);

    *setup.cipher.master_key.lock().expect("master key") = Some(2);
    let output = setup.service.get_settings().await.expect("settings");
    assert_eq!(output.cloudflare_token_state, ApiKeyState::Unreadable);
}

#[tokio::test]
async fn without_a_master_key_the_cloudflare_token_is_refused() {
    let setup = setup(None);
    assert_eq!(
        setup
            .service
            .update_settings(with_cloudflare(None, "cf-token"))
            .await,
        Err(OpsError::MasterKeyMissing)
    );
}

#[tokio::test]
async fn the_connection_test_checks_a_saved_cloudflare_token() {
    let setup = setup(Some(1));
    setup
        .service
        .update_settings(input(Some("key")))
        .await
        .expect("save");
    let report = setup.service.test_connection().await.expect("connect");
    assert_eq!(report.cloudflare, CloudflareCheck::NotConfigured);

    setup
        .service
        .update_settings(with_cloudflare(None, "cf-token"))
        .await
        .expect("save");
    let report = setup.service.test_connection().await.expect("connect");
    assert_eq!(report.cloudflare, CloudflareCheck::Verified);

    setup
        .service
        .update_settings(with_cloudflare(None, "revoked"))
        .await
        .expect("save");
    assert!(matches!(
        setup.service.test_connection().await,
        Err(OpsError::Cloudflare(reason)) if reason.contains("Invalid API Token")
    ));
}

#[tokio::test]
async fn saving_a_new_cloudflare_token_updates_the_panels_dns_account() {
    let setup = setup(Some(1));
    setup
        .service
        .update_settings(input(Some("key")))
        .await
        .expect("save");
    {
        let mut state = setup.factory.panel.state();
        state.dns_accounts.push(DnsAccount {
            id: 77,
            name: CLOUDFLARE_DNS_ACCOUNT.to_owned(),
            kind: "CloudFlare".to_owned(),
        });
        state.dns_tokens.insert(77, "old-token".to_owned());
    }
    setup
        .service
        .update_settings(with_cloudflare(None, "new-token"))
        .await
        .expect("save");
    // 面板续期证书用的是账户里存的 Token:换了就要跟着换,不能等下一批。
    assert_eq!(
        setup
            .factory
            .panel
            .state()
            .dns_tokens
            .get(&77)
            .map(String::as_str),
        Some("new-token")
    );
}

#[tokio::test]
async fn saving_a_cloudflare_token_creates_no_account_and_does_not_need_the_panel() {
    let setup = setup(Some(1));
    setup
        .service
        .update_settings(with_cloudflare(Some("key"), "cf-token"))
        .await
        .expect("save");
    assert!(setup.factory.panel.state().dns_accounts.is_empty());

    setup.factory.panel.state().is_dead = true;
    let output = setup
        .service
        .update_settings(with_cloudflare(None, "another-token"))
        .await
        .expect("a panel that is down does not stop saving");
    assert_eq!(output.cloudflare_token_state, ApiKeyState::Set);
}
