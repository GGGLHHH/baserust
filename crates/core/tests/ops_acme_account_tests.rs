//! 挑 ACME 账户。

use baserust_core::features::ops::{AcmeAccount, acme_account};

fn account(id: i64, kind: &str, email: &str) -> AcmeAccount {
    AcmeAccount {
        id,
        kind: kind.to_owned(),
        email: email.to_owned(),
    }
}

#[test]
fn the_earliest_lets_encrypt_account_is_used_unless_another_is_named() {
    let accounts = [
        account(1, "custom", "test@lab.local"),
        account(5, "letsencrypt", "b@x.com"),
        account(3, "letsencrypt", "a@x.com"),
    ];
    let chosen = |email| acme_account::choose(&accounts, email).map(|account| account.id);
    assert_eq!(chosen(""), Some(3));
    assert_eq!(chosen("Test@Lab.local"), Some(1), "any authority, any case");
    assert_eq!(chosen("b@x.com"), Some(5));
    // 指定的不在就是没有，不能悄悄换成别的账户去签。
    assert_eq!(chosen("gone@x.com"), None);
    assert_eq!(acme_account::choose(&accounts[..1], ""), None);
}
