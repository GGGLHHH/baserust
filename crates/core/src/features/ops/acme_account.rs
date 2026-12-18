//! 用哪个 ACME 账户签证书。

/// 面板里的一个 ACME 账户。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeAccount {
    pub id: i64,
    /// 签发机构，例如 `letsencrypt`。
    pub kind: String,
    pub email: String,
}

/// 指定了邮箱就只认那个账户，哪家机构的都行；`email` 为空时用最早建的 Let's Encrypt 账户。
#[must_use]
pub fn choose<'a>(accounts: &'a [AcmeAccount], email: &str) -> Option<&'a AcmeAccount> {
    accounts
        .iter()
        .filter(|account| {
            if email.is_empty() {
                account.kind == "letsencrypt"
            } else {
                account.email.eq_ignore_ascii_case(email)
            }
        })
        .min_by_key(|account| account.id)
}
