//! 面板里批量建站用的那个 Cloudflare DNS 账户:找、建、跟着 Token 更新。
//!
//! 面板续期证书时用的是账户里存的 Token,所以 Token 一换,账户要尽快跟着换(保存设置时、提交批次时各做一次)。

use super::{CLOUDFLARE_DNS_ACCOUNT, CloudflareToken, HostingPanel, OpsError, PanelError};

/// 面板里那个账户的编号;还没建过为空。
pub(crate) async fn find_account(panel: &dyn HostingPanel) -> Result<Option<i64>, PanelError> {
    Ok(panel
        .dns_accounts()
        .await?
        .into_iter()
        .find(|account| account.name == CLOUDFLARE_DNS_ACCOUNT)
        .map(|account| account.id))
}

/// 确保有那个账户、授权是现在的 Token,返回它的编号。
pub(crate) async fn ensure_account(
    panel: &dyn HostingPanel,
    token: &CloudflareToken,
    existing: Option<i64>,
) -> Result<i64, OpsError> {
    if let Some(id) = existing {
        panel
            .update_cloudflare_dns_account(id, CLOUDFLARE_DNS_ACCOUNT, token)
            .await?;
        return Ok(id);
    }
    panel
        .create_cloudflare_dns_account(CLOUDFLARE_DNS_ACCOUNT, token)
        .await?;
    find_account(panel).await?.ok_or_else(|| {
        OpsError::Panel(PanelError::Rejected(
            "面板收下了新建 DNS 账户的请求,但账户列表里没有它".to_owned(),
        ))
    })
}

/// 账户已经在的话,把授权换成这个 Token。不新建:还没走过 CDN 的系统用不着它。
pub(crate) async fn refresh_account(
    panel: &dyn HostingPanel,
    token: &CloudflareToken,
) -> Result<(), OpsError> {
    if let Some(id) = find_account(panel).await? {
        panel
            .update_cloudflare_dns_account(id, CLOUDFLARE_DNS_ACCOUNT, token)
            .await?;
    }
    Ok(())
}
