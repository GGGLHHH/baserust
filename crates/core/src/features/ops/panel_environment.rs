use super::acme_account;

use super::{HostingPanel, PanelError};

/// 开跑前确认过的面板条件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelEnvironment {
    pub http_port: u16,
    pub https_port: u16,
    pub acme_account_id: i64,
    pub acme_account_email: String,
    pub site_group_id: i64,
}

impl PanelEnvironment {
    /// 缺了哪个条件就说清楚该去面板做什么。
    pub async fn inspect(
        panel: &dyn HostingPanel,
        acme_account_email: &str,
    ) -> Result<Self, PanelError> {
        let open_resty = panel.open_resty().await?.ok_or_else(|| {
            PanelError::NotReady("面板里还没有安装 OpenResty，请先到「应用商店」安装".to_owned())
        })?;
        if open_resty.status != "Running" {
            return Err(PanelError::NotReady(format!(
                "OpenResty 没有在运行（当前状态：{}），请先在面板里启动它",
                open_resty.status
            )));
        }
        let accounts = panel.acme_accounts().await?;
        let account = acme_account::choose(&accounts, acme_account_email).ok_or_else(|| {
            PanelError::NotReady(if acme_account_email.is_empty() {
                "面板里没有 Let's Encrypt 的 ACME 账户，请先在「证书 -> ACME 账户」里创建"
                    .to_owned()
            } else {
                format!(
                    "面板里没有邮箱为 {acme_account_email} 的 ACME 账户，请到「证书 -> ACME \
                     账户」核对"
                )
            })
        })?;
        let groups = panel.site_groups().await?;
        let group = groups
            .iter()
            .find(|group| group.is_default)
            .or_else(|| groups.first())
            .ok_or_else(|| PanelError::NotReady("面板里没有网站分组".to_owned()))?;
        Ok(Self {
            http_port: open_resty.http_port,
            https_port: open_resty.https_port,
            acme_account_id: account.id,
            acme_account_email: account.email.clone(),
            site_group_id: group.id,
        })
    }
}
