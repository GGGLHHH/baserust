/// 面板里的一个网站。一个网站可以挂多个域名，`primary_domain` 只是列表里显示的那个。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelSite {
    pub id: i64,
    pub primary_domain: String,
    /// 网站的目录名，面板内唯一。
    pub alias: String,
}

impl PanelSite {
    /// 给人看的名字。
    #[must_use]
    pub fn label(&self) -> &str {
        if self.primary_domain.is_empty() {
            &self.alias
        } else {
            &self.primary_domain
        }
    }
}

/// 网站上挂着的一个域名条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteDomain {
    pub id: i64,
    pub domain: String,
}
