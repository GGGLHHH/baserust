//! 把面板的模糊查询收成精确的答案。预览和执行共用，两边看到的现状才是同一个。

use std::collections::HashSet;

use super::{Certificate, DomainName, PanelSite, SiteDomain};

use super::{HostingPanel, PanelError};

/// 说明里最多列几个域名，再多就写「等 N 个」。
const BRIEF_LIMIT: usize = 3;

/// 现在挂着某个域名的一个网站。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    pub site: PanelSite,
    /// 这个域名在网站上的条目。
    pub entries: Vec<SiteDomain>,
    /// 同一个网站上的其它域名。
    pub others: Vec<String>,
}

/// 一个网站可以挂多个域名，所以按域名条目精确比对，不能只看网站显示的主域名。
pub(crate) async fn holders(
    panel: &dyn HostingPanel,
    domain: &str,
) -> Result<Vec<Holder>, PanelError> {
    let mut found = Vec::new();
    for site in panel.sites(domain).await? {
        let (entries, rest): (Vec<_>, Vec<_>) = panel
            .site_domains(site.id)
            .await?
            .into_iter()
            .partition(|entry| entry.domain.eq_ignore_ascii_case(domain));
        if entries.is_empty() {
            continue;
        }
        let mut others: Vec<String> = Vec::new();
        for entry in rest {
            let name = entry.domain.to_lowercase();
            if !others.contains(&name) {
                others.push(name);
            }
        }
        found.push(Holder {
            site,
            entries,
            others,
        });
    }
    Ok(found)
}

/// 「只含这一个域名」的证书记录，从旧到新。
pub(crate) async fn exact_certificates(
    panel: &dyn HostingPanel,
    domain: &DomainName,
) -> Result<Vec<Certificate>, PanelError> {
    let mut certificates: Vec<Certificate> = panel
        .certificates(domain.as_str())
        .await?
        .into_iter()
        .filter(|certificate| certificate.covers_only(domain))
        .collect();
    certificates.sort_by_key(|certificate| certificate.id);
    Ok(certificates)
}

/// 合并证书：不止含一个域名，且含有这些域名之一。
pub(crate) async fn shared_certificates(
    panel: &dyn HostingPanel,
    domains: &HashSet<&str>,
) -> Result<Vec<Certificate>, PanelError> {
    Ok(panel
        .certificates("")
        .await?
        .into_iter()
        .filter(|certificate| {
            let names = certificate.names();
            names.len() > 1 && names.iter().any(|name| domains.contains(name.as_str()))
        })
        .collect())
}

/// 合并证书里还离不开它的域名：既不在 `done` 里，也还没有独立的网站和证书。
pub(crate) async fn unsettled(
    panel: &dyn HostingPanel,
    certificate: &Certificate,
    done: &HashSet<&str>,
) -> Result<Vec<String>, PanelError> {
    let mut pending = Vec::new();
    for name in certificate.names() {
        if !done.contains(name.as_str()) && !stands_alone(panel, &name).await? {
            pending.push(name);
        }
    }
    Ok(pending)
}

/// 已经有了独立的网站，而且绑的是只含它自己的证书。
async fn stands_alone(panel: &dyn HostingPanel, name: &str) -> Result<bool, PanelError> {
    let holders = holders(panel, name).await?;
    let [holder] = holders.as_slice() else {
        return Ok(false);
    };
    if !holder.others.is_empty() {
        return Ok(false);
    }
    let https = panel.site_https(holder.site.id).await?;
    Ok(https
        .certificate
        .is_some_and(|certificate| certificate.names() == [name]))
}

pub(crate) fn brief(names: &[String]) -> String {
    let shown = names
        .iter()
        .take(BRIEF_LIMIT)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("、");
    if names.len() > BRIEF_LIMIT {
        format!("{shown} 等 {} 个域名", names.len())
    } else {
        shown
    }
}
