//! 内存里的假面板，行为照 `scripts/1panel-batch-site/tests/fake_panel.py`：那份是对着真面板核过的。
//! 带故障注入，只给测试用。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use baserust_core::features::ops::{
    AcmeAccount, BatchPacer, CdnError, Certificate, CertificateChallenge, CertificateStatus,
    Cloudflare, CloudflareToken, DnsAccount, DomainName, HostingPanel, HttpsProbe, NewProxySite,
    OpenRestyState, PanelError, PanelSite, Pause, ProbeError, RealIp, SiteDomain, SiteGroup,
    SiteHttps,
};
use time::macros::datetime;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::task;

pub(crate) const NOW: OffsetDateTime = datetime!(2026-12-08 12:00 UTC);
const FAR_FUTURE: OffsetDateTime = datetime!(2099-01-01 00:00 UTC);

/// 一次证书申请会怎么收场。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertPlan {
    Ok,
    Fail,
    /// 一直停在申请中。
    Hang,
    /// 面板收下请求，却始终不开始。
    Never,
}

#[derive(Debug, Clone)]
pub(crate) struct FakeCert {
    pub(crate) record: Certificate,
    polls_left: u32,
    plan: CertPlan,
    /// 下一次查询仍返回旧状态，然后才变成申请中。
    lazy: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct FakeSite {
    pub(crate) site: PanelSite,
    pub(crate) domains: Vec<SiteDomain>,
    pub(crate) proxy: String,
    pub(crate) http_port: u16,
    pub(crate) group_id: i64,
    /// 绑着的证书编号；没开 HTTPS 时为空。
    pub(crate) certificate_id: Option<i64>,
    pub(crate) presence: Presence,
}

/// 真面板接受请求后要过一会儿才生效。数字是还要查几次列表。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presence {
    Listed,
    AppearsIn(u32),
    GoneIn(u32),
}

impl FakeSite {
    /// 还算不算数：已经接受删除的不算。
    pub(crate) const fn is_live(&self) -> bool {
        !matches!(self.presence, Presence::GoneIn(_))
    }

    const fn is_listed(&self) -> bool {
        !matches!(self.presence, Presence::AppearsIn(_))
    }

    const fn step(&mut self) {
        self.presence = match self.presence {
            Presence::AppearsIn(left) if left > 1 => Presence::AppearsIn(left - 1),
            Presence::GoneIn(left) => Presence::GoneIn(left.saturating_sub(1)),
            Presence::AppearsIn(_) | Presence::Listed => Presence::Listed,
        };
    }
}

/// 撤下网站或域名时网络出的岔子。面板那边都已经照做了。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum RemovalFault {
    #[default]
    None,
    /// 应答在路上丢了。
    LostReply,
    /// 删网站的应答收到了，下一次查网站列表断线。
    ListingFails,
    /// 照做了，但从这一刻起面板再也连不上。
    PanelDies,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Creation {
    Site,
    Certificate,
}

#[derive(Debug, Default)]
pub(crate) struct State {
    pub(crate) certs: Vec<FakeCert>,
    pub(crate) sites: Vec<FakeSite>,
    pub(crate) cert_plans: BTreeMap<String, VecDeque<CertPlan>>,
    pub(crate) cert_polls: BTreeMap<String, u32>,
    pub(crate) polls: u32,
    pub(crate) lazy_obtain: bool,
    pub(crate) site_errors: BTreeMap<String, String>,
    pub(crate) site_delete_errors: BTreeMap<String, String>,
    pub(crate) detach_errors: BTreeMap<String, String>,
    pub(crate) rename_error: Option<String>,
    pub(crate) removal_fault: RemovalFault,
    listing_is_broken: bool,
    /// 一个请求都不应答了。
    pub(crate) is_dead: bool,
    /// 这些请求做成了，但应答丢了。
    pub(crate) lost_replies: BTreeSet<Creation>,
    /// 查全部网站时面板明确拒绝。
    pub(crate) full_listing_error: Option<String>,
    /// 查全部网站时先断线这么多次。
    pub(crate) full_listing_blips: u32,
    /// 查证书时先断线这么多次。
    pub(crate) certificate_blips: u32,
    /// 删站、建站被接受后，要查几次列表才生效。
    pub(crate) site_lag: u32,
    /// 这些域名的任何请求都当作连接断开。
    pub(crate) crash: BTreeSet<String>,
    pub(crate) requested: usize,
    pub(crate) reapplied: usize,
    /// 改动面板的请求总数。
    pub(crate) writes: usize,
    pub(crate) max_applying: usize,
    pub(crate) max_site_concurrency: usize,
    pub(crate) open_resty: Option<OpenRestyState>,
    pub(crate) accounts: Vec<AcmeAccount>,
    pub(crate) dns_accounts: Vec<DnsAccount>,
    /// 每个 DNS 账户存着的 Token 明文(只有假面板看得到)。
    pub(crate) dns_tokens: BTreeMap<i64, String>,
    /// 各网站的「获取真实 IP」设置。
    pub(crate) real_ip: BTreeMap<i64, RealIp>,
    /// 开真实 IP 时面板明确拒绝。
    pub(crate) real_ip_error: Option<String>,
    active_site_calls: usize,
    last_id: i64,
    stamp: u32,
}

pub(crate) struct FakePanel {
    state: Mutex<State>,
    /// 建站请求处理到一半时做这件事。
    pub(crate) on_create: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

fn lost() -> PanelError {
    PanelError::Unreachable("timed out".to_owned())
}

fn rejected(message: &str) -> PanelError {
    PanelError::Rejected(message.to_owned())
}

impl State {
    fn removal_reply(&mut self) -> Result<(), PanelError> {
        match self.removal_fault {
            RemovalFault::None | RemovalFault::ListingFails => Ok(()),
            RemovalFault::LostReply => Err(lost()),
            RemovalFault::PanelDies => {
                self.is_dead = true;
                Err(lost())
            }
        }
    }

    const fn new_id(&mut self) -> i64 {
        self.last_id += 1;
        self.last_id
    }

    fn tick(&mut self) -> String {
        self.stamp += 1;
        format!("stamp-{}", self.stamp)
    }

    fn check_connection(&self, text: &str) -> Result<(), PanelError> {
        if self.is_dead {
            return Err(lost());
        }
        if self
            .crash
            .iter()
            .any(|domain| text.contains(domain.as_str()))
        {
            return Err(PanelError::Unreachable("connection reset by peer".into()));
        }
        Ok(())
    }

    fn cert_mut(&mut self, id: i64) -> Result<&mut FakeCert, PanelError> {
        self.certs
            .iter_mut()
            .find(|cert| cert.record.id == id)
            .ok_or_else(|| rejected("record not found"))
    }

    fn start(&mut self, id: i64) {
        let domain = self
            .cert_mut(id)
            .expect("cert")
            .record
            .primary_domain
            .clone();
        let plan = self
            .cert_plans
            .get_mut(&domain)
            .and_then(|plans| {
                // 只剩最后一个就一直沿用它。
                if plans.len() > 1 {
                    plans.pop_front()
                } else {
                    plans.front().copied()
                }
            })
            .unwrap_or(CertPlan::Ok);
        let polls = self.cert_polls.get(&domain).copied().unwrap_or(self.polls);
        let starting = self.cert_mut(id).expect("cert");
        starting.record.status = CertificateStatus::Applying;
        starting.record.message.clear();
        starting.plan = plan;
        starting.polls_left = polls;
        let applying = self
            .certs
            .iter()
            .filter(|cert| cert.record.status == CertificateStatus::Applying)
            .count();
        self.max_applying = self.max_applying.max(applying);
    }

    fn advance(&mut self, id: i64) {
        let stamp = self.tick();
        let cert = self.cert_mut(id).expect("cert");
        if cert.record.status != CertificateStatus::Applying || cert.plan == CertPlan::Hang {
            return;
        }
        cert.polls_left = cert.polls_left.saturating_sub(1);
        if cert.polls_left > 0 {
            return;
        }
        if cert.plan == CertPlan::Fail {
            cert.record.status = CertificateStatus::Failed;
            cert.record.message = format!(
                "acme: error: 403 :: unauthorized :: {}",
                cert.record.primary_domain
            );
        } else {
            cert.record.status = CertificateStatus::Ready;
            cert.record.expires_at = Some(FAR_FUTURE);
            cert.record.pem = format!("PEM-{}", cert.record.primary_domain);
        }
        cert.record.updated_at = stamp;
    }
}

impl FakePanel {
    pub(crate) fn new() -> Self {
        Self {
            on_create: Mutex::new(None),
            state: Mutex::new(State {
                polls: 2,
                open_resty: Some(OpenRestyState {
                    status: "Running".to_owned(),
                    http_port: 8080,
                    https_port: 8443,
                }),
                accounts: vec![
                    AcmeAccount {
                        id: 2,
                        kind: "custom".to_owned(),
                        email: "lab@1panel-lab.test".to_owned(),
                    },
                    AcmeAccount {
                        id: 1,
                        kind: "letsencrypt".to_owned(),
                        email: "acme@1paneldev.com".to_owned(),
                    },
                ],
                ..State::default()
            }),
        }
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("panel state")
    }

    pub(crate) fn plan(&self, domain: &str, plans: &[CertPlan]) {
        self.state()
            .cert_plans
            .insert(domain.to_owned(), plans.iter().copied().collect());
    }

    pub(crate) fn add_cert(&self, names: &[&str], status: CertificateStatus) -> i64 {
        let mut state = self.state();
        let id = state.new_id();
        let updated_at = state.tick();
        let primary = names.first().expect("a primary domain");
        state.certs.push(FakeCert {
            record: Certificate {
                id,
                primary_domain: (*primary).to_owned(),
                other_domains: names.iter().skip(1).copied().collect::<Vec<_>>().join(","),
                status,
                message: String::new(),
                expires_at: Some(FAR_FUTURE),
                updated_at,
                pem: format!("PEM-{primary}"),
                acme_account_id: 1,
                challenge: CertificateChallenge::Http,
            },
            polls_left: 2,
            plan: CertPlan::Ok,
            lazy: false,
        });
        id
    }

    pub(crate) fn add_site(
        &self,
        alias: &str,
        domains: &[&str],
        certificate_id: Option<i64>,
    ) -> i64 {
        let mut state = self.state();
        let id = state.new_id();
        let domains: Vec<SiteDomain> = domains
            .iter()
            .map(|domain| SiteDomain {
                id: state.new_id(),
                domain: (*domain).to_owned(),
            })
            .collect();
        state.sites.push(FakeSite {
            site: PanelSite {
                id,
                primary_domain: domains.first().expect("a domain").domain.clone(),
                alias: alias.to_owned(),
            },
            domains,
            proxy: "http://old-backend:1".to_owned(),
            http_port: 80,
            group_id: 1,
            certificate_id,
            presence: Presence::Listed,
        });
        id
    }

    /// 一个挂着多个域名的网站，绑着一张含这些域名的合并证书。
    pub(crate) fn add_shared_site(&self, domains: &[&str]) -> i64 {
        let certificate = self.add_cert(domains, CertificateStatus::Ready);
        self.add_site(
            domains.first().expect("a domain"),
            domains,
            Some(certificate),
        )
    }
}

#[async_trait]
impl HostingPanel for FakePanel {
    async fn open_resty(&self) -> Result<Option<OpenRestyState>, PanelError> {
        Ok(self.state().open_resty.clone())
    }

    async fn acme_accounts(&self) -> Result<Vec<AcmeAccount>, PanelError> {
        Ok(self.state().accounts.clone())
    }

    async fn site_groups(&self) -> Result<Vec<SiteGroup>, PanelError> {
        Ok(vec![
            SiteGroup {
                id: 4,
                is_default: false,
            },
            SiteGroup {
                id: 7,
                is_default: true,
            },
        ])
    }

    async fn sites(&self, name: &str) -> Result<Vec<PanelSite>, PanelError> {
        let mut state = self.state();
        state.check_connection(name)?;
        if name.is_empty()
            && let Some(message) = &state.full_listing_error
        {
            return Err(rejected(message));
        }
        if name.is_empty() && state.full_listing_blips > 0 {
            state.full_listing_blips -= 1;
            return Err(lost());
        }
        if mem::take(&mut state.listing_is_broken) {
            return Err(lost());
        }
        for entry in &mut state.sites {
            entry.step();
        }
        state
            .sites
            .retain(|entry| entry.presence != Presence::GoneIn(0));
        Ok(state
            .sites
            .iter()
            .filter(|entry| entry.is_listed())
            .filter(|entry| {
                entry.site.primary_domain.contains(name)
                    || entry
                        .domains
                        .iter()
                        .any(|domain| domain.domain.contains(name))
            })
            .map(|entry| entry.site.clone())
            .collect())
    }

    async fn site_domains(&self, site_id: i64) -> Result<Vec<SiteDomain>, PanelError> {
        let state = self.state();
        state.check_connection("")?;
        state
            .sites
            .iter()
            .find(|entry| entry.site.id == site_id)
            .map(|entry| entry.domains.clone())
            .ok_or_else(|| rejected("record not found"))
    }

    async fn create_proxy_site(&self, request: NewProxySite) -> Result<(), PanelError> {
        {
            let mut state = self.state();
            state.writes += 1;
            state.active_site_calls += 1;
            state.max_site_concurrency = state.max_site_concurrency.max(state.active_site_calls);
        }
        for _ in 0..3 {
            task::yield_now().await;
        }
        if let Some(hook) = self.on_create.lock().expect("hook").as_ref() {
            hook();
        }
        let mut state = self.state();
        state.active_site_calls -= 1;
        let domain = request.domain.as_str().to_owned();
        state.check_connection(&domain)?;
        let lag = state.site_lag;
        if let Some(message) = state.site_errors.get(&domain) {
            return Err(rejected(message));
        }
        if state
            .sites
            .iter()
            .any(|entry| entry.is_live() && entry.domains.iter().any(|held| held.domain == domain))
        {
            return Err(rejected("The domain name is already used by the website"));
        }
        if state
            .sites
            .iter()
            .any(|entry| entry.is_live() && entry.site.alias == request.alias)
        {
            return Err(rejected("Alias already exists"));
        }
        if !state.certs.iter().any(|cert| {
            cert.record.id == request.certificate_id
                && cert.record.status == CertificateStatus::Ready
        }) {
            return Err(rejected("ErrSSLValid"));
        }
        let id = state.new_id();
        let domain_id = state.new_id();
        state.sites.push(FakeSite {
            site: PanelSite {
                id,
                primary_domain: domain.clone(),
                alias: request.alias,
            },
            domains: vec![SiteDomain {
                id: domain_id,
                domain,
            }],
            proxy: request.proxy.as_str().to_owned(),
            http_port: request.http_port,
            group_id: request.group_id,
            certificate_id: Some(request.certificate_id),
            presence: if lag == 0 {
                Presence::Listed
            } else {
                Presence::AppearsIn(lag)
            },
        });
        if state.lost_replies.contains(&Creation::Site) {
            return Err(lost());
        }
        Ok(())
    }

    async fn delete_site(&self, site_id: i64) -> Result<(), PanelError> {
        let mut state = self.state();
        state.writes += 1;
        let index = state
            .sites
            .iter()
            .position(|entry| entry.site.id == site_id)
            .ok_or_else(|| rejected("record not found"))?;
        let primary = state.sites[index].site.primary_domain.clone();
        if let Some(message) = state.site_delete_errors.get(&primary) {
            return Err(rejected(message));
        }
        if state.site_lag == 0 {
            state.sites.remove(index);
        } else {
            let lag = state.site_lag + 1;
            state.sites[index].presence = Presence::GoneIn(lag);
        }
        state.listing_is_broken = state.removal_fault == RemovalFault::ListingFails;
        state.removal_reply()
    }

    async fn detach_domain(&self, site_domain_id: i64) -> Result<(), PanelError> {
        let mut state = self.state();
        state.writes += 1;
        let errors = state.detach_errors.clone();
        for entry in &mut state.sites {
            if let Some(index) = entry
                .domains
                .iter()
                .position(|held| held.id == site_domain_id)
            {
                if let Some(message) = errors.get(&entry.domains[index].domain) {
                    return Err(rejected(message));
                }
                if entry.domains.len() == 1 {
                    return Err(rejected("can not delete last domain"));
                }
                // 真面板：摘掉主域名后，网站显示的主域名不会跟着变。
                entry.domains.remove(index);
                return state.removal_reply();
            }
        }
        Err(rejected("record not found"))
    }

    async fn rename_site(&self, site_id: i64, primary_domain: &str) -> Result<(), PanelError> {
        let mut state = self.state();
        state.writes += 1;
        if let Some(message) = &state.rename_error {
            return Err(rejected(message));
        }
        let entry = state
            .sites
            .iter_mut()
            .find(|entry| entry.site.id == site_id)
            .ok_or_else(|| rejected("record not found"))?;
        primary_domain.clone_into(&mut entry.site.primary_domain);
        Ok(())
    }

    async fn site_https(&self, site_id: i64) -> Result<SiteHttps, PanelError> {
        let state = self.state();
        let bound = state
            .sites
            .iter()
            .find(|entry| entry.site.id == site_id)
            .ok_or_else(|| rejected("record not found"))?
            .certificate_id;
        Ok(SiteHttps {
            certificate: state
                .certs
                .iter()
                .find(|cert| Some(cert.record.id) == bound)
                .map(|cert| cert.record.clone()),
        })
    }

    async fn certificates(&self, domain: &str) -> Result<Vec<Certificate>, PanelError> {
        let state = self.state();
        state.check_connection(domain)?;
        Ok(state
            .certs
            .iter()
            .filter(|cert| {
                cert.record.primary_domain.contains(domain)
                    || cert.record.other_domains.contains(domain)
            })
            .map(|cert| cert.record.clone())
            .collect())
    }

    async fn certificate(&self, id: i64) -> Result<Certificate, PanelError> {
        let mut state = self.state();
        state.check_connection("")?;
        if state.certificate_blips > 0 {
            state.certificate_blips -= 1;
            return Err(lost());
        }
        let found = state.cert_mut(id)?;
        if found.lazy {
            found.lazy = false;
            let previous = found.record.clone();
            state.start(id);
            return Ok(previous);
        }
        state.advance(id);
        Ok(state.cert_mut(id)?.record.clone())
    }

    async fn request_certificate(
        &self,
        domain: &DomainName,
        acme_account_id: i64,
        challenge: CertificateChallenge,
    ) -> Result<i64, PanelError> {
        let mut state = self.state();
        state.check_connection(domain.as_str())?;
        state.writes += 1;
        state.requested += 1;
        let id = state.new_id();
        let updated_at = state.tick();
        let never = state
            .cert_plans
            .get(domain.as_str())
            .is_some_and(|plans| plans.front() == Some(&CertPlan::Never));
        state.certs.push(FakeCert {
            record: Certificate {
                id,
                primary_domain: domain.as_str().to_owned(),
                other_domains: String::new(),
                status: CertificateStatus::NotStarted,
                message: String::new(),
                expires_at: None,
                updated_at,
                pem: String::new(),
                acme_account_id,
                challenge,
            },
            polls_left: 0,
            plan: CertPlan::Ok,
            lazy: !never,
        });
        if state.lost_replies.contains(&Creation::Certificate) {
            return Err(lost());
        }
        Ok(id)
    }

    async fn reapply_certificate(&self, id: i64) -> Result<(), PanelError> {
        let mut state = self.state();
        state.writes += 1;
        state.reapplied += 1;
        if state.lazy_obtain {
            state.cert_mut(id)?.lazy = true;
        } else {
            state.start(id);
        }
        Ok(())
    }

    async fn delete_certificate(&self, id: i64) -> Result<(), PanelError> {
        let mut state = self.state();
        state.writes += 1;
        state.cert_mut(id)?;
        // 真面板：被网站使用中的证书不让删。
        if state
            .sites
            .iter()
            .any(|entry| entry.is_live() && entry.certificate_id == Some(id))
        {
            return Err(rejected("ErrSSLCannotDelete"));
        }
        state.certs.retain(|cert| cert.record.id != id);
        Ok(())
    }

    async fn dns_accounts(&self) -> Result<Vec<DnsAccount>, PanelError> {
        let state = self.state();
        state.check_connection("")?;
        Ok(state.dns_accounts.clone())
    }

    async fn create_cloudflare_dns_account(
        &self,
        name: &str,
        token: &CloudflareToken,
    ) -> Result<(), PanelError> {
        let mut state = self.state();
        state.check_connection("")?;
        state.writes += 1;
        let id = state.new_id();
        state.dns_accounts.push(DnsAccount {
            id,
            name: name.to_owned(),
            kind: "CloudFlare".to_owned(),
        });
        state.dns_tokens.insert(id, token.expose().to_owned());
        Ok(())
    }

    async fn update_cloudflare_dns_account(
        &self,
        id: i64,
        name: &str,
        token: &CloudflareToken,
    ) -> Result<(), PanelError> {
        let mut state = self.state();
        state.check_connection("")?;
        state.writes += 1;
        let account = state
            .dns_accounts
            .iter_mut()
            .find(|account| account.id == id)
            .ok_or_else(|| rejected("record not found"))?;
        name.clone_into(&mut account.name);
        "CloudFlare".clone_into(&mut account.kind);
        state.dns_tokens.insert(id, token.expose().to_owned());
        Ok(())
    }

    async fn enable_real_ip(&self, site_id: i64, real_ip: &RealIp) -> Result<(), PanelError> {
        let mut state = self.state();
        state.check_connection("")?;
        state.writes += 1;
        if let Some(message) = &state.real_ip_error {
            return Err(rejected(message));
        }
        if !state.sites.iter().any(|entry| entry.site.id == site_id) {
            return Err(rejected("record not found"));
        }
        state.real_ip.insert(site_id, real_ip.clone());
        Ok(())
    }
}

/// 不真等的时钟：等多久就把时间拨快多久。
#[derive(Default)]
pub(crate) struct FakePacer {
    elapsed: Mutex<Duration>,
    /// 到这个时刻就停。
    pub(crate) stop_at: Mutex<Option<Duration>>,
}

impl FakePacer {
    pub(crate) fn stop_now(&self) {
        *self.stop_at.lock().expect("stop") = Some(Duration::ZERO);
    }
}

#[async_trait]
impl BatchPacer for FakePacer {
    fn now(&self) -> OffsetDateTime {
        NOW + TimeDuration::try_from(self.elapsed()).expect("duration")
    }

    fn elapsed(&self) -> Duration {
        *self.elapsed.lock().expect("elapsed")
    }

    fn is_stopping(&self) -> bool {
        self.stop_at
            .lock()
            .expect("stop")
            .is_some_and(|at| self.elapsed() >= at)
    }

    async fn settle(&self, duration: Duration) {
        *self.elapsed.lock().expect("elapsed") += duration;
        task::yield_now().await;
    }

    async fn pause(&self, duration: Duration) -> Pause {
        *self.elapsed.lock().expect("elapsed") += duration;
        task::yield_now().await;
        if self.is_stopping() {
            Pause::Stopping
        } else {
            Pause::Elapsed
        }
    }
}

/// 记下每个域名收到的证书；`error` 有值时一律不通过。
#[derive(Default)]
pub(crate) struct FakeProbe {
    pub(crate) seen: Mutex<BTreeMap<String, String>>,
    pub(crate) error: Option<String>,
}

#[async_trait]
impl HttpsProbe for FakeProbe {
    async fn serves(&self, domain: &DomainName, _port: u16, pem: &str) -> Result<(), ProbeError> {
        self.seen
            .lock()
            .expect("seen")
            .insert(domain.as_str().to_owned(), pem.to_owned());
        self.error
            .as_ref()
            .map_or(Ok(()), |message| Err(ProbeError(message.clone())))
    }
}

/// 假的 Cloudflare:Token 认不认、IP 段、经它访问每个域名的结果都由测试定。
pub(crate) struct FakeCloudflare {
    pub(crate) valid_tokens: Vec<String>,
    pub(crate) ranges: Result<Vec<String>, String>,
    /// 经 CDN 访问不通的域名和原因。
    pub(crate) edge_errors: BTreeMap<String, String>,
    pub(crate) edge_checked: Mutex<Vec<String>>,
}

impl Default for FakeCloudflare {
    fn default() -> Self {
        Self {
            valid_tokens: vec!["cf-token".to_owned()],
            ranges: Ok(vec![
                "173.245.48.0/20".to_owned(),
                "2400:cb00::/32".to_owned(),
            ]),
            edge_errors: BTreeMap::new(),
            edge_checked: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl Cloudflare for FakeCloudflare {
    async fn verify_token(&self, token: &CloudflareToken) -> Result<(), CdnError> {
        if self
            .valid_tokens
            .iter()
            .any(|valid| valid == token.expose())
        {
            Ok(())
        } else {
            Err(CdnError("Invalid API Token".to_owned()))
        }
    }

    async fn ip_ranges(&self) -> Result<Vec<String>, CdnError> {
        self.ranges.clone().map_err(CdnError)
    }

    async fn check_edge(&self, domain: &DomainName) -> Result<(), ProbeError> {
        self.edge_checked
            .lock()
            .expect("edge")
            .push(domain.as_str().to_owned());
        self.edge_errors
            .get(domain.as_str())
            .map_or(Ok(()), |message| Err(ProbeError(message.clone())))
    }
}
