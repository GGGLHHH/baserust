//! 随机场景：随机的面板布局、证书、故障、并发数和停机时刻，每一轮都核对必须永远成立的性质。
//!
//! 随机数由轮次决定，失败信息里带着种子：单独复现就把 `SEEDS` 改成那一个。

#![expect(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::significant_drop_tightening,
    dead_code,
    reason = "测试代码：越界、取不到值就该让测试失败；锁粒度不影响生产；\
              共用的假件在这个文件里没有全用到"
)]

#[path = "ops_support/fake_panel.rs"]
mod fake_panel;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use baserust_core::features::ops::{
    BatchLimits, BatchPlan, BatchProgress, CdnPlan, CertificateStatus, DomainOutcome,
    ExistingCertificate, PanelEnvironment, SiteBatchRunner,
};
use fake_panel::{
    CertPlan, Creation, FakeCloudflare, FakePacer, FakePanel, FakeProbe, RemovalFault, State,
};

const SEEDS: Range<u64> = 0..5000;
const POOL: [&str; 8] = [
    "a.com",
    "b.com",
    "c.com",
    "d.com",
    "www.a.com",
    "a.com.cn",
    "x.com",
    "y.com",
];
const NEW_PROXY: &str = "http://127.0.0.1:3000";

/// `SplitMix64`：够随机，且同一个种子永远给出同一串数。
struct Random(u64);

impl Random {
    const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(limit).expect("limit")).expect("index")
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn subset(&mut self, from: &[&'static str], percent: usize) -> Vec<&'static str> {
        let mut picked: Vec<&'static str> = from
            .iter()
            .copied()
            .filter(|_| self.chance(percent))
            .collect();
        for index in (1..picked.len()).rev() {
            picked.swap(index, self.below(index + 1));
        }
        picked
    }
}

struct Ignore;

#[async_trait]
impl BatchProgress for Ignore {
    async fn record(&self, _outcome: &DomainOutcome) {}
}

/// 面板某一刻的样子。
struct Snapshot {
    /// 域名 → 挂着它的网站编号。
    holders: BTreeMap<String, BTreeSet<i64>>,
    /// 网站编号 → 绑着的证书编号。
    bindings: BTreeMap<i64, Option<i64>>,
    /// 证书编号 → 含的域名。
    certificates: BTreeMap<i64, Vec<String>>,
}

impl Snapshot {
    fn take(panel: &FakePanel) -> Self {
        let state = panel.state();
        let mut holders: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
        for entry in state.sites.iter().filter(|entry| entry.is_live()) {
            for held in &entry.domains {
                holders
                    .entry(held.domain.clone())
                    .or_default()
                    .insert(entry.site.id);
            }
        }
        Self {
            holders,
            bindings: state
                .sites
                .iter()
                .filter(|entry| entry.is_live())
                .map(|entry| (entry.site.id, entry.certificate_id))
                .collect(),
            certificates: state
                .certs
                .iter()
                .map(|cert| (cert.record.id, cert.record.names()))
                .collect(),
        }
    }

    fn holders_of(&self, domain: &str) -> BTreeSet<i64> {
        self.holders.get(domain).cloned().unwrap_or_default()
    }

    fn has_own_certificate(&self, site: i64, domain: &str) -> bool {
        self.bindings
            .get(&site)
            .copied()
            .flatten()
            .and_then(|certificate| self.certificates.get(&certificate))
            .is_some_and(|names| names == &[domain])
    }
}

fn arrange_panel(random: &mut Random) -> Arc<FakePanel> {
    let panel = Arc::new(FakePanel::new());
    let mut aliases = BTreeSet::new();
    for _ in 0..random.below(5) {
        let domains = random.subset(&POOL, 30);
        let Some(primary) = domains.first() else {
            continue;
        };
        // 目录名有时就是主域名，有时是别的域名的名字。
        let alias = if random.chance(70) {
            *primary
        } else {
            POOL[random.below(POOL.len())]
        };
        if !aliases.insert(alias) {
            continue;
        }
        let certificate = random
            .chance(60)
            .then(|| panel.add_cert(&domains, CertificateStatus::Ready));
        panel.add_site(alias, &domains, certificate);
    }
    for _ in 0..random.below(5) {
        let domains = random.subset(&POOL, 20);
        if domains.is_empty() {
            continue;
        }
        let status = [
            CertificateStatus::Ready,
            CertificateStatus::Failed,
            CertificateStatus::Applying,
            CertificateStatus::NotStarted,
        ][random.below(4)];
        panel.add_cert(&domains, status);
    }
    panel
}

fn lose_replies(random: &mut Random, state: &mut State, percent: usize) {
    for creation in [Creation::Site, Creation::Certificate] {
        if random.chance(percent) {
            state.lost_replies.insert(creation);
        }
    }
}

fn arrange_faults(random: &mut Random, panel: &FakePanel) {
    for domain in POOL {
        if random.chance(30) {
            let plan = [
                CertPlan::Ok,
                CertPlan::Fail,
                CertPlan::Hang,
                CertPlan::Never,
            ][random.below(4)];
            panel.plan(domain, &[plan]);
        }
        let mut state = panel.state();
        if random.chance(30) {
            let polls = u32::try_from(1 + random.below(20)).expect("polls");
            state.cert_polls.insert(domain.to_owned(), polls);
        }
        if random.chance(8) {
            state
                .site_errors
                .insert(domain.to_owned(), "ErrCreate".to_owned());
        }
        if random.chance(8) {
            state
                .site_delete_errors
                .insert(domain.to_owned(), "ErrDelete".to_owned());
        }
        if random.chance(8) {
            state
                .detach_errors
                .insert(domain.to_owned(), "ErrDetach".to_owned());
        }
        if random.chance(4) {
            state.crash.insert(domain.to_owned());
        }
    }
    let mut state = panel.state();
    state.lazy_obtain = random.chance(50);
    if random.chance(10) {
        state.rename_error = Some("ErrRename".to_owned());
    }
    lose_replies(random, &mut state, 15);
    if random.chance(15) {
        state.certificate_blips = u32::try_from(random.below(6)).expect("blips");
    }
    if random.chance(15) {
        state.full_listing_blips = u32::try_from(random.below(6)).expect("blips");
    }
    if random.chance(40) {
        state.site_lag = u32::try_from(random.below(6)).expect("lag");
    }
    if random.chance(20) {
        state.removal_fault = [
            RemovalFault::LostReply,
            RemovalFault::ListingFails,
            RemovalFault::PanelDies,
        ][random.below(3)];
    }
}

/// 只有能恢复的岔子：应答丢失、短暂断线、面板反应慢。没有明确的拒绝，也不停机。
#[tokio::test]
async fn recoverable_network_trouble_alone_never_fails_a_domain() {
    for seed in SEEDS {
        let mut random = Random(seed);
        let panel = arrange_panel(&mut random);
        {
            let mut state = panel.state();
            state.lazy_obtain = random.chance(50);
            lose_replies(&mut random, &mut state, 50);
            state.certificate_blips = u32::try_from(random.below(6)).expect("blips");
            state.full_listing_blips = u32::try_from(random.below(6)).expect("blips");
            state.site_lag = u32::try_from(random.below(6)).expect("lag");
            state.removal_fault = [
                RemovalFault::None,
                RemovalFault::LostReply,
                RemovalFault::ListingFails,
            ][random.below(3)];
        }
        let domains = random.subset(&POOL, 55);
        let outcomes = run(&mut random, &panel, Arc::default(), &domains).await;
        for outcome in &outcomes {
            assert!(
                outcome.succeeded(),
                "seed {seed}: {}: {}",
                outcome.domain,
                outcome.note
            );
        }
    }
}

async fn run(
    random: &mut Random,
    panel: &Arc<FakePanel>,
    pacer: Arc<FakePacer>,
    domains: &[&str],
) -> Vec<DomainOutcome> {
    let runner_panel = Arc::clone(panel);
    let runner = SiteBatchRunner::new(
        runner_panel,
        Arc::new(FakeProbe::default()),
        Arc::new(FakeCloudflare::default()),
        pacer,
        BatchLimits {
            concurrency: 1 + random.below(6),
            ..BatchLimits::default()
        },
    );
    let plan = BatchPlan {
        domains: domains
            .iter()
            .map(|domain| domain.parse().expect("domain"))
            .collect(),
        proxy: NEW_PROXY.parse().expect("proxy"),
        existing_certificate: if random.chance(50) {
            ExistingCertificate::Replace
        } else {
            ExistingCertificate::Reuse
        },
        environment: PanelEnvironment {
            http_port: 80,
            https_port: 443,
            acme_account_id: 1,
            acme_account_email: String::new(),
            site_group_id: 1,
        },
        cdn: CdnPlan::None,
    };
    runner.run(&plan, &Ignore).await
}

/// 跑完一轮之后，拿来核对的东西。
struct Finished<'a> {
    seed: u64,
    domains: &'a [&'static str],
    before: Snapshot,
    after: Snapshot,
}

impl Finished<'_> {
    /// 成功的域名：恰好一个新网站，只挂它一个，绑着只含它的证书。
    fn check_success(&self, domain: &str) {
        let Self {
            seed,
            before,
            after,
            ..
        } = self;
        let has = after.holders_of(domain);
        assert_eq!(has.len(), 1, "seed {seed}: {domain} has exactly one site");
        let site = *has.first().expect("a site");
        assert!(
            !before.holders_of(domain).contains(&site),
            "seed {seed}: {domain} got a new site"
        );
        assert!(
            after.has_own_certificate(site, domain),
            "seed {seed}: {domain} has its own certificate"
        );
        assert!(
            after
                .holders
                .iter()
                .all(|(name, sites)| name == domain || !sites.contains(&site)),
            "seed {seed}: {domain} is alone on its site"
        );
    }

    /// 失败的域名：说明写的和面板上真实的样子对得上。
    fn check_failure(&self, domain: &str, note: &str) {
        let Self {
            seed,
            before,
            after,
            ..
        } = self;
        let had = before.holders_of(domain);
        let has = after.holders_of(domain);
        assert!(
            !note.is_empty(),
            "seed {seed}: {domain} failed without a reason"
        );
        if says_untouched(note) {
            assert_eq!(had, has, "seed {seed}: {domain} says untouched: {note}");
        }
        if note.contains("原有网站和证书没有改动") || note.contains("原有证书和网站没有改动")
        {
            for (id, names) in &before.certificates {
                assert!(
                    names != &[domain] || after.certificates.contains_key(id),
                    "seed {seed}: {domain} lost certificate {id} but says untouched: {note}"
                );
            }
        }
        assert!(
            has == had || note.contains("撤下") || note.contains("网站已建好"),
            "seed {seed}: {domain} changed from {had:?} to {has:?} unannounced: {note}"
        );
    }

    /// 没给的域名：还挂在原来的网站上，网站还绑着原来的证书；只含它们的证书一张都不少。
    fn check_bystanders(&self) {
        let Self {
            seed,
            domains,
            before,
            after,
        } = self;
        for (domain, sites) in &before.holders {
            if domains.contains(&domain.as_str()) {
                continue;
            }
            assert_eq!(
                sites,
                &after.holders_of(domain),
                "seed {seed}: bystander {domain}"
            );
            for site in sites {
                assert_eq!(
                    before.bindings.get(site),
                    after.bindings.get(site),
                    "seed {seed}: certificate of bystander {domain}"
                );
            }
        }
        for (id, names) in &before.certificates {
            assert!(
                names.iter().any(|name| domains.contains(&name.as_str()))
                    || after.certificates.contains_key(id),
                "seed {seed}: certificate {id} of {names:?} is none of our business"
            );
        }
    }

    /// 删掉的合并证书：它的每个域名都已经有了独立的网站和证书。
    fn check_shared_certificates(&self) {
        let Self {
            seed,
            before,
            after,
            ..
        } = self;
        for (id, names) in &before.certificates {
            if names.len() == 1 || after.certificates.contains_key(id) {
                continue;
            }
            for name in names {
                let sites = after.holders_of(name);
                assert!(
                    sites.len() == 1
                        && sites
                            .iter()
                            .all(|site| after.has_own_certificate(*site, name)),
                    "seed {seed}: shared certificate {id} removed while {name} still needs it"
                );
            }
        }
    }
}

fn says_untouched(note: &str) -> bool {
    note.contains("原有网站") && note.contains("没有改动")
}

#[tokio::test]
async fn what_must_always_hold_holds_in_every_random_scenario() {
    let mut succeeded = 0_usize;
    let mut untouched = 0_usize;
    let mut left_without_a_site = 0_usize;
    for seed in SEEDS {
        let mut random = Random(seed);
        let panel = arrange_panel(&mut random);
        arrange_faults(&mut random, &panel);
        let domains = random.subset(&POOL, 55);
        let pacer = Arc::new(FakePacer::default());
        if random.chance(30) {
            let stop_at = u64::try_from(random.below(60)).expect("seconds");
            *pacer.stop_at.lock().expect("stop") = Some(Duration::from_secs(stop_at));
        }
        let before = Snapshot::take(&panel);
        let outcomes = run(&mut random, &panel, pacer, &domains).await;
        let finished = Finished {
            seed,
            domains: &domains,
            before,
            after: Snapshot::take(&panel),
        };

        assert!(
            outcomes
                .iter()
                .map(|outcome| outcome.domain.as_str())
                .eq(domains.iter().copied()),
            "seed {seed}: results keep the input order"
        );
        assert!(panel.state().max_site_concurrency <= 1, "seed {seed}");
        for outcome in &outcomes {
            let domain = outcome.domain.as_str();
            if outcome.succeeded() {
                succeeded += 1;
                finished.check_success(domain);
                continue;
            }
            finished.check_failure(domain, &outcome.note);
            untouched += usize::from(says_untouched(&outcome.note));
            left_without_a_site += usize::from(
                !finished.before.holders_of(domain).is_empty()
                    && finished.after.holders_of(domain).is_empty(),
            );
        }
        finished.check_bystanders();
        finished.check_shared_certificates();
    }
    // 防空转：每一类结局都真的出现过。
    assert!(succeeded > 1000, "{succeeded}");
    assert!(untouched > 100, "{untouched}");
    assert!(left_without_a_site > 50, "{left_without_a_site}");
}
