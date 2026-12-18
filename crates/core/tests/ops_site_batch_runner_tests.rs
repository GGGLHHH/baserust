//! 批量流程。场景逐条取自 `scripts/1panel-batch-site/tests/test_pipeline.py`。

#![expect(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_assert_message,
    clippy::significant_drop_tightening,
    reason = "测试代码：越界、取不到值就该让测试失败；锁粒度不影响生产；\
              共用的假件在这个文件里没有全用到"
)]

#[path = "ops_support/fake_panel.rs"]
mod fake_panel;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use baserust_core::features::ops::{
    BatchLimits, BatchPacer as _, BatchPlan, BatchProgress, BatchStep, CdnOutcome, CdnPlan,
    CertificateChallenge, CertificateOutcome, CertificateStatus, DomainOutcome, DomainStatus,
    ExistingCertificate, HttpsOutcome, PanelEnvironment, RealIp, SiteBatchRunner, SiteOutcome,
};
use fake_panel::{
    CertPlan, Creation, FakeCloudflare, FakePacer, FakePanel, FakeProbe, RemovalFault,
};

const PROXY: &str = "http://127.0.0.1:3000";

/// 一个网站的样子：目录名、显示的主域名、挂着的域名、所绑证书含的域名。
type Row = (String, String, Vec<String>, Vec<String>);

#[derive(Default)]
struct Records(Mutex<Vec<DomainOutcome>>);

#[async_trait]
impl BatchProgress for Records {
    async fn record(&self, outcome: &DomainOutcome) {
        self.0.lock().expect("records").push(outcome.clone());
    }
}

struct Setup {
    proxy: &'static str,
    existing: ExistingCertificate,
    concurrency: usize,
    probe: Arc<FakeProbe>,
    cloudflare: Arc<FakeCloudflare>,
    cdn: CdnPlan,
    pacer: Arc<FakePacer>,
    progress: Records,
}

impl Setup {
    fn new() -> Self {
        Self {
            proxy: PROXY,
            existing: ExistingCertificate::Replace,
            concurrency: 4,
            probe: Arc::default(),
            cloudflare: Arc::default(),
            cdn: CdnPlan::None,
            pacer: Arc::default(),
            progress: Records::default(),
        }
    }

    async fn run(&self, panel: &Arc<FakePanel>, domains: &[&str]) -> Vec<DomainOutcome> {
        self.run_with(panel, domains, &self.progress).await
    }

    async fn run_with(
        &self,
        panel: &Arc<FakePanel>,
        domains: &[&str],
        progress: &dyn BatchProgress,
    ) -> Vec<DomainOutcome> {
        let panel = Arc::clone(panel);
        let probe = Arc::clone(&self.probe);
        let pacer = Arc::clone(&self.pacer);
        let cloudflare = Arc::clone(&self.cloudflare);
        let runner = SiteBatchRunner::new(
            panel,
            probe,
            cloudflare,
            pacer,
            BatchLimits {
                concurrency: self.concurrency,
                ..BatchLimits::default()
            },
        );
        let plan = BatchPlan {
            domains: domains
                .iter()
                .map(|domain| domain.parse().expect("domain"))
                .collect(),
            proxy: self.proxy.parse().expect("proxy"),
            existing_certificate: self.existing,
            environment: PanelEnvironment {
                http_port: 8080,
                https_port: 8443,
                acme_account_id: 1,
                acme_account_email: String::new(),
                site_group_id: 7,
            },
            cdn: self.cdn.clone(),
        };
        runner.run(&plan, progress).await
    }
}

fn panel() -> Arc<FakePanel> {
    Arc::new(FakePanel::new())
}

async fn run(panel: &Arc<FakePanel>, domains: &[&str]) -> Vec<DomainOutcome> {
    Setup::new().run(panel, domains).await
}

fn succeeded(results: &[DomainOutcome]) -> Vec<bool> {
    results.iter().map(DomainOutcome::succeeded).collect()
}

fn assert_ok(results: &[DomainOutcome]) {
    for result in results {
        assert!(result.succeeded(), "{}: {}", result.domain, result.note);
    }
}

fn names(domains: &[&str]) -> Vec<String> {
    domains.iter().map(|domain| (*domain).to_owned()).collect()
}

fn row(alias: &str, primary: &str, domains: &[&str], certificate: &[&str]) -> Row {
    (
        alias.to_owned(),
        primary.to_owned(),
        names(domains),
        names(certificate),
    )
}

/// 独立的网站加独立的证书。
fn separate(domain: &str) -> Row {
    row(domain, domain, &[domain], &[domain])
}

/// 只把 a.com 从挂着 a.com、b.com 的网站上摘走之后的样子。
fn moved_out_of_its_own_directory() -> [Row; 2] {
    [
        row("a.com", "b.com", &["b.com"], &["a.com", "b.com"]),
        row("a.com-2", "a.com", &["a.com"], &["a.com"]),
    ]
}

fn layout(panel: &FakePanel) -> Vec<Row> {
    let state = panel.state();
    let mut rows: Vec<Row> = state
        .sites
        .iter()
        .map(|entry| {
            (
                entry.site.alias.clone(),
                entry.site.primary_domain.clone(),
                entry
                    .domains
                    .iter()
                    .map(|held| held.domain.clone())
                    .collect(),
                state
                    .certs
                    .iter()
                    .find(|cert| Some(cert.record.id) == entry.certificate_id)
                    .map(|cert| cert.record.names())
                    .unwrap_or_default(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn all_certs(panel: &FakePanel) -> Vec<Vec<String>> {
    let mut certs: Vec<_> = panel
        .state()
        .certs
        .iter()
        .map(|cert| cert.record.names())
        .collect();
    certs.sort();
    certs
}

fn cert_ids(panel: &FakePanel, domain: &str) -> Vec<i64> {
    panel
        .state()
        .certs
        .iter()
        .filter(|cert| cert.record.names() == [domain])
        .map(|cert| cert.record.id)
        .collect()
}

fn site_ids(panel: &FakePanel) -> Vec<i64> {
    panel
        .state()
        .sites
        .iter()
        .map(|entry| entry.site.id)
        .collect()
}

fn proxies(panel: &FakePanel) -> Vec<String> {
    panel
        .state()
        .sites
        .iter()
        .map(|entry| entry.proxy.clone())
        .collect()
}

fn assert_separated(panel: &FakePanel) {
    assert_eq!(layout(panel), [separate("a.com"), separate("b.com")]);
    assert_eq!(all_certs(panel), [["a.com"], ["b.com"]]);
}

#[tokio::test]
async fn a_new_domain_gets_its_own_certificate_from_the_chosen_account() {
    let panel = panel();
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Issued));
    assert_eq!(all_certs(&panel), [["a.com"]]);
    assert_eq!(panel.state().certs[0].record.acme_account_id, 1);
}

#[tokio::test]
async fn a_new_domain_gets_a_reverse_proxy_site_bound_to_that_certificate() {
    let panel = panel();
    let results = run(&panel, &["a.com"]).await;
    assert_eq!(results[0].site, Some(SiteOutcome::Created));
    assert_eq!(results[0].https, Some(HttpsOutcome::Active));
    let state = panel.state();
    assert_eq!(state.sites.len(), 1);
    let site = &state.sites[0];
    assert_eq!(site.proxy, PROXY);
    assert_eq!(site.site.alias, "a.com");
    assert_eq!(site.group_id, 7);
    assert_eq!(site.http_port, 8080);
    assert_eq!(site.certificate_id, Some(state.certs[0].record.id));
}

#[tokio::test]
async fn each_domain_gets_a_separate_certificate_and_site() {
    let panel = panel();
    let results = run(&panel, &["a.com", "b.com", "c.com"]).await;
    assert_ok(&results);
    assert_eq!(
        layout(&panel),
        [separate("a.com"), separate("b.com"), separate("c.com")]
    );
}

#[tokio::test]
async fn failed_certificate_means_no_site_and_carries_the_panels_reason() {
    let panel = panel();
    panel.plan("b.com", &[CertPlan::Fail]);
    let results = run(&panel, &["b.com"]).await;
    assert_eq!(results[0].status, DomainStatus::Failed);
    assert_eq!(results[0].step, Some(BatchStep::Certificate));
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Failed));
    assert_eq!(results[0].site, None);
    assert!(results[0].note.contains("unauthorized :: b.com"));
    assert!(panel.state().sites.is_empty());
}

#[tokio::test]
async fn a_failing_certificate_does_not_stop_the_other_domains() {
    let panel = panel();
    panel.plan("b.com", &[CertPlan::Fail]);
    let results = run(&panel, &["a.com", "b.com", "c.com"]).await;
    assert_eq!(succeeded(&results), [true, false, true]);
    assert_eq!(layout(&panel), [separate("a.com"), separate("c.com")]);
}

#[tokio::test]
async fn a_broken_connection_for_one_domain_does_not_stop_the_others() {
    let panel = panel();
    panel.state().crash.insert("b.com".to_owned());
    let results = run(&panel, &["a.com", "b.com", "c.com"]).await;
    assert_eq!(succeeded(&results), [true, false, true]);
    assert!(results[1].note.contains("connection reset"));
}

#[tokio::test]
async fn site_creation_error_is_reported_and_others_continue() {
    let panel = panel();
    panel
        .state()
        .site_errors
        .insert("b.com".to_owned(), "ErrAliasIsExist".to_owned());
    let results = run(&panel, &["a.com", "b.com", "c.com"]).await;
    assert_eq!(succeeded(&results), [true, false, true]);
    assert_eq!(results[1].step, Some(BatchStep::Site));
    assert_eq!(results[1].certificate, Some(CertificateOutcome::Issued));
    assert_eq!(results[1].site, Some(SiteOutcome::Failed));
    assert!(results[1].note.contains("ErrAliasIsExist"));
}

#[tokio::test]
async fn gives_up_waiting_after_the_timeout_and_creates_no_site() {
    let panel = panel();
    panel.plan("a.com", &[CertPlan::Hang]);
    let results = run(&panel, &["a.com"]).await;
    assert_eq!(results[0].step, Some(BatchStep::Certificate));
    assert!(results[0].note.contains("300 秒"), "{}", results[0].note);
    assert!(panel.state().sites.is_empty());
}

#[tokio::test]
async fn application_the_panel_never_starts_is_reported_without_waiting_forever() {
    let panel = panel();
    panel.plan("a.com", &[CertPlan::Never]);
    let results = run(&panel, &["a.com"]).await;
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Failed));
    assert!(results[0].note.contains("30 秒"), "{}", results[0].note);
    assert!(panel.state().sites.is_empty());
}

#[tokio::test]
async fn site_that_does_not_serve_its_certificate_is_reported_as_https_problem() {
    let panel = panel();
    let mut setup = Setup::new();
    setup.probe = Arc::new(FakeProbe {
        error: Some("served certificate differs".to_owned()),
        ..FakeProbe::default()
    });
    let results = setup.run(&panel, &["a.com"]).await;
    assert_eq!(results[0].step, Some(BatchStep::Https));
    assert_eq!(results[0].site, Some(SiteOutcome::Created));
    assert_eq!(results[0].https, Some(HttpsOutcome::Failed));
    assert!(results[0].note.contains("served certificate differs"));
}

#[tokio::test]
async fn live_check_receives_the_certificate_issued_for_that_domain() {
    let panel = panel();
    let setup = Setup::new();
    setup.run(&panel, &["a.com", "b.com"]).await;
    let seen: Vec<(String, String)> = setup
        .probe
        .seen
        .lock()
        .expect("seen")
        .clone()
        .into_iter()
        .collect();
    assert_eq!(
        seen,
        [
            ("a.com".to_owned(), "PEM-a.com".to_owned()),
            ("b.com".to_owned(), "PEM-b.com".to_owned()),
        ]
    );
}

#[tokio::test]
async fn running_again_replaces_both_and_leaves_one_certificate_and_one_site_per_domain() {
    let panel = panel();
    run(&panel, &["a.com", "b.com"]).await;
    let first: Vec<i64> = cert_ids(&panel, "a.com")
        .into_iter()
        .chain(cert_ids(&panel, "b.com"))
        .collect();
    let results = run(&panel, &["a.com", "b.com"]).await;
    assert_ok(&results);
    for result in &results {
        assert_eq!(result.certificate, Some(CertificateOutcome::Replaced));
        assert_eq!(result.site, Some(SiteOutcome::Replaced));
    }
    assert_eq!(layout(&panel), [separate("a.com"), separate("b.com")]);
    for domain in ["a.com", "b.com"] {
        let now = cert_ids(&panel, domain);
        assert_eq!(now.len(), 1);
        assert!(!first.contains(&now[0]));
    }
}

#[tokio::test]
async fn existing_site_is_replaced_by_one_proxying_to_the_new_backend() {
    let panel = panel();
    run(&panel, &["a.com"]).await;
    let mut setup = Setup::new();
    setup.proxy = "http://10.0.0.9:8000";
    assert_ok(&setup.run(&panel, &["a.com"]).await);
    assert_eq!(proxies(&panel), ["http://10.0.0.9:8000"]);
}

#[tokio::test]
async fn existing_site_without_its_own_https_is_replaced() {
    let panel = panel();
    panel.add_site("a.com", &["a.com"], None);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Issued));
    assert_eq!(results[0].site, Some(SiteOutcome::Replaced));
    assert_eq!(layout(&panel), [separate("a.com")]);
    assert_eq!(proxies(&panel), [PROXY]);
}

#[tokio::test]
async fn old_site_and_certificate_survive_when_the_new_certificate_fails() {
    let panel = panel();
    run(&panel, &["a.com"]).await;
    let before = (site_ids(&panel), cert_ids(&panel, "a.com"));
    panel.plan("a.com", &[CertPlan::Fail]);
    let results = run(&panel, &["a.com"]).await;
    assert_eq!(results[0].step, Some(BatchStep::Certificate));
    assert!(results[0].note.contains("unauthorized"));
    assert_eq!((site_ids(&panel), cert_ids(&panel, "a.com")), before);
    assert_eq!(layout(&panel), [separate("a.com")]);
}

#[tokio::test]
async fn nothing_changes_when_the_old_site_cannot_be_deleted() {
    let panel = panel();
    run(&panel, &["a.com"]).await;
    let before = (site_ids(&panel), cert_ids(&panel, "a.com"));
    panel
        .state()
        .site_delete_errors
        .insert("a.com".to_owned(), "ErrDeleteFailed".to_owned());
    let results = run(&panel, &["a.com"]).await;
    assert_eq!(results[0].step, Some(BatchStep::Site));
    assert!(results[0].note.contains("ErrDeleteFailed"));
    assert_eq!((site_ids(&panel), cert_ids(&panel, "a.com")), before);
}

#[tokio::test]
async fn keep_cert_reuses_the_valid_certificate_and_still_replaces_the_site() {
    let panel = panel();
    run(&panel, &["a.com"]).await;
    let old = cert_ids(&panel, "a.com");
    let mut setup = Setup::new();
    setup.proxy = "http://10.0.0.9:8000";
    setup.existing = ExistingCertificate::Reuse;
    let results = setup.run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Reused));
    assert_eq!(results[0].site, Some(SiteOutcome::Replaced));
    assert_eq!(cert_ids(&panel, "a.com"), old);
    assert_eq!(panel.state().requested, 1);
    assert_eq!(proxies(&panel), ["http://10.0.0.9:8000"]);
}

#[tokio::test]
async fn valid_certificate_without_a_site_is_replaced_by_a_fresh_one() {
    let panel = panel();
    let existing = panel.add_cert(&["a.com"], CertificateStatus::Ready);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Replaced));
    assert_eq!(results[0].site, Some(SiteOutcome::Created));
    let now = cert_ids(&panel, "a.com");
    assert_eq!(now.len(), 1);
    assert_ne!(now, [existing]);
}

#[tokio::test]
async fn retry_reapplies_the_failed_record_instead_of_adding_another() {
    let panel = panel();
    panel.plan("a.com", &[CertPlan::Fail, CertPlan::Ok]);
    let first = run(&panel, &["a.com"]).await;
    let second = run(&panel, &["a.com"]).await;
    assert_eq!(
        (succeeded(&first), succeeded(&second)),
        (vec![false], vec![true])
    );
    let state = panel.state();
    assert_eq!(
        (state.certs.len(), state.reapplied, state.sites.len()),
        (1, 1, 1)
    );
}

/// 换了 ACME 账户之后，旧账户下没签下来的记录重新申请也还是走旧账户（旧账户可能已经失效），
/// 所以不去重试它：用现在的账户新申请一张，签下来后把旧记录清掉。
#[tokio::test]
async fn failed_record_of_another_acme_account_is_replaced_by_a_fresh_request() {
    let panel = panel();
    let stale = panel.add_cert(&["a.com"], CertificateStatus::Failed);
    panel.state().certs[0].record.acme_account_id = 2;

    let results = run(&panel, &["a.com"]).await;

    assert_ok(&results);
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Issued));
    let state = panel.state();
    assert_eq!((state.reapplied, state.requested), (0, 1));
    assert_eq!(state.certs.len(), 1, "the stale record is cleared");
    assert_ne!(state.certs[0].record.id, stale);
    assert_eq!(state.certs[0].record.acme_account_id, 1);
}

#[tokio::test]
async fn old_failure_is_not_mistaken_for_the_result_of_the_new_attempt() {
    let panel = panel();
    panel.state().lazy_obtain = true;
    panel.plan("a.com", &[CertPlan::Fail, CertPlan::Ok]);
    run(&panel, &["a.com"]).await;
    assert_ok(&run(&panel, &["a.com"]).await);
}

#[tokio::test]
async fn reapplied_certificate_may_stay_in_the_panels_queue_longer_than_the_start_grace() {
    let panel = panel();
    panel.plan("a.com", &[CertPlan::Fail, CertPlan::Ok]);
    run(&panel, &["a.com"]).await;
    // 每 2 秒查一次，40 次远超 30 秒的起步宽限。
    panel.state().polls = 40;
    assert_ok(&run(&panel, &["a.com"]).await);
}

#[tokio::test]
async fn leftover_failed_records_are_cleared_once_a_certificate_is_issued() {
    let panel = panel();
    panel.add_cert(&["a.com"], CertificateStatus::Failed);
    panel.add_cert(&["a.com"], CertificateStatus::Failed);
    assert_ok(&run(&panel, &["a.com"]).await);
    let state = panel.state();
    assert_eq!(state.certs.len(), 1);
    assert_eq!(state.certs[0].record.status, CertificateStatus::Ready);
}

#[tokio::test]
async fn multi_domain_and_lookalike_certificates_are_not_touched() {
    let panel = panel();
    panel.add_cert(&["a.com", "b.com"], CertificateStatus::Ready);
    panel.add_cert(&["a.com.cn"], CertificateStatus::Ready);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Issued));
    assert_eq!(
        all_certs(&panel),
        [vec!["a.com"], vec!["a.com", "b.com"], vec!["a.com.cn"]]
    );
}

#[tokio::test]
async fn waits_for_an_application_the_panel_already_has_in_progress() {
    let panel = panel();
    panel.add_cert(&["a.com"], CertificateStatus::Applying);
    assert_ok(&run(&panel, &["a.com"]).await);
    let state = panel.state();
    assert_eq!((state.certs.len(), state.requested), (1, 0));
}

#[tokio::test]
async fn site_of_a_longer_lookalike_name_is_not_touched() {
    let panel = panel();
    panel.add_site("a.com.cn", &["a.com.cn"], None);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].site, Some(SiteOutcome::Created));
    assert_eq!(panel.state().sites.len(), 2);
}

#[tokio::test]
async fn site_of_another_domain_that_only_shares_the_directory_name_is_left_alone() {
    let panel = panel();
    panel.add_site("a.com", &["www.a.com"], None);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].site, Some(SiteOutcome::Created));
    assert_eq!(
        layout(&panel),
        [
            row("a.com", "www.a.com", &["www.a.com"], &[]),
            row("a.com-2", "a.com", &["a.com"], &["a.com"]),
        ]
    );
    assert!(results[0].note.contains("a.com-2"));
}

#[tokio::test]
async fn old_certificate_still_used_by_another_site_is_kept_and_mentioned() {
    let panel = panel();
    let old = panel.add_cert(&["a.com"], CertificateStatus::Ready);
    panel.add_site("other.com", &["other.com"], Some(old));
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert!(cert_ids(&panel, "a.com").contains(&old));
    assert!(
        results[0].note.contains("ErrSSLCannotDelete"),
        "{}",
        results[0].note
    );
}

#[tokio::test]
async fn all_domains_given_become_separate_sites_with_their_own_certificates() {
    let panel = panel();
    panel.add_shared_site(&["a.com", "b.com"]);
    assert_ok(&run(&panel, &["a.com", "b.com"]).await);
    assert_separated(&panel);
}

#[tokio::test]
async fn outcome_does_not_depend_on_which_certificate_is_issued_first() {
    for slow in ["a.com", "b.com"] {
        let panel = panel();
        panel.state().cert_polls.insert(slow.to_owned(), 40);
        panel.add_shared_site(&["a.com", "b.com"]);
        assert_ok(&run(&panel, &["a.com", "b.com"]).await);
        assert_separated(&panel);
    }
}

#[tokio::test]
async fn outcome_is_the_same_when_domains_are_processed_one_by_one() {
    for order in [["a.com", "b.com"], ["b.com", "a.com"]] {
        let panel = panel();
        panel.add_shared_site(&["a.com", "b.com"]);
        let mut setup = Setup::new();
        setup.concurrency = 1;
        assert_ok(&setup.run(&panel, &order).await);
        assert_separated(&panel);
    }
}

#[tokio::test]
async fn three_domains_on_one_site_are_all_separated() {
    let panel = panel();
    panel.add_shared_site(&["a.com", "b.com", "c.com"]);
    assert_ok(&run(&panel, &["c.com", "a.com", "b.com"]).await);
    assert_eq!(
        layout(&panel),
        [separate("a.com"), separate("b.com"), separate("c.com")]
    );
    assert_eq!(all_certs(&panel), [["a.com"], ["b.com"], ["c.com"]]);
}

#[tokio::test]
async fn only_a_secondary_domain_given_is_moved_out_and_the_rest_keeps_running() {
    let panel = panel();
    let old = panel.add_shared_site(&["a.com", "b.com"]);
    let results = run(&panel, &["b.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].site, Some(SiteOutcome::Split));
    assert_eq!(
        layout(&panel),
        [
            row("a.com", "a.com", &["a.com"], &["a.com", "b.com"]),
            separate("b.com")
        ]
    );
    assert_eq!(site_ids(&panel)[0], old);
    assert_eq!(proxies(&panel)[0], "http://old-backend:1");
    assert!(results[0].note.contains("a.com"));
}

#[tokio::test]
async fn only_the_primary_domain_given_is_moved_out_and_the_old_site_is_renamed() {
    let panel = panel();
    panel.add_shared_site(&["a.com", "b.com"]);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].site, Some(SiteOutcome::Split));
    assert_eq!(layout(&panel), moved_out_of_its_own_directory());
    assert!(results[0].note.contains("a.com-2"));
}

#[tokio::test]
async fn domain_whose_certificate_fails_stays_on_the_shared_site() {
    let panel = panel();
    panel.plan("b.com", &[CertPlan::Fail]);
    panel.add_shared_site(&["a.com", "b.com"]);
    let results = run(&panel, &["a.com", "b.com"]).await;
    assert_eq!(succeeded(&results), [true, false]);
    assert_eq!(results[1].step, Some(BatchStep::Certificate));
    assert_eq!(layout(&panel), moved_out_of_its_own_directory());
}

#[tokio::test]
async fn shared_certificate_survives_while_it_covers_a_domain_outside_the_batch() {
    let panel = panel();
    panel.add_shared_site(&["a.com", "b.com", "c.com"]);
    let results = run(&panel, &["b.com", "c.com"]).await;
    assert_ok(&results);
    assert_eq!(
        layout(&panel),
        [
            row("a.com", "a.com", &["a.com"], &["a.com", "b.com", "c.com"]),
            separate("b.com"),
            separate("c.com"),
        ]
    );
    assert!(results.iter().all(|result| result.note.contains("a.com")));
}

#[tokio::test]
async fn unbound_shared_certificate_is_removed_once_all_its_domains_are_done() {
    let panel = panel();
    panel.add_cert(&["a.com", "b.com"], CertificateStatus::Ready);
    assert_ok(&run(&panel, &["a.com", "b.com"]).await);
    assert_eq!(all_certs(&panel), [["a.com"], ["b.com"]]);
}

#[tokio::test]
async fn shared_certificate_is_kept_when_one_of_its_domains_failed() {
    let panel = panel();
    panel.plan("b.com", &[CertPlan::Fail]);
    panel.add_cert(&["a.com", "b.com"], CertificateStatus::Ready);
    let results = run(&panel, &["a.com", "b.com"]).await;
    assert_eq!(succeeded(&results), [true, false]);
    assert!(all_certs(&panel).contains(&names(&["a.com", "b.com"])));
    assert!(results[0].note.contains("b.com"));
}

#[tokio::test]
async fn shared_certificate_goes_once_its_last_domain_is_done_in_a_later_run() {
    let panel = panel();
    panel.plan("b.com", &[CertPlan::Fail, CertPlan::Ok]);
    panel.add_shared_site(&["a.com", "b.com"]);
    let first = run(&panel, &["a.com", "b.com"]).await;
    let second = run(&panel, &["b.com"]).await;
    assert_eq!(
        (succeeded(&first), succeeded(&second)),
        (vec![true, false], vec![true])
    );
    assert_eq!(all_certs(&panel), [["a.com"], ["b.com"]]);
}

#[tokio::test]
async fn shared_certificate_stays_when_a_left_out_domain_has_no_certificate_of_its_own() {
    let panel = panel();
    panel.add_cert(&["a.com", "b.com"], CertificateStatus::Ready);
    panel.add_site("b.com", &["b.com"], None);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert!(all_certs(&panel).contains(&names(&["a.com", "b.com"])));
    assert!(results[0].note.contains("b.com"));
}

#[tokio::test]
async fn shared_certificate_stays_when_a_left_out_domain_still_shares_a_site() {
    let panel = panel();
    panel.add_cert(&["a.com", "b.com"], CertificateStatus::Ready);
    let own = panel.add_cert(&["b.com"], CertificateStatus::Ready);
    panel.add_site("b.com", &["b.com", "c.com"], Some(own));
    assert_ok(&run(&panel, &["a.com"]).await);
    assert!(all_certs(&panel).contains(&names(&["a.com", "b.com"])));
}

#[tokio::test]
async fn nothing_changes_when_the_domain_cannot_be_taken_off_the_shared_site() {
    let panel = panel();
    panel.add_shared_site(&["a.com", "b.com"]);
    let before = (layout(&panel), all_certs(&panel));
    panel
        .state()
        .detach_errors
        .insert("b.com".to_owned(), "ErrDetachFailed".to_owned());
    let results = run(&panel, &["b.com"]).await;
    assert_eq!(results[0].step, Some(BatchStep::Site));
    assert!(results[0].note.contains("ErrDetachFailed"));
    assert_eq!((layout(&panel), all_certs(&panel)), before);
}

#[tokio::test]
async fn old_site_that_cannot_be_renamed_is_mentioned_but_not_a_failure() {
    let panel = panel();
    panel.add_shared_site(&["a.com", "b.com"]);
    panel.state().rename_error = Some("ErrUpdateFailed".to_owned());
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert!(results[0].note.contains("ErrUpdateFailed"));
}

#[tokio::test]
async fn directory_name_skips_every_name_already_taken() {
    let panel = panel();
    panel.add_site("a.com", &["www.a.com"], None);
    panel.add_site("a.com-2", &["m.a.com"], None);
    assert_ok(&run(&panel, &["a.com"]).await);
    assert!(layout(&panel).contains(&row("a.com-3", "a.com", &["a.com"], &["a.com"])));
}

#[tokio::test]
async fn domain_attached_to_two_sites_is_taken_off_both() {
    let panel = panel();
    panel.add_site("x.com", &["x.com", "a.com"], None);
    panel.add_site("a.com", &["a.com"], None);
    assert_ok(&run(&panel, &["a.com"]).await);
    assert_eq!(
        layout(&panel),
        [separate("a.com"), row("x.com", "x.com", &["x.com"], &[])]
    );
}

#[tokio::test]
async fn lookalike_names_on_a_shared_site_are_not_touched() {
    let panel = panel();
    panel.add_site("www.a.com", &["www.a.com", "a.com.cn"], None);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].site, Some(SiteOutcome::Created));
    assert!(layout(&panel).contains(&row(
        "www.a.com",
        "www.a.com",
        &["www.a.com", "a.com.cn"],
        &[]
    )));
}

#[tokio::test]
async fn results_keep_input_order() {
    let domains: Vec<String> = (0..12).map(|index| format!("d{index:02}.com")).collect();
    let domains: Vec<&str> = domains.iter().map(String::as_str).collect();
    let panel = panel();
    panel.plan("d03.com", &[CertPlan::Fail]);
    panel.plan("d07.com", &[CertPlan::Fail]);
    let results = run(&panel, &domains).await;
    assert_eq!(
        results
            .iter()
            .map(|result| result.domain.as_str())
            .collect::<Vec<_>>(),
        domains
    );
    for (index, result) in results.iter().enumerate() {
        assert_eq!(result.succeeded(), index != 3 && index != 7, "{index}");
    }
}

#[tokio::test]
async fn certificates_are_requested_at_the_same_time_up_to_the_limit() {
    let panel = panel();
    panel.state().polls = 10;
    let mut setup = Setup::new();
    setup.concurrency = 3;
    assert_ok(
        &setup
            .run(&panel, &["a.com", "b.com", "c.com", "d.com", "e.com"])
            .await,
    );
    assert_eq!(panel.state().max_applying, 3);
}

#[tokio::test]
async fn sites_are_created_one_at_a_time() {
    let panel = panel();
    panel.state().polls = 1;
    let mut setup = Setup::new();
    setup.concurrency = 8;
    let domains = [
        "s0.com", "s1.com", "s2.com", "s3.com", "s4.com", "s5.com", "s6.com", "s7.com",
    ];
    assert_ok(&setup.run(&panel, &domains).await);
    assert_eq!(panel.state().max_site_concurrency, 1);
}

#[tokio::test]
async fn a_stop_request_ends_a_pending_wait_promptly() {
    let panel = panel();
    panel.plan("a.com", &[CertPlan::Hang]);
    let setup = Setup::new();
    *setup.pacer.stop_at.lock().expect("stop") = Some(Duration::from_secs(10));
    let results = setup.run(&panel, &["a.com"]).await;
    assert!(setup.pacer.elapsed() < Duration::from_secs(15));
    assert_eq!(succeeded(&results), [false]);
    assert!(panel.state().sites.is_empty());
}

#[tokio::test]
async fn a_stop_request_leaves_domains_that_have_not_started_untouched() {
    let panel = panel();
    panel.add_shared_site(&["a.com", "b.com"]);
    let before = layout(&panel);
    let setup = Setup::new();
    setup.pacer.stop_now();
    let results = setup.run(&panel, &["a.com", "b.com"]).await;
    assert_eq!(succeeded(&results), [false, false]);
    assert!(results.iter().all(|result| result.note.contains("中断")));
    assert_eq!(layout(&panel), before);
    assert_eq!(panel.state().writes, 0);
}

#[tokio::test]
async fn progress_reports_every_step_as_it_happens() {
    let panel = panel();
    let setup = Setup::new();
    setup.run(&panel, &["a.com"]).await;
    let records = setup.progress.0.lock().expect("records");
    let steps: Vec<Option<BatchStep>> = records.iter().map(|record| record.step).collect();
    for step in [BatchStep::Certificate, BatchStep::Site, BatchStep::Https] {
        assert!(steps.contains(&Some(step)), "{step:?}");
    }
    // 还在跑的时候不能先显示成失败。
    assert!(
        records
            .iter()
            .all(|record| record.certificate != Some(CertificateOutcome::Failed))
    );
    assert_eq!(
        records.last().map(|record| record.status),
        Some(DomainStatus::Succeeded)
    );
}
#[tokio::test]
async fn a_stop_request_finishes_the_site_being_switched_and_leaves_the_queued_ones_alone() {
    let panel = panel();
    let domains = ["a.com", "b.com", "c.com"];
    for domain in domains {
        panel.add_site(domain, &[domain], None);
    }
    let before = site_ids(&panel);
    let setup = Setup::new();
    let pacer = Arc::clone(&setup.pacer);
    *panel.on_create.lock().expect("hook") = Some(Box::new(move || pacer.stop_now()));

    let results = setup.run(&panel, &domains).await;

    assert_eq!(succeeded(&results).iter().filter(|ok| **ok).count(), 1);
    let remaining = site_ids(&panel);
    assert_eq!(remaining.len(), 3, "nobody lost their site");
    assert_eq!(remaining.iter().filter(|id| before.contains(id)).count(), 2);
    for result in results.iter().filter(|result| !result.succeeded()) {
        assert_eq!(
            result.site, None,
            "the site was not touched, so it did not fail"
        );
        assert!(result.note.contains("已中断"), "{}", result.note);
        assert!(result.note.contains("还没开始切换网站"), "{}", result.note);
        assert!(result.note.contains("没有改动"), "{}", result.note);
    }
}

#[tokio::test]
async fn a_stop_request_before_a_postponed_domain_is_switched_leaves_its_old_site_alone() {
    let panel = panel();
    let old = panel.add_shared_site(&["a.com", "b.com"]);
    let mut setup = Setup::new();
    setup.concurrency = 1;
    let pacer = Arc::clone(&setup.pacer);
    *panel.on_create.lock().expect("hook") = Some(Box::new(move || pacer.stop_now()));
    let results = setup.run(&panel, &["a.com", "b.com"]).await;
    assert_eq!(succeeded(&results), [false, true]);
    assert_eq!(site_ids(&panel)[0], old);
    assert!(layout(&panel).contains(&row("a.com", "a.com", &["a.com"], &["a.com", "b.com"])));
}

#[tokio::test]
async fn a_stop_request_while_waiting_for_a_certificate_says_so() {
    let panel = panel();
    run(&panel, &["a.com"]).await;
    let before = (site_ids(&panel), cert_ids(&panel, "a.com"));
    panel.plan("a.com", &[CertPlan::Hang]);
    let setup = Setup::new();
    *setup.pacer.stop_at.lock().expect("stop") = Some(Duration::from_secs(10));
    let results = setup.run(&panel, &["a.com"]).await;
    assert!(
        results[0].note.contains("停在证书这一步"),
        "{}",
        results[0].note
    );
    assert!(results[0].note.contains("没有改动"), "{}", results[0].note);
    assert_eq!((site_ids(&panel), cert_ids(&panel, "a.com")), before);
}

#[tokio::test]
async fn a_lost_reply_is_checked_against_the_panel_and_the_work_goes_on() {
    for fault in [RemovalFault::LostReply, RemovalFault::ListingFails] {
        let panel = panel();
        run(&panel, &["a.com"]).await;
        panel.state().removal_fault = fault;
        let results = run(&panel, &["a.com"]).await;
        assert_ok(&results);
        assert_eq!(results[0].site, Some(SiteOutcome::Replaced));
        assert_eq!(layout(&panel), [separate("a.com")]);

        let shared = self::panel();
        shared.add_shared_site(&["a.com", "b.com"]);
        shared.state().removal_fault = fault;
        let split = run(&shared, &["b.com"]).await;
        assert_ok(&split);
        assert_eq!(split[0].site, Some(SiteOutcome::Split));
    }
}

#[tokio::test]
async fn a_site_lost_together_with_the_connection_is_never_reported_as_untouched() {
    let alone = panel();
    run(&alone, &["a.com"]).await;
    let shared = panel();
    shared.add_shared_site(&["a.com", "b.com"]);
    for panel in [alone, shared] {
        let before = cert_ids(&panel, "a.com");
        panel.state().removal_fault = RemovalFault::PanelDies;
        let results = run(&panel, &["a.com"]).await;
        let note = &results[0].note;
        assert_eq!(results[0].step, Some(BatchStep::Site));
        assert!(!note.contains("没有改动"), "{note}");
        assert!(note.contains("请到面板确认"), "{note}");
        // 新证书留着，重跑才接得上。
        assert!(
            cert_ids(&panel, "a.com")
                .iter()
                .any(|id| !before.contains(id))
        );
    }
}

#[tokio::test]
async fn a_site_created_by_a_request_whose_reply_was_lost_is_picked_up() {
    let panel = panel();
    panel.state().lost_replies.insert(Creation::Site);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(layout(&panel), [separate("a.com")]);
}

#[tokio::test]
async fn a_certificate_requested_by_a_request_whose_reply_was_lost_is_picked_up() {
    let panel = panel();
    panel.add_cert(&["a.com"], CertificateStatus::Ready);
    panel.state().lost_replies.insert(Creation::Certificate);
    let results = run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Replaced));
    assert_eq!(panel.state().requested, 1);
    assert_eq!(all_certs(&panel), [["a.com"]]);
}

#[tokio::test]
async fn a_short_network_failure_while_waiting_does_not_throw_the_certificate_away() {
    let panel = panel();
    panel.state().certificate_blips = 5;
    assert_ok(&run(&panel, &["a.com"]).await);
    assert_eq!(panel.state().requested, 1);
}

#[tokio::test]
async fn a_connection_that_never_comes_back_is_reported_after_the_timeout() {
    let panel = panel();
    panel.state().certificate_blips = u32::MAX;
    let setup = Setup::new();
    let results = setup.run(&panel, &["a.com"]).await;
    assert_eq!(results[0].certificate, Some(CertificateOutcome::Failed));
    assert!(results[0].note.contains("timed out"), "{}", results[0].note);
    assert!(setup.pacer.elapsed() <= Duration::from_secs(310));
}

#[tokio::test]
async fn a_panel_that_takes_a_while_to_remove_and_create_sites_is_waited_for() {
    let panel = panel();
    run(&panel, &["a.com"]).await;
    panel.state().site_lag = 4;
    let results = run(&panel, &["a.com", "b.com"]).await;
    assert_ok(&results);
    assert_eq!(layout(&panel), [separate("a.com"), separate("b.com")]);
}

#[tokio::test]
async fn a_site_that_is_never_removed_or_never_appears_is_given_up_after_a_minute() {
    for (existing, reason) in [(true, "一直还在"), (false, "一直没有它")] {
        let panel = panel();
        if existing {
            panel.add_site("a.com", &["a.com"], None);
        }
        panel.state().site_lag = u32::MAX - 1;
        let setup = Setup::new();
        let results = setup.run(&panel, &["a.com"]).await;
        assert_eq!(results[0].site, Some(SiteOutcome::Failed));
        assert!(results[0].note.contains(reason), "{}", results[0].note);
        let waited = setup.pacer.elapsed();
        assert!(
            waited >= Duration::from_secs(60) && waited < Duration::from_secs(80),
            "{waited:?}"
        );
    }
}

#[tokio::test]
async fn a_domain_half_moved_when_the_stop_request_comes_is_finished() {
    /// 开始撤第二个旧网站的那一刻停机。
    struct StopsAtTheSecondRemoval(Arc<FakePacer>, Mutex<u32>);

    #[async_trait]
    impl BatchProgress for StopsAtTheSecondRemoval {
        async fn record(&self, outcome: &DomainOutcome) {
            if outcome.note.contains("删除已有网站") || outcome.note.contains("摘出这个域名")
            {
                let mut count = self.1.lock().expect("count");
                *count += 1;
                if *count == 2 {
                    self.0.stop_now();
                }
            }
        }
    }

    let panel = panel();
    panel.add_site("x.com", &["x.com", "a.com"], None);
    panel.add_site("a.com", &["a.com"], None);
    let setup = Setup::new();
    let progress = StopsAtTheSecondRemoval(Arc::clone(&setup.pacer), Mutex::new(0));
    let results = setup.run_with(&panel, &["a.com"], &progress).await;
    assert_ok(&results);
    assert_eq!(
        layout(&panel),
        [separate("a.com"), row("x.com", "x.com", &["x.com"], &[])]
    );
}

#[tokio::test]
async fn a_clean_run_has_nothing_to_add() {
    let panel = panel();
    for _ in 0..2 {
        let results = run(&panel, &["a.com", "b.com"]).await;
        assert!(
            results.iter().all(|result| result.note.is_empty()),
            "{results:?}"
        );
    }
}

#[tokio::test]
async fn remarks_about_a_shared_certificate_go_only_to_its_own_domains_and_stay_short() {
    let panel = panel();
    panel.add_cert(
        &["a.com", "n1.com", "n2.com", "n3.com", "n4.com"],
        CertificateStatus::Ready,
    );
    panel.add_cert(
        &["c.com", "m1.com", "m2.com", "m3.com"],
        CertificateStatus::Ready,
    );
    let results = run(&panel, &["a.com", "b.com", "c.com"]).await;
    assert_ok(&results);
    assert!(
        results[0]
            .note
            .contains("n1.com、n2.com、n3.com 等 4 个域名"),
        "{}",
        results[0].note
    );
    assert_eq!(results[1].note, "");
    assert!(
        results[2].note.contains("m1.com、m2.com、m3.com 还没有"),
        "{}",
        results[2].note
    );
}

#[tokio::test]
async fn a_network_failure_right_after_the_old_site_is_gone_does_not_strand_the_domain() {
    let panel = panel();
    run(&panel, &["a.com"]).await;
    panel.state().full_listing_blips = 5;
    assert_ok(&run(&panel, &["a.com"]).await);
    assert_eq!(layout(&panel), [separate("a.com")]);
}

/// 面板明确说不行就立刻报，不去等一个不会出现的网站，也不说「可能已经建好」。
#[tokio::test]
async fn a_refused_site_is_reported_at_once() {
    let panel = panel();
    panel
        .state()
        .site_errors
        .insert("a.com".to_owned(), "ErrCreate".to_owned());
    let setup = Setup::new();
    let results = setup.run(&panel, &["a.com"]).await;
    assert_eq!(results[0].site, Some(SiteOutcome::Failed));
    assert!(results[0].note.contains("ErrCreate"), "{}", results[0].note);
    assert!(
        !results[0].note.contains("可能已经建好"),
        "{}",
        results[0].note
    );
    assert!(setup.pacer.elapsed() < Duration::from_secs(30));
}

/// 旧网站撤下之后，网站列表一直连不上：到时限就放弃；面板明确拒绝：立刻放弃。
#[tokio::test]
async fn a_site_listing_that_never_works_is_given_up() {
    for (blips, error, at_least, less_than) in
        [(u32::MAX, None, 60, 80), (0, Some("ErrList"), 0, 30)]
    {
        let panel = panel();
        panel.add_site("a.com", &["a.com"], None);
        panel.state().full_listing_blips = blips;
        panel.state().full_listing_error = error.map(str::to_owned);
        let setup = Setup::new();
        let results = setup.run(&panel, &["a.com"]).await;
        assert_eq!(results[0].site, Some(SiteOutcome::Failed));
        assert!(results[0].note.contains("撤下"), "{}", results[0].note);
        let waited = setup.pacer.elapsed();
        assert!(
            waited >= Duration::from_secs(at_least) && waited < Duration::from_secs(less_than),
            "{error:?}: {waited:?}"
        );
    }
}

// ---- 走 Cloudflare CDN 的批次

const DNS_ACCOUNT: i64 = 900;

fn through_cloudflare() -> Setup {
    Setup {
        cdn: CdnPlan::Cloudflare {
            dns_account_id: DNS_ACCOUNT,
            real_ip: RealIp::cloudflare(vec!["173.245.48.0/20".to_owned()]),
        },
        ..Setup::new()
    }
}

#[tokio::test]
async fn without_a_cdn_certificates_use_http_and_nothing_else_is_touched() {
    let panel = panel();
    let setup = Setup::new();
    let results = setup.run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].cdn, None);
    let state = panel.state();
    assert_eq!(state.certs[0].record.challenge, CertificateChallenge::Http);
    assert!(state.real_ip.is_empty());
    assert!(
        setup
            .cloudflare
            .edge_checked
            .lock()
            .expect("edge")
            .is_empty()
    );
}

#[tokio::test]
async fn through_cloudflare_certificates_use_dns_validation_with_the_account() {
    let panel = panel();
    let results = through_cloudflare().run(&panel, &["a.com"]).await;
    assert_ok(&results);
    assert_eq!(
        panel.state().certs[0].record.challenge,
        CertificateChallenge::Dns {
            dns_account_id: DNS_ACCOUNT
        }
    );
}

#[tokio::test]
async fn through_cloudflare_a_failed_http_record_is_not_retried() {
    let panel = panel();
    panel.add_cert(&["a.com"], CertificateStatus::Failed);
    let results = through_cloudflare().run(&panel, &["a.com"]).await;
    assert_ok(&results);
    let state = panel.state();
    assert_eq!((state.requested, state.reapplied), (1, 0));
}

#[tokio::test]
async fn through_cloudflare_a_failed_record_of_the_same_dns_account_is_retried() {
    let panel = panel();
    let id = panel.add_cert(&["a.com"], CertificateStatus::Failed);
    panel.state().certs[0].record.challenge = CertificateChallenge::Dns {
        dns_account_id: DNS_ACCOUNT,
    };
    let results = through_cloudflare().run(&panel, &["a.com"]).await;
    assert_ok(&results);
    let state = panel.state();
    assert_eq!((state.requested, state.reapplied), (0, 1));
    assert_eq!(state.certs[0].record.id, id);
}

#[tokio::test]
async fn through_cloudflare_real_ip_is_switched_on_for_the_new_site() {
    let panel = panel();
    let results = through_cloudflare().run(&panel, &["a.com"]).await;
    assert_ok(&results);
    let state = panel.state();
    let site = state.sites[0].site.id;
    assert_eq!(
        state.real_ip.get(&site),
        Some(&RealIp::cloudflare(vec!["173.245.48.0/20".to_owned()]))
    );
}

#[tokio::test]
async fn through_cloudflare_a_site_without_real_ip_is_a_failure() {
    let panel = panel();
    panel.state().real_ip_error = Some("nginx -t failed".to_owned());
    let results = through_cloudflare().run(&panel, &["a.com"]).await;
    assert_eq!(results[0].status, DomainStatus::Failed);
    assert!(
        results[0].note.starts_with("网站已建好，但没能开启真实 IP"),
        "{}",
        results[0].note
    );
    assert!(
        results[0].note.contains("nginx -t failed"),
        "{}",
        results[0].note
    );
    assert_eq!(results[0].site, Some(SiteOutcome::Failed));
}

#[tokio::test]
async fn through_cloudflare_a_failed_edge_check_is_only_a_warning() {
    let panel = panel();
    let mut setup = through_cloudflare();
    let mut cloudflare = FakeCloudflare::default();
    cloudflare
        .edge_errors
        .insert("b.com".to_owned(), "HTTP 526".to_owned());
    setup.cloudflare = Arc::new(cloudflare);
    let results = setup.run(&panel, &["a.com", "b.com"]).await;
    assert_ok(&results);
    assert_eq!(results[0].cdn, Some(CdnOutcome::Active));
    assert_eq!(results[1].cdn, Some(CdnOutcome::Unverified));
    assert_eq!(results[1].https, Some(HttpsOutcome::Active));
    assert!(results[1].note.contains("HTTP 526"), "{}", results[1].note);
    assert!(
        results[1].note.contains("Full (strict)"),
        "{}",
        results[1].note
    );
    assert_eq!(
        *setup.cloudflare.edge_checked.lock().expect("edge"),
        ["a.com", "b.com"]
    );
}
