//! 预览、提交、进度、中断。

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

use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use baserust_core::features::ops::{
    Actor, BatchLimits, BatchPacer as _, BatchStatus, BatchStep, CertificateChange,
    CertificateStatus, Clock, CloudflareToken, DomainOutcome, DomainStatus, ExistingCertificate,
    InMemoryPanelSettingsRepository, InMemorySiteBatchRepository, ListSiteBatchesInput, OpsError,
    PanelAccess, PanelApiKey, PanelSettingsService, PanelSettingsUseCase as _,
    PreviewSiteBatchInput, SiteBatchJob, SiteBatchLauncher, SiteBatchRepository as _,
    SiteBatchService, SiteBatchUseCase as _, SiteChange, SubmitSiteBatchInput, SystemClock,
    UpdatePanelSettingsInput, UuidGenerator,
};
use fake_access::{FakeCipher, FakeFactory};
use fake_panel::{CertPlan, FakeCloudflare, FakePacer, FakePanel, NOW};
use time::{Duration, OffsetDateTime};
use tokio::task;
use uuid::Uuid;

struct AdjustableClock(Mutex<OffsetDateTime>);

impl Clock for AdjustableClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().expect("clock")
    }
}

/// 收下的任务先放着，测试自己决定什么时候执行；`closed` 时拒收。
#[derive(Default)]
struct HeldJobs {
    jobs: Mutex<Vec<SiteBatchJob>>,
    closed: bool,
}

impl SiteBatchLauncher for HeldJobs {
    fn launch(&self, job: SiteBatchJob) -> Result<(), OpsError> {
        if self.closed {
            return Err(OpsError::Unavailable("stopping".to_owned()));
        }
        self.jobs.lock().expect("jobs").push(job);
        Ok(())
    }
}

struct Setup {
    access: PanelAccess,
    launcher: Arc<HeldJobs>,
    service: SiteBatchService,
    panel: Arc<FakePanel>,
    batches: Arc<InMemorySiteBatchRepository>,
    clock: Arc<AdjustableClock>,
    pacer: Arc<FakePacer>,
}

fn actor() -> Actor {
    Actor {
        user_id: Uuid::from_u128(2),
        account: "owner".to_owned(),
    }
}

async fn setup() -> Setup {
    setup_with(HeldJobs::default()).await
}

async fn setup_with(launcher: HeldJobs) -> Setup {
    let launcher = Arc::new(launcher);
    let panel = Arc::new(FakePanel::new());
    let access = PanelAccess::new(
        Arc::new(InMemoryPanelSettingsRepository::default()),
        Arc::new(FakeCipher::new(Some(1))),
        Arc::new(FakeFactory::new(&panel)),
        Arc::new(FakeCloudflare::default()),
    );
    PanelSettingsService::new(access.clone(), Arc::new(SystemClock))
        .update_settings(UpdatePanelSettingsInput {
            address: "127.0.0.1:27086".to_owned(),
            trusted_certificate: String::new(),
            api_key: Some(PanelApiKey::new("key".to_owned())),
            cloudflare_token: Some(CloudflareToken::new("cf-token".to_owned())),
            https_check_host: String::new(),
            acme_account_email: String::new(),
            allowed_proxies: vec!["http://127.0.0.1:8868".to_owned()],
            actor: actor(),
        })
        .await
        .expect("settings");
    let clock = Arc::new(AdjustableClock(Mutex::new(NOW)));
    let repository_clock = Arc::clone(&clock);
    let batches = Arc::new(InMemorySiteBatchRepository::new(repository_clock));
    let pacer = Arc::new(FakePacer::default());
    let service_batches = Arc::clone(&batches);
    let service_pacer = Arc::clone(&pacer);
    let service_clock = Arc::clone(&clock);
    let service_launcher = Arc::clone(&launcher);
    Setup {
        access: access.clone(),
        service: SiteBatchService::new(
            access,
            service_batches,
            service_pacer,
            service_clock,
            Arc::new(UuidGenerator),
            service_launcher,
            BatchLimits::default(),
        ),
        launcher,
        panel,
        batches,
        clock,
        pacer,
    }
}

fn request(domains: &str) -> PreviewSiteBatchInput {
    PreviewSiteBatchInput {
        domains: domains.to_owned(),
        proxy: "127.0.0.1:8868".to_owned(),
        existing_certificate: ExistingCertificate::Replace,
    }
}

impl Setup {
    async fn submit(&self, domains: &str) -> Result<Uuid, OpsError> {
        let preview = self.service.preview(request(domains)).await?;
        self.submit_with(domains, preview.fingerprint).await
    }

    async fn submit_with(&self, domains: &str, fingerprint: String) -> Result<Uuid, OpsError> {
        self.service
            .submit(SubmitSiteBatchInput {
                batch: request(domains),
                fingerprint,
                actor: actor(),
            })
            .await
            .map(|batch| batch.id)
    }

    async fn run_next(&self) {
        let job = self
            .launcher
            .jobs
            .lock()
            .expect("jobs")
            .pop()
            .expect("a job");
        self.service.execute(job).await;
    }

    /// 一边执行一边照常维护，像真的后台那样。
    async fn run_next_with_upkeep(&self) {
        tokio::select! {
            biased;
            () = self.run_next() => {}
            () = async {
                loop {
                    self.service.upkeep().await.expect("upkeep");
                    task::yield_now().await;
                }
            } => {}
        }
    }
}

#[tokio::test]
async fn preview_retries_a_failed_record_only_under_the_current_acme_account() {
    let setup = setup().await;
    setup.panel.add_cert(&["a.com"], CertificateStatus::Failed);
    setup.panel.add_cert(&["b.com"], CertificateStatus::Failed);
    setup.panel.state().certs[1].record.acme_account_id = 2;

    let preview = setup
        .service
        .preview(request("a.com b.com"))
        .await
        .expect("preview");

    let [a, b] = preview.domains.as_slice() else {
        panic!("two domains")
    };
    assert_eq!(a.certificate, CertificateChange::Retry);
    assert_eq!(b.certificate, CertificateChange::Request);
}

#[tokio::test]
async fn preview_changes_nothing_and_describes_what_would_happen() {
    let setup = setup().await;
    setup.panel.add_shared_site(&["a.com", "x.com"]);
    setup.panel.add_site("b.com", &["b.com"], None);
    setup.panel.add_cert(&["b.com"], CertificateStatus::Ready);

    let preview = setup
        .service
        .preview(request("a.com b.com c.com *.d.com"))
        .await
        .expect("preview");

    let [a, b, c] = preview.domains.as_slice() else {
        panic!("three domains")
    };
    assert_eq!(a.sites[0].change, SiteChange::Split);
    assert_eq!(a.sites[0].other_domains, ["x.com"]);
    assert_eq!(a.certificate, CertificateChange::Request);
    assert_eq!(a.shares_certificate_with, ["x.com"]);
    assert_eq!(b.sites[0].change, SiteChange::Delete);
    assert_eq!(b.certificate, CertificateChange::Replace);
    assert!(c.sites.is_empty());
    assert!(b.shares_certificate_with.is_empty() && c.shares_certificate_with.is_empty());
    assert_eq!(
        preview.shared_certificates.len(),
        1,
        "a single-domain certificate is not shared"
    );
    assert_eq!(preview.invalid[0].raw, "*.d.com");
    assert_eq!(preview.shared_certificates[0].still_needed_by, ["x.com"]);
    assert_eq!(setup.panel.state().writes, 0);
}

#[tokio::test]
async fn submitting_after_the_panel_changed_is_rejected_as_outdated() {
    let setup = setup().await;
    let preview = setup
        .service
        .preview(request("a.com"))
        .await
        .expect("preview");
    setup.panel.add_site("a.com", &["a.com"], None);
    assert_eq!(
        setup.submit_with("a.com", preview.fingerprint).await,
        Err(OpsError::PreviewOutdated)
    );
}

#[tokio::test]
async fn a_fingerprint_belongs_to_the_input_it_was_made_for() {
    let setup = setup().await;
    let preview = setup
        .service
        .preview(request("a.com"))
        .await
        .expect("preview");
    assert_eq!(
        setup.submit_with("a.com b.com", preview.fingerprint).await,
        Err(OpsError::PreviewOutdated)
    );
}

#[tokio::test]
async fn a_proxy_outside_the_allowed_list_is_rejected() {
    let setup = setup().await;
    for (proxy, allowed) in [
        ("127.0.0.1:8868", true),
        ("http://127.0.0.1:8868/", true),
        ("127.0.0.1:5432", false),
        ("http://127.0.0.1:8868/admin", false),
    ] {
        let result = setup
            .service
            .preview(PreviewSiteBatchInput {
                proxy: proxy.to_owned(),
                ..request("a.com")
            })
            .await;
        if allowed {
            result.expect(proxy);
        } else {
            assert_eq!(result.err(), Some(OpsError::ProxyNotAllowed), "{proxy}");
        }
    }
}

#[tokio::test]
async fn one_hundred_domains_are_accepted_and_one_more_is_not() {
    let setup = setup().await;
    let domains = |count: usize| {
        (0..count)
            .map(|index| format!("d{index}.com"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    setup
        .service
        .preview(request(&domains(100)))
        .await
        .expect("100");
    assert_eq!(
        setup.service.preview(request(&domains(101))).await.err(),
        Some(OpsError::TooManyDomains)
    );
    assert_eq!(
        setup.service.preview(request(" *.a.com ")).await.err(),
        Some(OpsError::NoValidDomain)
    );
}

#[tokio::test]
async fn of_two_simultaneous_submissions_exactly_one_is_accepted() {
    let setup = setup().await;
    let results: [_; 2] = tokio::join!(setup.submit("a.com"), setup.submit("b.com")).into();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(results.contains(&Err(OpsError::BatchRunning)));
    let list = setup
        .service
        .list(ListSiteBatchesInput {
            page: None,
            size: None,
        })
        .await
        .expect("list");
    assert_eq!(list.items.len(), 1);
}

#[tokio::test]
async fn a_submitted_batch_runs_to_completion_and_frees_the_slot() {
    let setup = setup().await;
    let id = setup.submit("a.com b.com").await.expect("submit");
    let waiting = setup.service.get(id).await.expect("batch");
    assert_eq!(waiting.status, BatchStatus::Running);
    assert_eq!(waiting.outcomes[0].status, DomainStatus::Waiting);

    setup.run_next().await;

    let done = setup.service.get(id).await.expect("batch");
    assert_eq!(done.status, BatchStatus::Completed);
    assert!(done.finished_at.is_some());
    assert!(done.outcomes.iter().all(DomainOutcome::succeeded));
    assert_eq!(done.outcomes[0].domain.as_str(), "a.com");
    setup.submit("c.com").await.expect("the slot is free again");
}

#[tokio::test]
async fn a_shutdown_in_the_middle_marks_the_batch_interrupted() {
    let setup = setup().await;
    let id = setup.submit("a.com").await.expect("submit");
    setup.pacer.stop_now();
    setup.run_next().await;
    let batch = setup.service.get(id).await.expect("batch");
    assert_eq!(batch.status, BatchStatus::Interrupted);
    assert!(batch.outcomes[0].note.contains("中断"));
}

/// 执行它的进程没了：心跳停了 60 秒后，由任意一个活着的进程收尾。
#[tokio::test]
async fn a_batch_without_heartbeat_for_60_seconds_becomes_interrupted() {
    let setup = setup().await;
    let id = setup.submit("a.com b.com").await.expect("submit");
    let mut halfway = setup.service.get(id).await.expect("batch").outcomes[0].clone();
    halfway.status = DomainStatus::Running;
    halfway.step = Some(BatchStep::Site);
    setup
        .batches
        .record_outcome(id, &halfway)
        .await
        .expect("record");

    *setup.clock.0.lock().expect("clock") = NOW + Duration::seconds(59);
    setup.service.upkeep().await.expect("upkeep");
    assert_eq!(
        setup.service.get(id).await.expect("batch").status,
        BatchStatus::Running
    );

    *setup.clock.0.lock().expect("clock") = NOW + Duration::seconds(61);
    setup.service.upkeep().await.expect("upkeep");
    let batch = setup.service.get(id).await.expect("batch");
    assert_eq!(batch.status, BatchStatus::Interrupted);
    assert!(
        batch.outcomes[0].note.contains("切换网站"),
        "{}",
        batch.outcomes[0].note
    );
    assert!(
        batch.outcomes[1].note.contains("还没开始"),
        "{}",
        batch.outcomes[1].note
    );
}

/// 执行到一半 panic（或被丢弃）之后不能再替它报心跳，否则它会永远停在「正在跑」。
#[tokio::test]
async fn an_execution_that_was_dropped_stops_sending_heartbeats() {
    let setup = setup().await;
    let id = setup.submit("a.com").await.expect("submit");
    let job = setup
        .launcher
        .jobs
        .lock()
        .expect("jobs")
        .pop()
        .expect("a job");
    tokio::select! {
        biased;
        () = setup.service.execute(job) => panic!("it should still be waiting"),
        () = task::yield_now() => {}
    }

    *setup.clock.0.lock().expect("clock") = NOW + Duration::seconds(61);
    setup.service.upkeep().await.expect("upkeep");
    assert_eq!(
        setup.service.get(id).await.expect("batch").status,
        BatchStatus::Interrupted
    );
}

#[tokio::test]
async fn asking_for_an_unknown_batch_is_not_found() {
    assert_eq!(
        setup().await.service.get(Uuid::from_u128(9)).await.err(),
        Some(OpsError::BatchNotFound)
    );
}
#[tokio::test]
async fn a_batch_nobody_will_run_does_not_block_the_next_one() {
    let setup = setup_with(HeldJobs {
        closed: true,
        ..HeldJobs::default()
    })
    .await;
    assert!(matches!(
        setup.submit("a.com").await,
        Err(OpsError::Unavailable(_))
    ));
    let list = setup
        .service
        .list(ListSiteBatchesInput {
            page: None,
            size: None,
        })
        .await
        .expect("list");
    assert_eq!(list.items[0].status, BatchStatus::Interrupted);
}
/// 提交之后、开始执行之前，另一个进程已经把它标成中断：什么都不许动。
#[tokio::test]
async fn a_batch_given_up_before_it_started_touches_nothing() {
    let setup = setup().await;
    let id = setup.submit("a.com b.com").await.expect("submit");
    setup
        .batches
        .finish(id, BatchStatus::Interrupted, NOW, &[])
        .await
        .expect("taken over");
    setup.run_next().await;
    assert_eq!(setup.panel.state().writes, 0);
}

#[tokio::test]
async fn losing_the_batch_while_it_runs_stops_the_work() {
    let setup = setup().await;
    setup.panel.plan("a.com", &[CertPlan::Hang]);
    let id = setup.submit("a.com").await.expect("submit");
    tokio::join!(setup.run_next(), async {
        for _ in 0..3 {
            task::yield_now().await;
        }
        setup
            .batches
            .finish(id, BatchStatus::Interrupted, NOW, &[])
            .await
            .expect("taken over");
        setup.service.upkeep().await.expect("upkeep");
    });
    assert!(
        setup.pacer.elapsed() < StdDuration::from_secs(30),
        "{:?}",
        setup.pacer.elapsed()
    );
    assert!(setup.panel.state().sites.is_empty());
}

/// 心跳一直续不上（连不上库、机器休眠过）：在别人接手之前自己先停。
#[tokio::test]
async fn a_batch_whose_heartbeat_cannot_be_renewed_stops_before_others_give_up_on_it() {
    let setup = setup().await;
    setup.panel.plan("a.com", &[CertPlan::Hang]);
    let id = setup.submit("a.com").await.expect("submit");
    setup.run_next().await;
    assert!(setup.pacer.elapsed() < StdDuration::from_secs(60));
    assert_eq!(
        setup.service.get(id).await.expect("batch").status,
        BatchStatus::Interrupted
    );
}

#[tokio::test]
async fn the_preview_belongs_to_the_panel_it_was_made_on() {
    let setup = setup().await;
    let preview = setup
        .service
        .preview(request("a.com"))
        .await
        .expect("preview");
    PanelSettingsService::new(setup.access.clone(), Arc::new(SystemClock))
        .update_settings(UpdatePanelSettingsInput {
            address: "10.0.0.9:27086".to_owned(),
            trusted_certificate: String::new(),
            api_key: None,
            cloudflare_token: None,
            https_check_host: String::new(),
            acme_account_email: String::new(),
            allowed_proxies: vec!["http://127.0.0.1:8868".to_owned()],
            actor: actor(),
        })
        .await
        .expect("another panel");
    assert_eq!(
        setup.submit_with("a.com", preview.fingerprint).await,
        Err(OpsError::PreviewOutdated)
    );
}

/// 心跳按时续上的话，跑多久都行：一批 100 个域名要跑很久。
#[tokio::test]
async fn a_batch_that_keeps_its_heartbeat_may_run_far_longer_than_the_lease() {
    let setup = setup().await;
    setup
        .panel
        .state()
        .cert_polls
        .insert("a.com".to_owned(), 100);
    let id = setup.submit("a.com").await.expect("submit");
    setup.run_next_with_upkeep().await;
    assert!(setup.pacer.elapsed() > StdDuration::from_secs(150));
    let batch = setup.service.get(id).await.expect("batch");
    assert!(batch.outcomes[0].succeeded(), "{}", batch.outcomes[0].note);
}

#[tokio::test]
async fn a_batch_with_failures_is_completed_not_interrupted() {
    let setup = setup().await;
    setup.panel.plan("a.com", &[CertPlan::Hang]);
    let id = setup.submit("a.com b.com").await.expect("submit");
    setup.run_next_with_upkeep().await;
    let batch = setup.service.get(id).await.expect("batch");
    assert_eq!(batch.status, BatchStatus::Completed);
    assert!(
        batch.outcomes[0].note.contains("300 秒"),
        "{}",
        batch.outcomes[0].note
    );
    assert!(batch.outcomes[1].succeeded());
    let list = setup
        .service
        .list(ListSiteBatchesInput {
            page: None,
            size: None,
        })
        .await
        .expect("list");
    assert_eq!((list.items[0].succeeded, list.items[0].failed), (1, 1));
}

#[tokio::test]
async fn waiting_for_a_slow_panel_takes_time_in_the_background_too() {
    let setup = setup().await;
    setup.panel.state().site_lag = u32::MAX - 1;
    let id = setup.submit("a.com").await.expect("submit");
    setup.run_next_with_upkeep().await;
    let batch = setup.service.get(id).await.expect("batch");
    assert!(
        batch.outcomes[0].note.contains("一直没有它"),
        "{}",
        batch.outcomes[0].note
    );
}
#[test]
fn batch_status_text_reads_back_as_itself() {
    for (status, text) in [
        (BatchStatus::Running, "running"),
        (BatchStatus::Completed, "completed"),
        (BatchStatus::Interrupted, "interrupted"),
    ] {
        assert_eq!(status.as_str(), text);
        assert_eq!(text.parse(), Ok(status));
    }
    "done".parse::<BatchStatus>().expect_err("not a status");
}
