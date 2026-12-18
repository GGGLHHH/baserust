use std::fmt;
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex, MutexGuard};

use super::{
    CLOUDFLARE_DNS_ACCOUNT, Cdn, CertificateChallenge, Clock, CloudflareToken, DomainName,
    DomainOutcome, HostingPanel, IdGenerator, PanelError, ProxyTarget, RealIp, SiteBatchSummary,
    domain_list,
};
use crate::kernel::pagination::{OffsetPosition, Page};
use async_trait::async_trait;
use time::Duration;
use uuid::Uuid;

use super::batch_lease::{BatchLease, LeasedPacer};
use super::batch_preview::{self, BatchRequest};
use super::{
    BatchLimits, BatchOwnership, BatchPacer, BatchPlan, BatchProgress, BatchStatus, CdnPlan,
    ExistingCertificate, ListSiteBatchesInput, OpsError, PanelAccess, PanelEnvironment,
    PanelHandles, PreviewOutput, PreviewSiteBatchInput, SiteBatch, SiteBatchLauncher,
    SiteBatchRepository, SiteBatchRunner, SiteBatchUseCase, SubmitSiteBatchInput,
};

const MAX_DOMAINS: usize = 100;
const DEFAULT_PAGE_SIZE: u64 = 10;
const MAX_PAGE_SIZE: u64 = 100;
/// 心跳停了这么久，就认为执行它的进程已经没了。心跳每 15 秒一次，留了三次的余量。
const STALLED_AFTER: Duration = Duration::seconds(60);

/// 批量建站的用例，以及在后台执行它的那一半。
///
/// 任务由收下提交的这个进程执行：提交后经 [`SiteBatchLauncher`] 交给后台，后台再调 [`Self::execute`]。
/// 不从库里捞「待执行」的——连着同一个库的可能还有另一个版本的进程。
pub struct SiteBatchService {
    access: PanelAccess,
    batches: Arc<dyn SiteBatchRepository>,
    pacer: Arc<dyn BatchPacer>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGenerator>,
    limits: BatchLimits,
    launcher: Arc<dyn SiteBatchLauncher>,
    /// 这个进程正在跑的那一批，维护任务据此报心跳。
    running: Mutex<Option<RunningBatch>>,
}

#[derive(Clone)]
struct RunningBatch {
    id: Uuid,
    lease: Arc<BatchLease>,
}

/// 一批等着执行的任务。
pub struct SiteBatchJob {
    batch_id: Uuid,
    plan: BatchPlan,
    handles: PanelHandles,
}

impl Debug for SiteBatchJob {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteBatchJob")
            .field("batch_id", &self.batch_id)
            .finish_non_exhaustive()
    }
}

impl Debug for SiteBatchService {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteBatchService").finish_non_exhaustive()
    }
}

/// 走 CDN 要用到的、预览时只读地查好的东西。
enum CdnPreparation {
    None,
    Cloudflare {
        token: CloudflareToken,
        ranges: Vec<String>,
        /// 面板里已有的那个 DNS 账户;还没建过为空(提交时才建)。
        dns_account: Option<i64>,
    },
}

impl CdnPreparation {
    const fn cdn(&self) -> Cdn {
        match self {
            Self::None => Cdn::None,
            Self::Cloudflare { .. } => Cdn::Cloudflare,
        }
    }

    /// 这批证书的验证方式;要用的 DNS 账户还没建时为空。
    const fn challenge(&self) -> Option<CertificateChallenge> {
        match self {
            Self::None => Some(CertificateChallenge::Http),
            Self::Cloudflare { dns_account, .. } => match dns_account {
                Some(dns_account_id) => Some(CertificateChallenge::Dns {
                    dns_account_id: *dns_account_id,
                }),
                None => None,
            },
        }
    }

    /// 记进预览指纹的内容:账户、IP 段变了,预览就该重做。
    fn snapshot(&self) -> String {
        match self {
            Self::None => String::new(),
            Self::Cloudflare {
                ranges,
                dns_account,
                ..
            } => format!(
                "dns={}\nips={}",
                dns_account.map_or_else(|| "-".to_owned(), |id| id.to_string()),
                ranges.join(",")
            ),
        }
    }
}

/// 校验过的输入，加上这次用的面板连接。
struct Prepared {
    domains: Vec<DomainName>,
    proxy: ProxyTarget,
    existing_certificate: ExistingCertificate,
    cdn: CdnPreparation,
    environment: PanelEnvironment,
    handles: PanelHandles,
    preview: PreviewOutput,
}

impl SiteBatchService {
    #[must_use]
    pub fn new(
        access: PanelAccess,
        batches: Arc<dyn SiteBatchRepository>,
        pacer: Arc<dyn BatchPacer>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdGenerator>,
        launcher: Arc<dyn SiteBatchLauncher>,
        limits: BatchLimits,
    ) -> Self {
        Self {
            access,
            batches,
            pacer,
            clock,
            ids,
            limits,
            launcher,
            running: Mutex::new(None),
        }
    }

    /// 执行一批，直到每个域名都有结果，或者服务要停了。
    pub async fn execute(&self, job: SiteBatchJob) {
        let SiteBatchJob {
            batch_id,
            plan,
            handles,
        } = job;
        let lease = Arc::new(BatchLease::new(self.pacer.elapsed()));
        let _running = self.track_running(RunningBatch {
            id: batch_id,
            lease: Arc::clone(&lease),
        });
        let pacer: Arc<dyn BatchPacer> = Arc::new(LeasedPacer {
            inner: Arc::clone(&self.pacer),
            lease: Arc::clone(&lease),
        });
        let runner = SiteBatchRunner::new(
            handles.panel,
            handles.probe,
            self.access.cloudflare(),
            Arc::clone(&pacer),
            self.limits,
        );
        let progress = StoredProgress {
            batch_id,
            lease: &lease,
            batches: self.batches.as_ref(),
        };
        let outcomes = runner.run(&plan, &progress).await;
        let all_succeeded = outcomes.iter().all(DomainOutcome::succeeded);
        let status = if pacer.is_stopping() && !all_succeeded {
            BatchStatus::Interrupted
        } else {
            BatchStatus::Completed
        };
        // 存不下来也不重试：心跳停了之后会被标成中断，每个域名的进展已经逐条存过。
        if let Err(error) = self
            .batches
            .finish(batch_id, status, self.clock.now(), &outcomes)
            .await
        {
            tracing::error!(%batch_id, %error, "failed to store the result of a site batch");
        }
    }

    /// 定期维护：给正在跑的任务报心跳，给没人管的任务收尾。
    pub async fn upkeep(&self) -> Result<(), OpsError> {
        let running = self.running()?.clone();
        if let Some(RunningBatch { id, lease }) = running {
            // 先记时刻再发请求：请求在路上耽搁的时间不能算进有效期里。
            let sent_at = self.pacer.elapsed();
            match self.batches.heartbeat(id).await? {
                BatchOwnership::Held => lease.renew(sent_at),
                BatchOwnership::Lost => lease.lose(),
            }
        }
        for mut batch in self.batches.find_stalled(STALLED_AFTER).await? {
            tracing::warn!(
                batch_id = %batch.id,
                "site batch lost its worker; marking it interrupted"
            );
            for outcome in &mut batch.outcomes {
                outcome.interrupt();
            }
            self.batches
                .finish(
                    batch.id,
                    BatchStatus::Interrupted,
                    self.clock.now(),
                    &batch.outcomes,
                )
                .await?;
        }
        Ok(())
    }

    fn running(&self) -> Result<MutexGuard<'_, Option<RunningBatch>>, OpsError> {
        self.running
            .lock()
            .map_err(|error| OpsError::Unavailable(error.to_string()))
    }

    /// 登记正在跑的这一批，返回值销毁时撤销登记。
    fn track_running(&self, batch: RunningBatch) -> RunningGuard<'_> {
        set_running(&self.running, Some(batch));
        RunningGuard {
            running: &self.running,
        }
    }

    async fn prepare(&self, input: PreviewSiteBatchInput) -> Result<Prepared, OpsError> {
        let parsed = domain_list::parse(&input.domains);
        if parsed.valid.is_empty() {
            return Err(OpsError::NoValidDomain);
        }
        if parsed.valid.len() > MAX_DOMAINS {
            return Err(OpsError::TooManyDomains);
        }
        let proxy: ProxyTarget = input
            .proxy
            .parse()
            .map_err(|reason| OpsError::InvalidProxy {
                raw: input.proxy.clone(),
                reason,
            })?;
        let settings = self.access.settings().await?;
        if !settings.allowed_proxies.contains(&proxy) {
            return Err(OpsError::ProxyNotAllowed);
        }
        let cdn = match input.cdn {
            Cdn::None => CdnPreparation::None,
            Cdn::Cloudflare => {
                let token = self.access.cloudflare_token(&settings)?;
                let ranges = self
                    .access
                    .cloudflare()
                    .ip_ranges()
                    .await
                    .map_err(|error| OpsError::Cloudflare(error.0))?;
                CdnPreparation::Cloudflare {
                    token,
                    ranges,
                    dns_account: None,
                }
            }
        };
        let handles = self.access.connect(&settings)?;
        let cdn = match cdn {
            CdnPreparation::Cloudflare { token, ranges, .. } => CdnPreparation::Cloudflare {
                token,
                ranges,
                dns_account: cloudflare_account(handles.panel.as_ref()).await?,
            },
            CdnPreparation::None => CdnPreparation::None,
        };
        let environment =
            PanelEnvironment::inspect(handles.panel.as_ref(), &settings.acme_account_email).await?;
        let preview = batch_preview::build(
            handles.panel.as_ref(),
            &BatchRequest {
                panel_address: &settings.address,
                domains: &parsed.valid,
                proxy: &proxy,
                existing_certificate: input.existing_certificate,
                environment: &environment,
                now: self.clock.now(),
                cdn: cdn.cdn(),
                challenge: cdn.challenge(),
                cdn_snapshot: cdn.snapshot(),
            },
            parsed.invalid,
        )
        .await?;
        Ok(Prepared {
            domains: parsed.valid,
            proxy,
            existing_certificate: input.existing_certificate,
            cdn,
            environment,
            handles,
            preview,
        })
    }
}

#[async_trait]
impl SiteBatchUseCase for SiteBatchService {
    async fn preview(&self, input: PreviewSiteBatchInput) -> Result<PreviewOutput, OpsError> {
        Ok(self.prepare(input).await?.preview)
    }

    async fn submit(&self, input: SubmitSiteBatchInput) -> Result<SiteBatch, OpsError> {
        let prepared = self.prepare(input.batch).await?;
        if prepared.preview.fingerprint != input.fingerprint {
            return Err(OpsError::PreviewOutdated);
        }
        // 预览只读;真要做了,才在面板里建好(或更新)DNS 账户。
        let cdn_plan = match prepared.cdn {
            CdnPreparation::None => CdnPlan::None,
            CdnPreparation::Cloudflare {
                token,
                ranges,
                dns_account,
            } => CdnPlan::Cloudflare {
                dns_account_id: ensure_cloudflare_account(
                    prepared.handles.panel.as_ref(),
                    &token,
                    dns_account,
                )
                .await?,
                real_ip: RealIp::cloudflare(ranges),
            },
        };
        let now = self.clock.now();
        let batch = SiteBatch {
            id: self.ids.new_id(),
            submitted_by: input.actor,
            proxy: prepared.proxy.clone(),
            existing_certificate: prepared.existing_certificate,
            cdn: prepared.preview.cdn,
            status: BatchStatus::Running,
            created_at: now,
            finished_at: None,
            outcomes: prepared
                .domains
                .iter()
                .cloned()
                .map(DomainOutcome::waiting)
                .collect(),
        };
        // 「同时只有一批」由仓储保证：两个人同时提交，只有一个写得进去。
        self.batches.create(&batch).await?;
        let launched = self.launcher.launch(SiteBatchJob {
            batch_id: batch.id,
            plan: BatchPlan {
                domains: prepared.domains,
                proxy: prepared.proxy,
                existing_certificate: prepared.existing_certificate,
                environment: prepared.environment,
                cdn: cdn_plan,
            },
            handles: prepared.handles,
        });
        if let Err(error) = launched {
            // 没人会执行它：马上收尾，别占着「正在跑」的位置。
            let mut outcomes = batch.outcomes;
            for outcome in &mut outcomes {
                outcome.interrupt();
            }
            self.batches
                .finish(batch.id, BatchStatus::Interrupted, now, &outcomes)
                .await?;
            return Err(error);
        }
        Ok(batch)
    }

    async fn list(&self, input: ListSiteBatchesInput) -> Result<Page<SiteBatchSummary>, OpsError> {
        let position = OffsetPosition {
            page: input.page.unwrap_or(1).max(1),
            size: input
                .size
                .filter(|size| *size > 0)
                .unwrap_or(DEFAULT_PAGE_SIZE)
                .min(MAX_PAGE_SIZE),
        };
        self.batches.list(position).await
    }

    async fn get(&self, batch_id: Uuid) -> Result<SiteBatch, OpsError> {
        self.batches
            .find(batch_id)
            .await?
            .ok_or(OpsError::BatchNotFound)
    }
}

/// 面板里批量建站用的那个 Cloudflare DNS 账户。
async fn cloudflare_account(panel: &dyn HostingPanel) -> Result<Option<i64>, OpsError> {
    Ok(panel
        .dns_accounts()
        .await?
        .into_iter()
        .find(|account| account.name == CLOUDFLARE_DNS_ACCOUNT)
        .map(|account| account.id))
}

/// 确保有那个 DNS 账户、授权是现在的 Token,返回它的编号。
async fn ensure_cloudflare_account(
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
    cloudflare_account(panel).await?.ok_or_else(|| {
        OpsError::Panel(PanelError::Rejected(
            "面板收下了新建 DNS 账户的请求,但账户列表里没有它".to_owned(),
        ))
    })
}

/// 执行正常结束、panic 或被丢弃时都会撤销登记：不再替它报心跳，它才会被收尾。
struct RunningGuard<'a> {
    running: &'a Mutex<Option<RunningBatch>>,
}

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        set_running(self.running, None);
    }
}

fn set_running(running: &Mutex<Option<RunningBatch>>, batch: Option<RunningBatch>) {
    match running.lock() {
        Ok(mut running) => *running = batch,
        Err(error) => tracing::error!(%error, "failed to track the running site batch"),
    }
}

/// 把每个域名的进展逐条存下来。
struct StoredProgress<'a> {
    batch_id: Uuid,
    lease: &'a BatchLease,
    batches: &'a dyn SiteBatchRepository,
}

#[async_trait]
impl BatchProgress for StoredProgress<'_> {
    async fn record(&self, outcome: &DomainOutcome) {
        match self.batches.record_outcome(self.batch_id, outcome).await {
            Ok(BatchOwnership::Held) => {}
            // 每次动手之前都会先汇报一次进展，所以最晚到这里就知道该停了。
            Ok(BatchOwnership::Lost) => self.lease.lose(),
            Err(error) => tracing::error!(
                batch_id = %self.batch_id,
                domain = %outcome.domain,
                %error,
                "failed to store the progress of a domain"
            ),
        }
    }
}
