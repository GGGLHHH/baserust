use std::collections::HashSet;
use std::fmt;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;
use std::time::Duration;

use super::{
    BatchStep, CdnOutcome, Certificate, CertificateOutcome, CertificateState, CertificateStatus,
    DomainName, DomainOutcome, DomainStatus, HttpsOutcome, PanelSite, SiteOutcome,
};
use futures_util::future::BoxFuture;
use futures_util::lock::Mutex;
use futures_util::{FutureExt as _, StreamExt as _, stream};

use super::panel_queries::{self, Holder};
use super::{
    BatchLimits, BatchPacer, BatchPlan, BatchProgress, CdnPlan, Cloudflare, ExistingCertificate,
    HostingPanel, HttpsProbe, NewProxySite, PanelError, Pause, ProbeError,
};

/// 查网站有没有出现 / 消失的间隔上限。
const SITE_POLL_LIMIT: Duration = Duration::from_secs(1);

/// 批量建站：每个域名单独申请证书，签发后建反代网站并绑定证书。
///
/// 规则照 rust-tw 仓库的 `scripts/1panel-batch-site/batch_sites.py`(同一套规则的 Python 版)。两条贯穿始终的约束：
/// 任何一个域名的失败只影响它自己；新的先就位，再动旧的。
pub struct SiteBatchRunner {
    panel: Arc<dyn HostingPanel>,
    probe: Arc<dyn HttpsProbe>,
    cloudflare: Arc<dyn Cloudflare>,
    pacer: Arc<dyn BatchPacer>,
    limits: BatchLimits,
}

impl Debug for SiteBatchRunner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteBatchRunner")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl SiteBatchRunner {
    #[must_use]
    pub fn new(
        panel: Arc<dyn HostingPanel>,
        probe: Arc<dyn HttpsProbe>,
        cloudflare: Arc<dyn Cloudflare>,
        pacer: Arc<dyn BatchPacer>,
        limits: BatchLimits,
    ) -> Self {
        Self {
            panel,
            probe,
            cloudflare,
            pacer,
            limits,
        }
    }

    /// 处理一批域名，按输入顺序返回每个域名的结果。
    pub async fn run(&self, plan: &BatchPlan, progress: &dyn BatchProgress) -> Vec<DomainOutcome> {
        let run = Run {
            panel: self.panel.as_ref(),
            probe: self.probe.as_ref(),
            cloudflare: self.cloudflare.as_ref(),
            pacer: self.pacer.as_ref(),
            limits: &self.limits,
            plan,
            progress,
            site_lock: Mutex::new(()),
            batch: plan.domains.iter().map(DomainName::as_str).collect(),
        };
        let first: Vec<BoxFuture<'_, Stage>> = plan
            .domains
            .iter()
            .enumerate()
            .map(|(index, domain)| run.first(index, domain).boxed())
            .collect();
        let mut results = Vec::with_capacity(plan.domains.len());
        let mut waiting = Vec::new();
        for stage in run.in_parallel(first).await {
            match stage {
                Stage::Finished(finished) => results.push(finished),
                Stage::Postponed(postponed) => waiting.push(*postponed),
            }
        }
        waiting.sort_by_key(|postponed| postponed.index);
        let second: Vec<BoxFuture<'_, Finished>> = waiting
            .into_iter()
            .map(|postponed| run.second(postponed).boxed())
            .collect();
        results.extend(run.in_parallel(second).await);
        results.sort_by_key(|finished| finished.index);

        let mut outcomes: Vec<DomainOutcome> = results
            .into_iter()
            .map(|finished| finished.outcome)
            .collect();
        if !self.pacer.is_stopping() {
            run.retire_shared_certificates(&mut outcomes).await;
        }
        outcomes
    }
}

/// 某一步没做成。文字就是给用户看的原因。
enum StepError {
    /// 做了，没成。
    Failed(String),
    /// 还没动手，服务就要停了。
    Stopped(&'static str),
}

impl StepError {
    /// 在失败原因后面补一句；停下来的说明本身已经完整。
    fn explain(self, remark: &str) -> Self {
        match self {
            Self::Failed(reason) => Self::Failed(format!("{reason}；{remark}")),
            Self::Stopped(reason) => Self::Stopped(reason),
        }
    }
}

impl From<PanelError> for StepError {
    fn from(error: PanelError) -> Self {
        Self::Failed(error.to_string())
    }
}

impl From<ProbeError> for StepError {
    fn from(error: ProbeError) -> Self {
        Self::Failed(format!("网站已建好，但实测 HTTPS 没通过：{error}"))
    }
}

const STOPPED_AT_CERTIFICATE: StepError =
    StepError::Stopped("已中断：停在证书这一步，原有网站和证书没有改动");
const STOPPED_BEFORE_SWITCH: StepError =
    StepError::Stopped("已中断：证书已就绪，还没开始切换网站，原有网站没有改动");

/// 拿到证书那一段的产物。
struct Ticket {
    certificate: Certificate,
    outcome: CertificateOutcome,
    /// 换好之后要删掉的旧记录。
    old_certificates: Vec<i64>,
    /// 这次新建的记录；网站那边动不了时要撤掉它。
    new_certificate: Option<i64>,
}

struct Finished {
    index: usize,
    outcome: DomainOutcome,
}

struct Postponed {
    index: usize,
    outcome: DomainOutcome,
    ticket: Ticket,
}

enum Stage {
    Finished(Finished),
    /// 证书拿到了，但要等同一个网站上的其它域名先搬走。
    Postponed(Box<Postponed>),
}

/// 旧网站处理完之后的情况。
struct Vacated {
    site: SiteOutcome,
    moved: bool,
    notes: Vec<String>,
}

struct Run<'a> {
    panel: &'a dyn HostingPanel,
    probe: &'a dyn HttpsProbe,
    cloudflare: &'a dyn Cloudflare,
    pacer: &'a dyn BatchPacer,
    limits: &'a BatchLimits,
    plan: &'a BatchPlan,
    progress: &'a dyn BatchProgress,
    /// 面板一次只处理一个网站操作；撤旧建新连着做，缩短一个域名没有网站的时间。
    site_lock: Mutex<()>,
    batch: HashSet<&'a str>,
}

impl Run<'_> {
    async fn in_parallel<T: Send>(&self, tasks: Vec<BoxFuture<'_, T>>) -> Vec<T> {
        stream::iter(tasks)
            .buffer_unordered(self.limits.concurrency.max(1))
            .collect()
            .await
    }

    async fn report(&self, outcome: &mut DomainOutcome, activity: &str) {
        activity.clone_into(&mut outcome.note);
        self.progress.record(outcome).await;
    }

    async fn first(&self, index: usize, domain: &DomainName) -> Stage {
        let mut outcome = DomainOutcome::waiting(domain.clone());
        if self.pacer.is_stopping() {
            outcome.interrupt();
            self.progress.record(&outcome).await;
            return Stage::Finished(Finished { index, outcome });
        }
        outcome.status = DomainStatus::Running;
        outcome.step = Some(BatchStep::Certificate);
        match self.obtain_certificate(&mut outcome).await {
            Err(error) => Stage::Finished(Finished {
                index,
                outcome: self.fail(outcome, error).await,
            }),
            Ok(ticket) => {
                outcome.certificate = Some(ticket.outcome);
                outcome.step = Some(BatchStep::Site);
                let postponed = Postponed {
                    index,
                    outcome,
                    ticket,
                };
                self.finish_or_postpone(postponed).await
            }
        }
    }

    async fn finish_or_postpone(&self, mut postponed: Postponed) -> Stage {
        let domain = postponed.outcome.domain.clone();
        if self.goes_last(&domain).await {
            self.report(
                &mut postponed.outcome,
                "证书已就绪，等同一个网站上的其它域名先搬走",
            )
            .await;
            Stage::Postponed(Box::new(postponed))
        } else {
            Stage::Finished(self.second(postponed).await)
        }
    }

    async fn second(&self, postponed: Postponed) -> Finished {
        let Postponed {
            index,
            mut outcome,
            ticket,
        } = postponed;
        let outcome = match self.switch_site(&mut outcome, ticket).await {
            Ok(note) => {
                outcome.status = DomainStatus::Succeeded;
                outcome.step = None;
                outcome.note = note;
                self.progress.record(&outcome).await;
                outcome
            }
            Err(error) => self.fail(outcome, error).await,
        };
        Finished { index, outcome }
    }

    async fn fail(&self, mut outcome: DomainOutcome, error: StepError) -> DomainOutcome {
        outcome.status = DomainStatus::Failed;
        outcome.note = match error {
            // 没动过手，就不给那一步记「失败」：原来的网站还好好的。
            StepError::Stopped(reason) => reason.to_owned(),
            StepError::Failed(reason) => {
                match outcome.step {
                    Some(BatchStep::Certificate) => {
                        outcome.certificate = Some(CertificateOutcome::Failed);
                    }
                    Some(BatchStep::Site) => outcome.site = Some(SiteOutcome::Failed),
                    Some(BatchStep::Https) => outcome.https = Some(HttpsOutcome::Failed),
                    None => {}
                }
                reason
            }
        };
        self.progress.record(&outcome).await;
        outcome
    }

    /// 要不要等同批的其它域名先搬完，再轮到这个域名。
    ///
    /// 旧网站的目录名正好是这个域名、站上又挂着本批的其它域名时，让它们先搬走：都搬成功后
    /// 旧网站只剩这一个域名，可以整个删掉，新网站就能继续用这个目录名。
    async fn goes_last(&self, domain: &DomainName) -> bool {
        // 查不到就当不用等：真有问题，切换网站那一步会报出来。
        let holders = panel_queries::holders(self.panel, domain.as_str())
            .await
            .unwrap_or_default();
        holders.iter().any(|holder| {
            holder.site.alias.eq_ignore_ascii_case(domain.as_str())
                && holder
                    .others
                    .iter()
                    .any(|other| self.batch.contains(other.as_str()))
        })
    }

    // ---- 第一段：拿证书。不动面板上现有的任何网站和证书。

    /// 已有可用证书时先签新的；新的签不下来就撤掉新记录，旧的保持原样。
    async fn obtain_certificate(&self, outcome: &mut DomainOutcome) -> Result<Ticket, StepError> {
        let domain = outcome.domain.clone();
        self.report(outcome, "查看面板里已有的证书").await;
        if self.pacer.is_stopping() {
            return Err(STOPPED_AT_CERTIFICATE);
        }
        let certificates = panel_queries::exact_certificates(self.panel, &domain).await?;
        let now = self.pacer.now();
        let newest = |state| {
            certificates
                .iter()
                .rev()
                .find(|certificate| certificate.state(now) == state)
        };
        let all_except = |kept: Option<i64>| -> Vec<i64> {
            certificates
                .iter()
                .map(|certificate| certificate.id)
                .filter(|id| Some(*id) != kept)
                .collect()
        };

        if let Some(pending) = newest(CertificateState::Pending) {
            self.report(outcome, "面板正在申请这张证书，等待结果").await;
            return Ok(Ticket {
                certificate: self.wait_for_certificate(pending.id, None).await?,
                outcome: CertificateOutcome::Issued,
                old_certificates: all_except(Some(pending.id)),
                new_certificate: None,
            });
        }
        if let Some(ready) = newest(CertificateState::Ready) {
            if self.plan.existing_certificate == ExistingCertificate::Reuse {
                self.report(outcome, "沿用面板里已有的证书").await;
                return Ok(Ticket {
                    certificate: self.wait_for_certificate(ready.id, None).await?,
                    outcome: CertificateOutcome::Reused,
                    old_certificates: all_except(Some(ready.id)),
                    new_certificate: None,
                });
            }
            self.report(outcome, "面板里已有证书，重新申请一张来替换")
                .await;
            let id = self.request_certificate(&domain, &certificates).await?;
            return match self.wait_for_certificate(id, None).await {
                Ok(certificate) => Ok(Ticket {
                    certificate,
                    outcome: CertificateOutcome::Replaced,
                    old_certificates: all_except(None),
                    new_certificate: Some(id),
                }),
                Err(error) => {
                    self.delete_certificates(&[id]).await;
                    Err(error.explain("原有证书和网站没有改动"))
                }
            };
        }
        // 只重试现在这个 ACME 账户、这种验证方式下的记录：重新申请沿用记录原来的账户和验证方式，换了账户
        //（多半因为旧的失效了）、或这批改走 CDN 之后，再重试旧记录只会一直失败。别的记录留到新证书签下来后清掉。
        let current_account = self.plan.environment.acme_account_id;
        let retriable = certificates.iter().rev().find(|certificate| {
            certificate.state(now) == CertificateState::Broken
                && certificate.acme_account_id == current_account
                && certificate.challenge == self.plan.cdn.challenge()
        });
        if let Some(broken) = retriable {
            self.report(outcome, "重新申请之前没签下来的证书").await;
            self.panel.reapply_certificate(broken.id).await?;
            return Ok(Ticket {
                certificate: self
                    .wait_for_certificate(broken.id, Some(&broken.updated_at))
                    .await?,
                outcome: CertificateOutcome::Issued,
                old_certificates: all_except(Some(broken.id)),
                new_certificate: None,
            });
        }
        self.report(outcome, "申请证书").await;
        let id = self.request_certificate(&domain, &certificates).await?;
        Ok(Ticket {
            certificate: self.wait_for_certificate(id, None).await?,
            outcome: CertificateOutcome::Issued,
            old_certificates: all_except(None),
            new_certificate: Some(id),
        })
    }

    /// 新建一条证书记录，返回编号。`known` 是发请求之前就有的那些。
    ///
    /// 应答丢了的话，记录多半已经建好、正在申请：到列表里把它找出来接着等，不然它会变成
    /// 没人管的一条，还白用一次签发额度。
    async fn request_certificate(
        &self,
        domain: &DomainName,
        known: &[Certificate],
    ) -> Result<i64, PanelError> {
        let reply = self
            .panel
            .request_certificate(
                domain,
                self.plan.environment.acme_account_id,
                self.plan.cdn.challenge(),
            )
            .await;
        let Err(error) = reply else {
            return reply;
        };
        if is_definite(&error) {
            return Err(error);
        }
        self.pacer.settle(self.limits.poll_interval).await;
        let created = panel_queries::exact_certificates(self.panel, domain)
            .await
            .ok()
            .and_then(|certificates| {
                certificates
                    .into_iter()
                    .map(|certificate| certificate.id)
                    .rfind(|id| known.iter().all(|certificate| certificate.id != *id))
            });
        created.ok_or(error)
    }

    /// 等面板把证书申请做完。
    ///
    /// 面板的状态顺序是 init → applying → ready / applyError，且申请是排队进行的。刚发出请求时
    /// 读到的可能还是 init，或者上一次失败留下的旧结果（`stale_stamp` 是重新申请前的更新时间），
    /// 这两种都不能当成本次的结果。
    async fn wait_for_certificate(
        &self,
        id: i64,
        stale_stamp: Option<&str>,
    ) -> Result<Certificate, StepError> {
        let started = self.pacer.elapsed();
        let mut seen_applying = false;
        loop {
            let reply = self.panel.certificate(id).await;
            let waited = self.pacer.elapsed().saturating_sub(started);
            let certificate = match reply {
                Ok(certificate) => certificate,
                // 网络抖一下不该让等了几分钟的证书作废，到了时限再报。
                Err(error) if !is_definite(&error) && waited < self.limits.certificate_timeout => {
                    if self.pacer.pause(self.limits.poll_interval).await == Pause::Stopping {
                        return Err(STOPPED_AT_CERTIFICATE);
                    }
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if certificate.status == CertificateStatus::Applying {
                seen_applying = true;
            } else {
                let is_stale = stale_stamp == Some(certificate.updated_at.as_str());
                let has_result = certificate.status != CertificateStatus::NotStarted && !is_stale;
                if seen_applying || has_result {
                    if certificate.state(self.pacer.now()) == CertificateState::Ready {
                        return Ok(certificate);
                    }
                    return Err(StepError::Failed(reason_or(
                        certificate.message,
                        "面板没有给出失败原因，请到「证书」页面查看日志",
                    )));
                }
                if waited >= self.limits.start_grace {
                    return Err(StepError::Failed(reason_or(
                        certificate.message,
                        &format!(
                            "面板在 {} 秒内没有开始申请这张证书，请到「证书」页面查看",
                            self.limits.start_grace.as_secs()
                        ),
                    )));
                }
            }
            if waited >= self.limits.certificate_timeout {
                return Err(StepError::Failed(format!(
                    "等了 {} 秒证书还没签下来；面板可能仍在申请，稍后重跑会接着处理",
                    self.limits.certificate_timeout.as_secs()
                )));
            }
            if self.pacer.pause(self.limits.poll_interval).await == Pause::Stopping {
                return Err(STOPPED_AT_CERTIFICATE);
            }
        }
    }

    /// 逐张删除，返回没删掉的原因。
    async fn delete_certificates(&self, ids: &[i64]) -> Vec<String> {
        let mut kept = Vec::new();
        for id in ids {
            if let Err(error) = self.panel.delete_certificate(*id).await {
                tracing::warn!(certificate_id = id, %error, "failed to delete a panel certificate");
                kept.push(error.to_string());
            }
        }
        kept
    }

    // ---- 第二段：把域名从旧网站上撤下来 → 建新网站 → 清掉旧证书 → 实测。

    /// 以域名为单位，不以网站为单位：旧网站只挂这一个域名就整个删掉；还挂着别的域名就只摘出
    /// 这一个，其余域名照常由旧网站提供服务。成功时返回要给用户看的说明。
    async fn switch_site(
        &self,
        outcome: &mut DomainOutcome,
        ticket: Ticket,
    ) -> Result<String, StepError> {
        let domain = outcome.domain.clone();
        let switching = self.site_lock.lock().await;
        // 拿到锁之后才查：排队的时候停机信号可能已经来了。
        if self.pacer.is_stopping() {
            return Err(STOPPED_BEFORE_SWITCH);
        }
        let vacated = self.vacate(outcome, &ticket).await?;
        self.report(outcome, "创建反代网站并绑定证书").await;
        let site = match self.create_site(&domain, ticket.certificate.id).await {
            Ok(site) => site,
            Err(error) => {
                self.delete_certificates(&ticket.old_certificates).await;
                return Err(if vacated.moved {
                    error.explain(
                        "注意：这个域名已经从原网站上撤下，新网站没有建成，处理好后重跑这个域名",
                    )
                } else {
                    error
                });
            }
        };
        drop(switching);

        outcome.site = Some(vacated.site);
        let mut notes = vacated.notes;
        if !site.alias.eq_ignore_ascii_case(domain.as_str()) {
            notes.push(format!(
                "网站目录名是 {}（{domain} 这个目录名被别的网站占着）",
                site.alias
            ));
        }
        let kept = self.delete_certificates(&ticket.old_certificates).await;
        if let Some(reason) = kept.first() {
            notes.push(format!(
                "有 {} 张旧证书没删掉（{reason}），请到面板「证书」页面处理",
                kept.len()
            ));
        }

        if let CdnPlan::Cloudflare { real_ip, .. } = &self.plan.cdn {
            self.report(outcome, "开启真实 IP（只信任 Cloudflare 的节点）")
                .await;
            self.panel
                .enable_real_ip(site.id, real_ip)
                .await
                .map_err(|error| {
                    StepError::Failed(format!(
                        "网站已建好，但没能开启真实 IP（{error}）；重跑这个域名会补上"
                    ))
                })?;
        }

        outcome.step = Some(BatchStep::Https);
        self.report(outcome, "实测 HTTPS").await;
        let https = self.panel.site_https(site.id).await?;
        if https.certificate.map(|bound| bound.id) != Some(ticket.certificate.id) {
            return Err(StepError::Failed(
                "网站已建好，但面板显示 HTTPS 没有绑定到这张证书".to_owned(),
            ));
        }
        self.probe
            .serves(
                &domain,
                self.plan.environment.https_port,
                &ticket.certificate.pem,
            )
            .await?;
        outcome.https = Some(HttpsOutcome::Active);
        if matches!(self.plan.cdn, CdnPlan::Cloudflare { .. }) {
            self.report(outcome, "经 Cloudflare 实测").await;
            match self.cloudflare.check_edge(&domain).await {
                Ok(()) => outcome.cdn = Some(CdnOutcome::Active),
                // 不算失败：域名可能还没在 Cloudflare 开代理，或者 DNS 还没生效。
                Err(error) => {
                    outcome.cdn = Some(CdnOutcome::Unverified);
                    notes.push(format!(
                        "经 Cloudflare 访问没通过（{error}）：域名还没在 Cloudflare 开代理、DNS 还没生效，\
                         或 SSL 模式不是 Full (strict) 时会这样"
                    ));
                }
            }
        }
        Ok(notes.join("；"))
    }

    /// 让这个域名不再挂在任何旧网站上。
    async fn vacate(
        &self,
        outcome: &mut DomainOutcome,
        ticket: &Ticket,
    ) -> Result<Vacated, StepError> {
        let domain = outcome.domain.clone();
        let mut moved = false;
        let mut notes = Vec::new();
        let mut trouble = "查不到";
        let attempt = async {
            let holders = panel_queries::holders(self.panel, domain.as_str()).await?;
            for holder in &holders {
                let removes_site = holder.others.is_empty();
                let activity = if removes_site {
                    trouble = "删不掉";
                    "删除已有网站".to_owned()
                } else {
                    trouble = "摘不出这个域名";
                    format!("从网站 {} 上摘出这个域名", holder.site.label())
                };
                self.report(outcome, &activity).await;
                // 上面那次汇报会确认这批任务还归我们执行。已经撤下一部分的就不停了，要做完。
                if !moved && self.pacer.is_stopping() {
                    return Err(STOPPED_BEFORE_SWITCH);
                }
                if removes_site {
                    let reply = self.panel.delete_site(holder.site.id).await;
                    self.confirm_removal(&holder.site, &domain, reply, &mut moved)
                        .await?;
                } else {
                    for entry in &holder.entries {
                        let reply = self.panel.detach_domain(entry.id).await;
                        self.confirm_removal(&holder.site, &domain, reply, &mut moved)
                            .await?;
                    }
                    notes.extend(self.relabel(holder, &domain).await);
                }
            }
            Ok::<_, StepError>(holders)
        }
        .await;
        match attempt {
            Ok(holders) => Ok(Vacated {
                site: if holders.iter().any(|holder| !holder.others.is_empty()) {
                    SiteOutcome::Split
                } else if holders.is_empty() {
                    SiteOutcome::Created
                } else {
                    SiteOutcome::Replaced
                },
                moved,
                notes,
            }),
            // 新证书留着：重跑时接得上。
            Err(error) if moved => Err(error.explain(
                "注意：这个域名可能已经从原网站上撤下，新网站还没建。\
                 请到面板确认它的网站是否还在，处理好后重跑这个域名",
            )),
            Err(StepError::Stopped(reason)) => Err(StepError::Stopped(reason)),
            Err(StepError::Failed(reason)) => {
                if let Some(id) = ticket.new_certificate {
                    self.delete_certificates(&[id]).await;
                }
                Err(StepError::Failed(format!(
                    "已有网站{trouble}（{reason}）；原有网站和证书没有改动"
                )))
            }
        }
    }

    /// 撤下网站或域名的请求发出之后，等到它真的不再挂着这个域名。
    ///
    /// 只有面板明确拒绝才算没动过。超时、断线这类说不清的，面板很可能已经照做了：
    /// 记成动过，再到列表里核实，核实到了就接着做。
    async fn confirm_removal(
        &self,
        site: &PanelSite,
        domain: &DomainName,
        reply: Result<(), PanelError>,
        moved: &mut bool,
    ) -> Result<(), StepError> {
        let mut last_error = match reply {
            Ok(()) => None,
            Err(error) if is_definite(&error) => return Err(error.into()),
            Err(error) => Some(error),
        };
        *moved = true;
        let started = self.pacer.elapsed();
        loop {
            match panel_queries::holders(self.panel, domain.as_str()).await {
                Ok(holders) if holders.iter().all(|holder| holder.site.id != site.id) => {
                    return Ok(());
                }
                Ok(_) => {}
                Err(error) => last_error = Some(error),
            }
            self.wait_for_site(
                started,
                "面板接受了请求，但网站一直还在",
                last_error.as_ref(),
            )
            .await?;
        }
    }

    /// 网站显示的主域名被摘走后，改成它实际还挂着的域名。改不了不算失败，写进说明。
    async fn relabel(&self, holder: &Holder, domain: &DomainName) -> Option<String> {
        let remaining = holder.others.first()?;
        if !holder
            .site
            .primary_domain
            .eq_ignore_ascii_case(domain.as_str())
        {
            return None;
        }
        self.panel
            .rename_site(holder.site.id, remaining)
            .await
            .err()
            .map(|error| {
                format!(
                    "原网站在面板里仍显示为 {domain}（改名失败：{error}），它现在实际挂的是 {}",
                    panel_queries::brief(&holder.others)
                )
            })
    }

    async fn create_site(
        &self,
        domain: &DomainName,
        certificate_id: i64,
    ) -> Result<PanelSite, StepError> {
        let alias = self.free_alias(domain).await?;
        let environment = &self.plan.environment;
        let reply = self
            .panel
            .create_proxy_site(NewProxySite {
                domain: domain.clone(),
                alias: alias.clone(),
                proxy: self.plan.proxy.clone(),
                certificate_id,
                group_id: environment.site_group_id,
                http_port: environment.http_port,
            })
            .await;
        let mut last_error = match reply {
            Ok(()) => None,
            Err(error) if is_definite(&error) => return Err(error.into()),
            // 应答丢了，网站可能已经建好：一样去列表里等它。
            Err(error) => Some(error),
        };
        let started = self.pacer.elapsed();
        loop {
            match panel_queries::holders(self.panel, domain.as_str()).await {
                Ok(holders) => {
                    let created = holders
                        .into_iter()
                        .find(|holder| holder.site.alias.eq_ignore_ascii_case(&alias));
                    if let Some(holder) = created {
                        return Ok(holder.site);
                    }
                }
                Err(error) => last_error = Some(error),
            }
            self.wait_for_site(
                started,
                "面板接受了建站请求，但网站列表里一直没有它，请到面板查看任务日志",
                last_error.as_ref(),
            )
            .await
            .map_err(|error| {
                if last_error.is_some() {
                    error.explain("新网站可能已经建好，请到面板确认")
                } else {
                    error
                }
            })?;
        }
    }

    /// 等网站出现或消失。这时旧网站已经动过了，停机信号来了也要等完：停在这里，域名就没有网站了。
    ///
    /// 超时时有通信错误就报通信错误：那才是没等到的原因。
    async fn wait_for_site(
        &self,
        started: Duration,
        timed_out: &str,
        last_error: Option<&PanelError>,
    ) -> Result<(), StepError> {
        if self.pacer.elapsed().saturating_sub(started) >= self.limits.site_timeout {
            return Err(StepError::Failed(
                last_error.map_or_else(|| timed_out.to_owned(), ToString::to_string),
            ));
        }
        self.pacer
            .settle(self.limits.poll_interval.min(SITE_POLL_LIMIT))
            .await;
        Ok(())
    }

    /// 这时旧网站可能已经撤下了，网络抖一下就放弃的话，域名会没有网站：说不清的错误重试到时限。
    async fn all_sites(&self) -> Result<Vec<PanelSite>, PanelError> {
        let started = self.pacer.elapsed();
        loop {
            match self.panel.sites("").await {
                Err(error)
                    if !is_definite(&error)
                        && self.pacer.elapsed().saturating_sub(started)
                            < self.limits.site_timeout =>
                {
                    self.pacer
                        .settle(self.limits.poll_interval.min(SITE_POLL_LIMIT))
                        .await;
                }
                reply => return reply,
            }
        }
    }

    /// 给新网站挑目录名：优先用域名本身，被别的网站占着就加 -2、-3……
    async fn free_alias(&self, domain: &DomainName) -> Result<String, PanelError> {
        let taken: HashSet<String> = self
            .all_sites()
            .await?
            .into_iter()
            .map(|site| site.alias.to_lowercase())
            .collect();
        if !taken.contains(domain.as_str()) {
            return Ok(domain.as_str().to_owned());
        }
        (2..=u32::MAX)
            .map(|number| format!("{domain}-{number}"))
            .find(|alias| !taken.contains(alias))
            .ok_or_else(|| PanelError::Rejected("找不到可用的网站目录名".to_owned()))
    }

    // ---- 收尾

    /// 整批结束后处理旧的合并证书：它含的域名都已各自有了独立的网站和证书就删掉，
    /// 否则保留并写进说明。
    async fn retire_shared_certificates(&self, outcomes: &mut [DomainOutcome]) {
        let done: HashSet<String> = outcomes
            .iter()
            .filter(|outcome| outcome.succeeded())
            .map(|outcome| outcome.domain.as_str().to_owned())
            .collect();
        if done.is_empty() {
            return;
        }
        let remarks = match self
            .shared_certificate_remarks(&done.iter().map(String::as_str).collect())
            .await
        {
            Ok(remarks) => remarks,
            Err(error) => vec![Remark {
                domains: done.iter().cloned().collect(),
                text: format!("没能检查旧的合并证书（{error}）"),
            }],
        };
        for outcome in outcomes {
            if !outcome.succeeded() {
                continue;
            }
            for remark in &remarks {
                if remark
                    .domains
                    .iter()
                    .any(|name| name == outcome.domain.as_str())
                {
                    outcome.append_note(&remark.text);
                    self.progress.record(outcome).await;
                }
            }
        }
    }

    async fn shared_certificate_remarks(
        &self,
        done: &HashSet<&str>,
    ) -> Result<Vec<Remark>, PanelError> {
        // 先把每张的去留都查清楚再动手：查询中途失败时一张都不删。
        let mut fates = Vec::new();
        for certificate in panel_queries::shared_certificates(self.panel, done).await? {
            let pending = panel_queries::unsettled(self.panel, &certificate, done).await?;
            fates.push((certificate, pending));
        }
        let mut remarks = Vec::new();
        for (certificate, pending) in fates {
            let domains = certificate.names();
            let label = domains.join(" + ");
            let text = if pending.is_empty() {
                match self.delete_certificates(&[certificate.id]).await.first() {
                    Some(reason) => format!("旧的合并证书（{label}）没删掉：{reason}"),
                    None => continue,
                }
            } else {
                format!(
                    "旧的合并证书（{label}）已保留：{} 还没有独立的网站和证书",
                    panel_queries::brief(&pending)
                )
            };
            remarks.push(Remark { domains, text });
        }
        Ok(remarks)
    }
}

/// 要补进这些域名说明里的一句话。
struct Remark {
    domains: Vec<String>,
    text: String,
}

/// 面板明确给了答复，没照做。其余（超时、断线、看不懂的应答）都说不清做没做。
const fn is_definite(error: &PanelError) -> bool {
    match error {
        PanelError::Rejected(_) | PanelError::NotReady(_) => true,
        PanelError::Unreachable(_) | PanelError::Unrecognised(_) => false,
    }
}

fn reason_or(message: String, fallback: &str) -> String {
    if message.is_empty() {
        fallback.to_owned()
    } else {
        message
    }
}
