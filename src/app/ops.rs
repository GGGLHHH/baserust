//! 运维(1Panel 批量建站)的装配:按配置选仓储(ops 库 / 内存)、加密主密钥,建好两个用例和后台执行器。
//!
//! - 面板密钥用 `OPS_SECRET_KEY`(32 字节,标准 base64)加密后存库;没配时照样启动,存 / 用密钥的操作返回 409。
//! - 仓储:配了 `OPS_DB_HOST` 用 ops 库;没配用内存 —— 批次和设置都只在进程里,重启就没了(启动时 WARN)。
//! - 执行:提交的批次经进程内队列交给 [`OpsWorker::run`](由 `Supervisor` 看管);
//!   [`OpsWorker::run_upkeep`] 每 15 秒报一次心跳、把心跳停了 60 秒的批次标成「已中断」。

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sqlx::PgPool;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::{Mutex, watch};
use tokio::time;

use crate::features::ops::{
    AesGcmSecretCipher, BatchLimits, ChannelSiteBatchLauncher, CloudflareClient,
    InMemoryPanelSettingsRepository, InMemorySiteBatchRepository, OnePanelFactory, PanelAccess,
    PanelSettingsRepository, PanelSettingsService, PgPanelSettingsRepo, PgSiteBatchRepo,
    SiteBatchJob, SiteBatchRepository, SiteBatchService, SystemClock, TokioBatchPacer,
    UuidGenerator,
};
use crate::infra::config::Config;

/// 报心跳、给没人管的批次收尾的间隔。
const UPKEEP_INTERVAL: Duration = Duration::from_secs(15);

/// handler 用的两个用例。
#[derive(Clone)]
pub struct OpsServices {
    pub panel_settings: Arc<PanelSettingsService>,
    pub site_batches: Arc<SiteBatchService>,
    /// 服务端配了 `OPS_SECRET_KEY` 没有(设置页据此提示「未启用」)。
    pub master_key_configured: bool,
}

/// 后台执行器:一批一批地执行,外加定期维护。只在挂了 ops 路由的 app 进程里起。
pub struct OpsWorker {
    service: Arc<SiteBatchService>,
    /// 锁只是为了任务 panic 后被看管者重启时还能拿到同一个队列,平时没有竞争。
    jobs: Mutex<UnboundedReceiver<SiteBatchJob>>,
    /// 给执行中的批次的停机信号(进程停机时由 [`Self::run`] 转发过来)。
    stop: watch::Sender<bool>,
}

impl OpsServices {
    /// 按配置装配。`OPS_SECRET_KEY` 填了但不是 32 字节的标准 base64 → 启动失败(别带着一把用不了的主密钥跑)。
    pub fn try_new(config: &Config, pool: Option<&PgPool>) -> anyhow::Result<(Self, OpsWorker)> {
        let master_key = master_key(config.ops_secret_key.as_deref())?;
        let (settings, batches): (
            Arc<dyn PanelSettingsRepository>,
            Arc<dyn SiteBatchRepository>,
        ) = match pool {
            Some(pool) => (
                Arc::new(PgPanelSettingsRepo::new(pool.clone())),
                Arc::new(PgSiteBatchRepo::new(pool.clone())),
            ),
            None => {
                if master_key.is_some() {
                    tracing::warn!(
                        "未设 OPS_DB_HOST,1Panel 设置与建站批次只存在进程内存里,重启就没了"
                    );
                }
                (
                    Arc::new(InMemoryPanelSettingsRepository::default()),
                    Arc::new(InMemorySiteBatchRepository::new(Arc::new(SystemClock))),
                )
            }
        };
        Ok(Self::assemble(master_key.as_ref(), settings, batches))
    }

    /// 测试用:内存仓储、没有主密钥。执行器丢掉(测试不起后台任务)。
    #[must_use]
    pub fn new_in_memory() -> Self {
        Self::assemble(
            None,
            Arc::new(InMemoryPanelSettingsRepository::default()),
            Arc::new(InMemorySiteBatchRepository::new(Arc::new(SystemClock))),
        )
        .0
    }

    fn assemble(
        master_key: Option<&[u8; 32]>,
        settings: Arc<dyn PanelSettingsRepository>,
        batches: Arc<dyn SiteBatchRepository>,
    ) -> (Self, OpsWorker) {
        let cipher = AesGcmSecretCipher::try_new(master_key)
            .expect("32 字节的主密钥一定能建出 AES-256-GCM 密钥");
        let cloudflare = CloudflareClient::try_default()
            .expect("HTTP 客户端只在 TLS 后端初始化失败时建不出来,那样整个进程都发不了 HTTPS 请求");
        let access = PanelAccess::new(
            settings,
            Arc::new(cipher),
            Arc::new(OnePanelFactory),
            Arc::new(cloudflare),
        );
        let panel_settings = Arc::new(PanelSettingsService::new(
            access.clone(),
            Arc::new(SystemClock),
        ));
        let (stop, stop_signal) = watch::channel(false);
        let (sender, jobs) = mpsc::unbounded_channel();
        let site_batches = Arc::new(SiteBatchService::new(
            access,
            batches,
            Arc::new(TokioBatchPacer::new(stop_signal)),
            Arc::new(SystemClock),
            Arc::new(UuidGenerator),
            Arc::new(ChannelSiteBatchLauncher::new(sender)),
            BatchLimits::default(),
        ));
        let worker = OpsWorker {
            service: Arc::clone(&site_batches),
            jobs: Mutex::new(jobs),
            stop,
        };
        (
            Self {
                panel_settings,
                site_batches,
                master_key_configured: master_key.is_some(),
            },
            worker,
        )
    }
}

impl OpsWorker {
    /// 一批一批地执行。停机信号到了就不再取新的;正在跑的那批收到转发的信号,在下一个安全点停下
    /// (停在半路的域名由下次启动的维护任务标成「已中断」)。
    pub async fn run(self: Arc<Self>, shutdown: watch::Receiver<bool>) {
        let mut relay_signal = shutdown.clone();
        let relay = async {
            // 发送端没了也当作停机。
            let _ = relay_signal.wait_for(|stopping| *stopping).await;
            self.stop.send_replace(true);
        };
        let mut work_signal = shutdown;
        let work = async {
            loop {
                let job = tokio::select! {
                    _ = work_signal.wait_for(|stopping| *stopping) => return,
                    job = async { self.jobs.lock().await.recv().await } => job,
                };
                let Some(job) = job else { return };
                self.service.execute(job).await;
            }
        };
        tokio::join!(relay, work);
    }

    /// 定期维护:启动时先跑一次(把上次没跑完的批次收尾),之后每 15 秒一次。
    pub async fn run_upkeep(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        loop {
            if let Err(error) = self.service.upkeep().await {
                tracing::error!(%error, "site batch upkeep failed");
            }
            tokio::select! {
                _ = shutdown.wait_for(|stopping| *stopping) => return,
                () = time::sleep(UPKEEP_INTERVAL) => {}
            }
        }
    }
}

fn master_key(encoded: Option<&str>) -> anyhow::Result<Option<[u8; 32]>> {
    let Some(encoded) = encoded.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let bytes = STANDARD
        .decode(encoded)
        .context("OPS_SECRET_KEY 不是合法的 base64")?;
    let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice()) else {
        bail!(
            "OPS_SECRET_KEY 解码后必须正好 32 字节(现在是 {} 字节)",
            bytes.len()
        );
    };
    Ok(Some(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_accepts_32_bytes_of_base64_and_nothing_else() {
        assert_eq!(master_key(None).unwrap(), None);
        assert_eq!(master_key(Some("  ")).unwrap(), None);
        let key = STANDARD.encode([7_u8; 32]);
        assert_eq!(master_key(Some(&key)).unwrap(), Some([7_u8; 32]));
        assert!(master_key(Some("not base64!")).is_err());
        assert!(master_key(Some(&STANDARD.encode([7_u8; 16]))).is_err());
    }
}
