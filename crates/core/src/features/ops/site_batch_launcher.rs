use super::{OpsError, SiteBatchJob};

/// 把收下的任务交给后台执行。核心不认识具体的异步运行时，队列由外层提供。
pub trait SiteBatchLauncher: Send + Sync {
    fn launch(&self, job: SiteBatchJob) -> Result<(), OpsError>;
}
