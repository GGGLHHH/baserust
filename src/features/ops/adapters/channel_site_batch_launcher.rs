use crate::features::ops::{OpsError, SiteBatchJob, SiteBatchLauncher};
use tokio::sync::mpsc::UnboundedSender;

/// 经进程内的队列交给后台任务。
///
/// 队列不设上限：同一时间只有一批能提交成功，里面最多一个。
#[derive(Debug, Clone)]
pub struct ChannelSiteBatchLauncher {
    sender: UnboundedSender<SiteBatchJob>,
}

impl ChannelSiteBatchLauncher {
    #[must_use]
    pub const fn new(sender: UnboundedSender<SiteBatchJob>) -> Self {
        Self { sender }
    }
}

impl SiteBatchLauncher for ChannelSiteBatchLauncher {
    fn launch(&self, job: SiteBatchJob) -> Result<(), OpsError> {
        self.sender
            .send(job)
            .map_err(|error| OpsError::Unavailable(error.to_string()))
    }
}
