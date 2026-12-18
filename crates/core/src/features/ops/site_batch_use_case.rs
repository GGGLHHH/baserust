use crate::kernel::pagination::Page;
use async_trait::async_trait;
use uuid::Uuid;

use super::{
    Actor, Cdn, ExistingCertificate, OpsError, PreviewOutput, SiteBatch, SiteBatchSummary,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewSiteBatchInput {
    /// 原样粘贴的文字，空白、逗号、分号、顿号分隔。
    pub domains: String,
    pub proxy: String,
    pub existing_certificate: ExistingCertificate,
    pub cdn: Cdn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitSiteBatchInput {
    pub batch: PreviewSiteBatchInput,
    /// 预览返回的那个。
    pub fingerprint: String,
    pub actor: Actor,
}

/// 历史列表的分页:缺省第 1 页、每页 10 条,每页最多 100 条。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ListSiteBatchesInput {
    pub page: Option<u64>,
    pub size: Option<u64>,
}

#[async_trait]
pub trait SiteBatchUseCase: Send + Sync {
    async fn preview(&self, input: PreviewSiteBatchInput) -> Result<PreviewOutput, OpsError>;

    /// 收下就返回，实际执行在后台。
    async fn submit(&self, input: SubmitSiteBatchInput) -> Result<SiteBatch, OpsError>;

    async fn list(&self, input: ListSiteBatchesInput) -> Result<Page<SiteBatchSummary>, OpsError>;

    async fn get(&self, batch_id: Uuid) -> Result<SiteBatch, OpsError>;
}
