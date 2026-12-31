//! 可注入读故障的内容仓储(其余照转 content 库的内存实现):测「内容库读不出来」时各端点怎么答。

use std::collections::HashMap;
use std::sync::Mutex;

use content::{ContentError, ContentRepo, ContentScope};
use time::OffsetDateTime;
use uuid::Uuid;

/// 哪些读报库故障,从少到多。
#[derive(Clone, Copy, Debug, Default, PartialEq, PartialOrd)]
pub enum Broken {
    /// 都正常。
    #[default]
    Nothing,
    /// 只有元数据读不出来(那一行解不开,或者恰好那次查询失败)。
    Metadata,
    /// 全都读不出来。
    AllReads,
}

/// 见模块文档。
#[derive(Default)]
pub struct FaultyContents {
    inner: content::InMemoryContentRepo,
    broken: Mutex<Broken>,
}

impl FaultyContents {
    /// 从现在起哪些读报错。
    pub fn set_broken(&self, broken: Broken) {
        *self.broken.lock().unwrap() = broken;
    }

    /// 故障范围到了 `from` 就报错。
    fn check(&self, from: Broken) -> Result<(), ContentError> {
        if *self.broken.lock().unwrap() >= from {
            return Err(ContentError::Internal(anyhow::anyhow!("库连不上")));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl ContentRepo for FaultyContents {
    async fn create(
        &self,
        scope: ContentScope,
        content: content::NewContent,
        by: Option<&str>,
    ) -> Result<content::Content, ContentError> {
        self.inner.create(scope, content, by).await
    }
    async fn get(&self, scope: ContentScope, id: Uuid) -> Result<content::Content, ContentError> {
        self.check(Broken::AllReads)?;
        self.inner.get(scope, id).await
    }
    async fn get_many(
        &self,
        scope: ContentScope,
        ids: &[Uuid],
    ) -> Result<Vec<content::Content>, ContentError> {
        self.check(Broken::AllReads)?;
        self.inner.get_many(scope, ids).await
    }
    async fn update(
        &self,
        scope: ContentScope,
        content: &content::Content,
        at: OffsetDateTime,
        by: Option<&str>,
    ) -> Result<content::Content, ContentError> {
        self.inner.update(scope, content, at, by).await
    }
    async fn set_status(
        &self,
        scope: ContentScope,
        id: Uuid,
        status: content::ContentStatus,
        at: OffsetDateTime,
        by: Option<&str>,
    ) -> Result<(), ContentError> {
        self.inner.set_status(scope, id, status, at, by).await
    }
    async fn soft_delete(
        &self,
        scope: ContentScope,
        id: Uuid,
        at: OffsetDateTime,
        by: Option<&str>,
    ) -> Result<(), ContentError> {
        self.inner.soft_delete(scope, id, at, by).await
    }
    async fn list(
        &self,
        scope: ContentScope,
        owner_id: Uuid,
    ) -> Result<Vec<content::Content>, ContentError> {
        self.check(Broken::AllReads)?;
        self.inner.list(scope, owner_id).await
    }
    async fn set_metadata(
        &self,
        scope: ContentScope,
        metadata: content::ContentMetadata,
    ) -> Result<(), ContentError> {
        self.inner.set_metadata(scope, metadata).await
    }
    async fn get_metadata(
        &self,
        scope: ContentScope,
        content_id: Uuid,
    ) -> Result<content::ContentMetadata, ContentError> {
        self.check(Broken::Metadata)?;
        self.inner.get_metadata(scope, content_id).await
    }
    async fn get_metadata_many(
        &self,
        scope: ContentScope,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, content::ContentMetadata>, ContentError> {
        self.check(Broken::Metadata)?;
        self.inner.get_metadata_many(scope, ids).await
    }
}
