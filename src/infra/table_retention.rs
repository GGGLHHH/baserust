//! 只增不减的运行时表的保留期清理:已发布的发件箱行、已经失效的会话。
//!
//! 这几张表每次登录 / 刷新令牌都在长(access token 默认 15 分钟、生产模板 3 分钟,一个在线客户端每次续期加一行会话),而旧行没有用途:
//! 发件箱的行发布之后,事件在 JetStream 里;失效的会话只是「这个令牌不能用了」,删掉之后照样查不到、照样 401。
//! 登录历史不靠它们,在 `search.auth_event`(另有自己的保留期)。

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time as tokio_time;

use crate::infra::telemetry;

/// 发件箱的行发布后留多久:和 JetStream 流的保留期一致,排查「事件发没发」时两边对得上。
const OUTBOX_KEEP: time::Duration = time::Duration::days(7);
/// 会话失效(撤销 / 过期)后留多久。
///
/// 每次续期作废一行、新加一行,生产模板的 access token 只活 3 分钟:按日均 1 万人在线,留 30 天是一亿多行。
const SESSION_KEEP: time::Duration = time::Duration::days(7);
/// 多久清一次。
const INTERVAL: Duration = Duration::from_secs(3600);
/// 一条语句最多删多少行。分批删:每批一个短事务,不长时间占锁,也不会撞上请求路径连接池的语句时限。
const BATCH: i64 = 5000;

/// **最新的一行永远不删**:`rebuild_search` 拿 `max(id)` 当回填水位,表空了水位会退回 0,旧事件重投就能盖掉新数据。
/// `id` 自增,从主键最小的一头取一批再挑过期的:最旧的都在这一头。不能边扫边找满一批 —— `published_at` 没有索引,
/// 过期的不够一批时会一直扫到表尾,每小时一次全表扫描。
const PURGE_OUTBOX: &str = "delete from outbox where id in (\
     select id from (select id, published_at from outbox order by id limit $2) oldest \
     where published_at < $1 and id < (select max(id) from outbox))";

/// 失效时刻 = 撤销和过期里早的那个(`least` 忽略 null)。这个表达式有索引(迁移 idm/0901),写法要和索引里的一样。
const PURGE_SESSIONS: &str = "delete from sessions where id in (\
     select id from sessions where least(revoked_at, expires_at) < $1 \
     order by least(revoked_at, expires_at) limit $2)";

/// 要清理的表。
#[derive(Clone, Copy, Debug)]
pub enum RetainedTable {
    /// idm schema 的发件箱。
    IdmOutbox,
    /// app schema 的发件箱。
    AppOutbox,
    /// idm schema 的会话。
    IdmSessions,
}

impl RetainedTable {
    fn keep(self) -> time::Duration {
        match self {
            RetainedTable::IdmOutbox | RetainedTable::AppOutbox => OUTBOX_KEEP,
            RetainedTable::IdmSessions => SESSION_KEEP,
        }
    }

    /// 删一批早于 `cutoff` 的行,返回删了多少。
    async fn purge_batch(self, pool: &PgPool, cutoff: OffsetDateTime) -> Result<u64, sqlx::Error> {
        match self {
            RetainedTable::IdmOutbox => purge_idm_outbox(pool, cutoff).await,
            RetainedTable::AppOutbox => purge_app_outbox(pool, cutoff).await,
            RetainedTable::IdmSessions => purge_idm_sessions(pool, cutoff).await,
        }
    }
}

// span 名必须是字面量,所以一张表一个函数(约定见 observability skill)。

#[tracing::instrument(name = "pg.outbox.purge", skip_all)]
async fn purge_idm_outbox(pool: &PgPool, cutoff: OffsetDateTime) -> Result<u64, sqlx::Error> {
    delete_batch(pool, PURGE_OUTBOX, cutoff).await
}

#[tracing::instrument(name = "pg.app_outbox.purge", skip_all)]
async fn purge_app_outbox(pool: &PgPool, cutoff: OffsetDateTime) -> Result<u64, sqlx::Error> {
    delete_batch(pool, PURGE_OUTBOX, cutoff).await
}

#[tracing::instrument(name = "pg.sessions.purge", skip_all)]
async fn purge_idm_sessions(pool: &PgPool, cutoff: OffsetDateTime) -> Result<u64, sqlx::Error> {
    delete_batch(pool, PURGE_SESSIONS, cutoff).await
}

async fn delete_batch(
    pool: &PgPool,
    sql: &'static str,
    cutoff: OffsetDateTime,
) -> Result<u64, sqlx::Error> {
    let deleted = sqlx::query(sql)
        .bind(cutoff)
        .bind(BATCH)
        .execute(pool)
        .await?;
    Ok(deleted.rows_affected())
}

/// 一张表的保留期清理任务。
pub struct TableRetention {
    table: RetainedTable,
    pool: PgPool,
}

impl TableRetention {
    /// `pool` 要能删这张表:idm 用它自己的账号,app 的发件箱用 system 账号。
    #[must_use]
    pub fn new(table: RetainedTable, pool: PgPool) -> Self {
        Self { table, pool }
    }

    /// 后台循环:清一遍 → 睡 [`INTERVAL`] 或等 shutdown。
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        loop {
            match self.purge(OffsetDateTime::now_utc(), &shutdown).await {
                Ok(deleted) => {
                    telemetry::task_ran("table_retention", Some(deleted));
                    if deleted > 0 {
                        tracing::info!(table = ?self.table, deleted, "保留期清理:删除过期行");
                    }
                }
                Err(error) => {
                    tracing::warn!(table = ?self.table, %error, "保留期清理失败,下轮重试");
                }
            }
            tokio::select! {
                () = tokio_time::sleep(INTERVAL) => {}
                _ = shutdown.wait_for(|stopping| *stopping) => return,
            }
        }
    }

    /// 把 `now` 时已过保留期的行删完(分批;关停时中途停下,剩的下次再删)。返回删了多少。
    pub async fn purge(
        &self,
        now: OffsetDateTime,
        shutdown: &watch::Receiver<bool>,
    ) -> Result<u64, sqlx::Error> {
        let cutoff = now - self.table.keep();
        let mut total = 0;
        loop {
            let deleted = self.table.purge_batch(&self.pool, cutoff).await?;
            total += deleted;
            // 删到一行都没有才停,不能看「不满一批」:发件箱每批先取最旧的再挑,头上夹着没发布的行就不满,后面还有。
            if deleted == 0 || *shutdown.borrow() {
                return Ok(total);
            }
        }
    }
}
