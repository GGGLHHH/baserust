//! **旧头像修复**(多租户改造的一次性数据步骤,幂等):把 app.profiles 引用到的头像 content 转成个人内容。
//!
//! 背景:头像是个人内容(`ContentScope::Personal`,content 各表 `tenant_id IS NULL`,spec §4.4)。但改造前的头像
//! 当年写的是 nil 租户,content 迁移 0003 按规则把所有 nil 行回填成了默认租户;改造期间前台自助换头像也曾走
//! `contents/upload` 落进默认租户。头像读取现在只认 Personal,这些旧头像不转过来就会全部显示不出来。
//!
//! 为什么不是 SQL 迁移:"哪些 content 是头像"记在 app.profiles,content 在别的 schema —— 迁移不许跨 schema。
//! 所以放在组合根,两个池各连各的 schema、不 join:
//! 1. app 池读 `profiles.avatar_content_id`(全局表,不开 RLS);
//! 2. content **system 池**(BYPASSRLS,spec §4.4 后台任务账号)在一个事务里把这些 content 及其子行
//!    (content_metadata / object / object_metadata,头像 → 直接派生子内容的 content_derived 关系,和那些子内容本身)
//!    的 tenant_id 置 NULL。
//!
//! 只转**默认租户**里的行(迁移回填的目标);别的租户里的内容即便被引用也不动(正常流程造不出这种引用)。
//! 只转 **owner = 资料主人**的内容(派生子内容也要同一 owner);对不上的计进 `owner_mismatch` 并打 warn。
//! 派生只跟一层:子内容再派生的孙内容和「子 → 孙」关系留在租户里(不制造关系 / 内容作用域错配)。
//! 对象 key 不搬家(`tenants/…` / 旧 key 照旧能读,同迁移 0003 的约定)。已经是个人内容的行不再命中 → 重复跑无副作用。
//!
//! 何时跑:
//! - 启动时 [`repair_new_legacy_avatars`](组合根装配,app + content 都连了 PG 时;与 `seed_authorization` 同一处、
//!   不受 seed_on_start 门控):第一次全量,修完在 content 库里记下修到哪了(表 `avatar_repair`,迁移 content/0901);
//!   之后只看那以后改过的资料,不再每次启动把全部头像读一遍。
//! - `seed` CLI 的 [`repair_legacy_avatars`]:不看记录,强制全量。
//!
//! 记录只为省时间,不为它拦启动:读不了就全量修,写不了就不记(比如换了 system 账号、老表的权限没补授),各打一条 WARN。
//!
//! 为什么记的是时刻、不是「修过了」:程序可以只退版本、不动库(换回旧镜像、本机切分支)。旧程序跑着的时候改过的头像,`profiles` 的
//! `updated_at`(触发器盖的,哪个版本写都有)必然晚于记录,再升级时会被重新看到。库一起退的情况见迁移 0901 里的说明。

use std::collections::{HashMap, HashSet};

use anyhow::Context;
use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// 只看新改过的资料时,从记录的时刻往前多看这么久。`updated_at` 是事务开始的时刻,记录那一刻还没提交的改动当时看不见;
/// 手工改库的会话时区也可能不是 UTC。多看的都是修过的行,不会再改动。
const RECHECK_OVERLAP: Duration = Duration::days(1);

/// 一次修复改了多少行(按表)。`avatars` = app.profiles 里引用到的头像 id 数(不是改动数);
/// `contents` / `content_metadata` / `objects` / `object_metadata` / `derived` = 对应表
/// (`content` / `content_metadata` / `object` / `object_metadata` / `content_derived`)改动的行数。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AvatarRepairReport {
    pub avatars: usize,
    pub contents: u64,
    pub content_metadata: u64,
    pub objects: u64,
    pub object_metadata: u64,
    pub derived: u64,
    /// 被引用、在默认租户里、但 owner 不是资料主人的头像 content 数(不转,打 warn)。
    pub owner_mismatch: usize,
}

impl AvatarRepairReport {
    /// 五张表改动行数之和(0 = 这次什么都没改)。
    #[must_use]
    pub fn rows(&self) -> u64 {
        self.contents + self.content_metadata + self.objects + self.object_metadata + self.derived
    }
}

/// `profiles` 里的一条头像引用。
#[derive(FromRow)]
struct AvatarRef {
    /// 资料主人。
    user_id: Uuid,
    avatar_content_id: Uuid,
}

/// 还在默认租户里的被引用内容。
#[derive(FromRow)]
struct OwnedContent {
    id: Uuid,
    owner_id: Uuid,
}

/// 头像的一条直接派生关系(`content_derived`)及子内容的 owner。
#[derive(FromRow)]
struct DerivedChild {
    parent_id: Uuid,
    content_id: Uuid,
    owner_id: Uuid,
}

/// [`repair_legacy_avatars`] 要用的两个连接池。
#[derive(Clone, Copy, Debug)]
pub struct AvatarRepairPools<'pool> {
    /// 连 app schema 的池(运行时账号即可)。
    pub app: &'pool PgPool,
    /// content 的 system 池(BYPASSRLS)。
    pub content_system: &'pool PgPool,
}

/// 启动时用:没修过就全量修;修过就只看那以后改过的资料(见模块注释)。
pub async fn repair_new_legacy_avatars(
    pools: AvatarRepairPools<'_>,
) -> anyhow::Result<AvatarRepairReport> {
    let mut connection = pools
        .content_system
        .acquire()
        .await
        .context("content system 池取连接失败")?;
    let checked_at = checked_at(&mut connection).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "读不到旧头像修到哪了,这次全量修");
        None
    });
    drop(connection);
    repair(
        pools,
        checked_at.map(|checked_at| checked_at - RECHECK_OVERLAP),
    )
    .await
}

/// 上次修到哪个时刻;没修过(或者还没有记录表)→ `None`。
async fn checked_at(connection: &mut PgConnection) -> sqlx::Result<Option<OffsetDateTime>> {
    if !can_record(connection).await? {
        return Ok(None);
    }
    sqlx::query_scalar("select checked_at from avatar_repair")
        .fetch_optional(connection)
        .await
}

/// 记录表建好了没有(迁移 content/0901)。程序先于迁移起来时还没有:照常修、只是不记,不拦启动。
async fn can_record(connection: &mut PgConnection) -> sqlx::Result<bool> {
    sqlx::query_scalar("select to_regclass('avatar_repair') is not null")
        .fetch_one(connection)
        .await
}

/// 记下修到哪了。几个实例同时启动时取晚的那个。跑在保存点里:写不进去只丢这条记录,同一个事务里的修复照常。
async fn record(transaction: &mut PgConnection, checked_at: OffsetDateTime) -> sqlx::Result<()> {
    let mut savepoint = transaction.begin().await?;
    if can_record(&mut savepoint).await? {
        sqlx::query(
            "insert into avatar_repair (checked_at) values ($1) \
             on conflict (singleton) do update set \
               checked_at = greatest(avatar_repair.checked_at, excluded.checked_at)",
        )
        .bind(checked_at)
        .execute(&mut *savepoint)
        .await?;
    }
    savepoint.commit().await
}

/// 全量修一遍,不看修没修过(见模块注释)。
pub async fn repair_legacy_avatars(
    pools: AvatarRepairPools<'_>,
) -> anyhow::Result<AvatarRepairReport> {
    repair(pools, None).await
}

/// 核对 `changed_since` 以来改过的资料(`None` = 全部)引用的头像,修完记下修到哪了。
#[tracing::instrument(name = "pg.avatar_repair", skip_all)]
async fn repair(
    pools: AvatarRepairPools<'_>,
    changed_since: Option<OffsetDateTime>,
) -> anyhow::Result<AvatarRepairReport> {
    let AvatarRepairPools {
        app,
        content_system,
    } = pools;
    // 先记时刻再读资料:读的过程中改的,下次再看一遍。用 app 库的时钟,和 updated_at 同一个。
    let checked_at: OffsetDateTime = sqlx::query_scalar("select now()")
        .fetch_one(app)
        .await
        .context("读 app 库的时钟失败")?;
    let avatar_references: Vec<AvatarRef> = sqlx::query_as(
        "select user_id, avatar_content_id from profiles \
         where avatar_content_id is not null and ($1::timestamptz is null or updated_at >= $1)",
    )
    .bind(changed_since)
    .fetch_all(app)
    .await
    .context("读 app.profiles 的头像引用失败")?;
    let unique: HashSet<Uuid> = avatar_references
        .iter()
        .map(|r| r.avatar_content_id)
        .collect();
    let referenced: Vec<Uuid> = unique.into_iter().collect();
    let mut report = AvatarRepairReport {
        avatars: referenced.len(),
        ..Default::default()
    };
    let legacy = content::DEFAULT_TENANT_ID;

    let mut transaction = content_system
        .begin()
        .await
        .context("content system 池开事务失败")?;
    // 和下面的修复同一个事务:修到一半失败,记录也不留。
    if let Err(error) = record(&mut transaction, checked_at).await {
        tracing::warn!(%error, "记不下旧头像修到哪了,下次启动还会再修一遍");
    }
    if referenced.is_empty() {
        transaction.commit().await.context("提交旧头像修复失败")?;
        return Ok(report);
    }
    // 还在默认租户里的被引用内容及其 owner;只转 owner = 资料主人的(头像绑定时就校验过 owner,
    // 对不上的是脏引用,不替它把别人的内容拉成个人内容)。
    let candidates: Vec<OwnedContent> =
        sqlx::query_as("select id, owner_id from content where id = any($1) and tenant_id = $2")
            .bind(&referenced)
            .bind(legacy)
            .fetch_all(&mut *transaction)
            .await
            .context("查被引用的头像内容失败")?;
    // (头像 content id, 资料主人) —— 只在这里查成员资格,局部元组。
    let pairs: HashSet<(Uuid, Uuid)> = avatar_references
        .iter()
        .map(|r| (r.avatar_content_id, r.user_id))
        .collect();
    let mut owner_of: HashMap<Uuid, Uuid> = HashMap::new();
    for OwnedContent { id, owner_id } in candidates {
        if pairs.contains(&(id, owner_id)) {
            owner_of.insert(id, owner_id);
        } else {
            report.owner_mismatch += 1;
        }
    }
    if report.owner_mismatch > 0 {
        tracing::warn!(
            count = report.owner_mismatch,
            "有头像引用指向 owner 不是资料主人的内容,未转成个人内容"
        );
    }
    let avatars: Vec<Uuid> = owner_of.keys().copied().collect();
    if avatars.is_empty() {
        transaction.commit().await.context("提交旧头像修复失败")?;
        return Ok(report);
    }

    // 头像派生出的**直接**子内容(缩略图等)跟着头像走,且 owner 要和头像一致;孙一层不跟(它的派生关系挂在子内容下,
    // 不在这里改,否则会出现「关系是个人、内容还在租户」的错配)。
    let children: Vec<DerivedChild> = sqlx::query_as(
        "select d.parent_id, d.content_id, c.owner_id
           from content_derived d join content c on c.id = d.content_id
          where d.parent_id = any($1) and d.tenant_id = $2 and c.tenant_id = $2",
    )
    .bind(&avatars)
    .bind(legacy)
    .fetch_all(&mut *transaction)
    .await
    .context("查头像的派生内容失败")?;
    let same_owner_children = children
        .into_iter()
        .filter(|c| owner_of.get(&c.parent_id) == Some(&c.owner_id))
        .map(|c| c.content_id);
    let mut ids = avatars.clone();
    ids.extend(same_owner_children);
    ids.sort_unstable();
    ids.dedup();

    // 派生关系:只改「父是原始头像、子也在这次转换集合里」的那几条(`$1` 只放原始头像 id)。
    report.derived = sqlx::query(
        "update content_derived set tenant_id = null
          where parent_id = any($1) and content_id = any($2) and tenant_id = $3",
    )
    .bind(&avatars)
    .bind(&ids)
    .bind(legacy)
    .execute(&mut *transaction)
    .await
    .context("改 content_derived 失败")?
    .rows_affected();
    let query_for_ids = |sql: &'static str| sqlx::query(sql).bind(&ids).bind(legacy);
    report.object_metadata = query_for_ids(
        "update object_metadata set tenant_id = null
          where tenant_id = $2 and object_id in (select id from object where content_id = any($1))",
    )
    .execute(&mut *transaction)
    .await
    .context("改 object_metadata 失败")?
    .rows_affected();
    report.objects = query_for_ids(
        "update object set tenant_id = null where content_id = any($1) and tenant_id = $2",
    )
    .execute(&mut *transaction)
    .await
    .context("改 object 失败")?
    .rows_affected();
    report.content_metadata = query_for_ids(
        "update content_metadata set tenant_id = null where content_id = any($1) and tenant_id = $2",
    )
    .execute(&mut *transaction)
    .await
    .context("改 content_metadata 失败")?
    .rows_affected();
    report.contents =
        query_for_ids("update content set tenant_id = null where id = any($1) and tenant_id = $2")
            .execute(&mut *transaction)
            .await
            .context("改 content 失败")?
            .rows_affected();
    transaction.commit().await.context("提交旧头像修复失败")?;

    if report.rows() > 0 {
        tracing::info!(?report, "旧头像已转成个人内容");
    }
    Ok(report)
}
