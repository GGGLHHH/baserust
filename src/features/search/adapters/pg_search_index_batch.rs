//! 账号目录 / 成员索引的**写入 SQL**,供 [`PgSearchIndexRepo`](super::pg_search_index_repo::PgSearchIndexRepo) 转调:
//! 投影器的事件(一条或一批)、回填的一页。
//!
//! 每条语句都写多行(一条事件就是一行):参数是「一列一个数组」,`unnest` 拼回行。角色是变长数组,`unnest` 会把二维数组摊平,
//! 所以按 JSON 文本传、在 SQL 里还原([`ROLES`])。插入一律按主键排序:投影器和回填同时锁很多行时先后尽量一致,少互相等。
//!
//! 事件都是**守卫 upsert**:冲突行只有落后于新编号才更新。账号事件一条语句写两张表 —— 账号目录、该用户在所有租户里的成员行
//! (各行各自的水位;只改已有的行,不建新行);成员事件 `insert … select … from account_index`(新行的账号列从账号目录抄)。
//!
//! 只能用 search 的 system 池(BYPASSRLS):一条语句可以跨租户,每行的 `tenant_id` 由调用方写对。

use std::collections::HashMap;

use sqlx::postgres::{PgArguments, PgPool};
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, Postgres};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::features::search::index_event::{IndexEvent, SequencedIndexEvent};
use crate::features::search::model::{
    AccountCreated, AccountIndexRow, AccountUpdated, AdminUserIndexRow,
};
use crate::infra::pg::column;
use crate::kernel::app_error::AppError;
use crate::kernel::tenant_id::TenantId;

/// 一条参数都绑好、只差执行的语句。
pub(super) type Statement = Query<'static, Postgres, PgArguments>;

/// 投影写入时刻(两张表的 `updated_at`)。
const NOW_UTC: &str = "(now() at time zone 'utc')";

/// 把 `entry.roles`(JSON 文本)还原成 `text[]`,保持原来的先后。
const ROLES: &str = "array(select role from jsonb_array_elements_text(entry.roles::jsonb) \
     with ordinality as item (role, position) order by position)";

/// 角色列:每行一段 JSON 文本(见 [`ROLES`])。
fn roles_column<'rows, R>(
    rows: &'rows [R],
    field: impl Fn(&'rows R) -> &'rows [String],
) -> Vec<String> {
    column(rows, |row| {
        serde_json::to_string(field(row)).expect("字符串数组序列化不会失败")
    })
}

fn internal(error: sqlx::Error) -> AppError {
    AppError::Internal(error.into())
}

/// 开「成批写」的事务:顺带拿一把随事务放开的锁,让成批写的(投影器的一批、回填的一页)一个一个来。它们一次锁很多行,各按
/// 各的先后,同时跑就会互相等死;PG 约 1 秒后才发现,还要放弃其中一个。和 `begin` 拼在一起发,不多一次往返。
///
/// 锁的编号只要全库不重样就行(这里是 `search` 的 ASCII 码)。
const BEGIN_BATCH: &str = "begin; select pg_advisory_xact_lock(126879297332072)";

/// 依次执行一批语句,要么全部生效、要么一条不生效(见 [`BEGIN_BATCH`])。
async fn execute_batch(pool: &PgPool, statements: Vec<Statement>) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin_with(BEGIN_BATCH).await?;
    for statement in statements {
        statement.execute(&mut *transaction).await?;
    }
    transaction.commit().await
}

// ── 投影器的事件 ──

/// 执行一条事件的语句。它自己就是原子的,不开事务,省两次往返。
pub(super) async fn execute(pool: &PgPool, statement: Statement) -> Result<(), AppError> {
    statement.execute(pool).await.map_err(internal)?;
    Ok(())
}

/// 应用一批事件,要么全部生效、要么一条不生效。
pub(super) async fn apply(pool: &PgPool, events: &[SequencedIndexEvent]) -> Result<(), AppError> {
    let mut statements = event_statements(events);
    if events.len() > 1 {
        return execute_batch(pool, statements).await.map_err(internal);
    }
    // 一批消息里别的都和读模型无关:只剩一条事件,或者一条都不剩。
    match statements.pop() {
        Some(statement) => execute(pool, statement).await,
        None => Ok(()),
    }
}

/// 一批事件 → 按先后执行的语句,结果和逐条应用一样。
///
/// 一条语句里同一行只许改一次,所以按「这是该账号在本批里的第几条」分层:一层里每个账号至多一条,不同账号改的是不同的行,
/// 层内就能按种类合成多行语句;层与层保持先后,每个账号的事件仍照原来的先后生效。`tenant.deleted` 改整个租户的行
/// (可能是任何账号的),单独占一层,前面的都在它之前、后面的都在它之后。
fn event_statements(events: &[SequencedIndexEvent]) -> Vec<Statement> {
    let mut layers: Vec<Layer<'_>> = Vec::new();
    // 账号 → 它的下一条事件最早能放进第几层。
    let mut next_layer: HashMap<Uuid, usize> = HashMap::new();
    // 最近一个 `tenant.deleted` 之后的第一层。
    let mut after_barrier = 0;
    for SequencedIndexEvent { sequence, event } in events {
        let nth = match event.user_id() {
            Some(user_id) => {
                let next = next_layer.entry(user_id).or_default();
                let nth = after_barrier.max(*next);
                *next = nth + 1;
                nth
            }
            None => {
                after_barrier = layers.len() + 1;
                layers.len()
            }
        };
        if nth == layers.len() {
            layers.push(Layer::default());
        }
        layers[nth].push(event, *sequence);
    }
    layers.iter().flat_map(Layer::statements).collect()
}

/// 可以放在一起、按种类合成多行语句的事件(每个账号至多一条,见 [`event_statements`])。
#[derive(Default)]
struct Layer<'events> {
    users_created: Vec<Sequenced<AccountCreated<'events>>>,
    users_updated: Vec<Sequenced<AccountUpdated<'events>>>,
    roles_set: Vec<Sequenced<RolesSet<'events>>>,
    users_deleted: Vec<Sequenced<Uuid>>,
    profiles_updated: Vec<Sequenced<ProfileUpdated<'events>>>,
    members_added: Vec<Sequenced<MemberColumns<'events>>>,
    members_updated: Vec<Sequenced<MemberColumns<'events>>>,
    member_roles_set: Vec<Sequenced<MemberColumns<'events>>>,
    members_removed: Vec<Sequenced<MemberColumns<'events>>>,
    tenants_deleted: Vec<Sequenced<TenantId>>,
}

impl<'events> Layer<'events> {
    fn push(&mut self, event: &'events IndexEvent, sequence: i64) {
        match event {
            IndexEvent::UserCreated {
                user_id,
                username,
                email,
                email_verified,
                roles,
                created_at,
            } => self.users_created.push(Sequenced {
                sequence,
                value: AccountCreated {
                    user_id: *user_id,
                    username,
                    email: email.as_deref(),
                    email_verified: *email_verified,
                    roles,
                    created_at: *created_at,
                },
            }),
            IndexEvent::UserUpdated {
                user_id,
                username,
                email,
                email_verified,
                updated_at,
            } => self.users_updated.push(Sequenced {
                sequence,
                value: AccountUpdated {
                    user_id: *user_id,
                    username,
                    email: email.as_deref(),
                    email_verified: *email_verified,
                    updated_at: *updated_at,
                },
            }),
            IndexEvent::RolesSet { user_id, roles } => self.roles_set.push(Sequenced {
                sequence,
                value: RolesSet {
                    user_id: *user_id,
                    roles,
                },
            }),
            IndexEvent::UserDeleted { user_id } => self.users_deleted.push(Sequenced {
                sequence,
                value: *user_id,
            }),
            IndexEvent::ProfileUpdated {
                user_id,
                display_name,
            } => self.profiles_updated.push(Sequenced {
                sequence,
                value: ProfileUpdated {
                    user_id: *user_id,
                    display_name: display_name.as_deref(),
                },
            }),
            IndexEvent::MemberAdded {
                tenant,
                user_id,
                status,
                roles,
                added_at,
            } => self.members_added.push(Sequenced {
                sequence,
                value: MemberColumns {
                    status: Some(status),
                    roles,
                    added_at: Some(*added_at),
                    ..MemberColumns::new(*tenant, *user_id)
                },
            }),
            IndexEvent::MemberUpdated {
                tenant,
                user_id,
                status,
            } => self.members_updated.push(Sequenced {
                sequence,
                value: MemberColumns {
                    status: Some(status),
                    ..MemberColumns::new(*tenant, *user_id)
                },
            }),
            IndexEvent::MemberRolesSet {
                tenant,
                user_id,
                roles,
            } => self.member_roles_set.push(Sequenced {
                sequence,
                value: MemberColumns {
                    roles,
                    ..MemberColumns::new(*tenant, *user_id)
                },
            }),
            IndexEvent::MemberRemoved { tenant, user_id } => self.members_removed.push(Sequenced {
                sequence,
                value: MemberColumns {
                    removed: true,
                    ..MemberColumns::new(*tenant, *user_id)
                },
            }),
            IndexEvent::TenantDeleted { tenant } => self.tenants_deleted.push(Sequenced {
                sequence,
                value: *tenant,
            }),
        }
    }

    /// 每个种类一条语句(没有的跳过)。
    fn statements(&self) -> Vec<Statement> {
        /// 有才拼。
        fn unless_empty<T>(
            entries: &[T],
            statement: impl Fn(&[T]) -> Statement,
        ) -> Option<Statement> {
            (!entries.is_empty()).then(|| statement(entries))
        }
        let members = |change: MemberChange| {
            move |entries: &[Sequenced<MemberColumns<'_>>]| member_changed(change, entries)
        };
        [
            unless_empty(&self.users_created, user_created),
            unless_empty(&self.users_updated, user_updated),
            unless_empty(&self.roles_set, roles_set),
            unless_empty(&self.users_deleted, user_deleted),
            unless_empty(&self.profiles_updated, profile_updated),
            unless_empty(&self.members_added, members(MemberChange::Added)),
            unless_empty(&self.members_updated, members(MemberChange::Updated)),
            unless_empty(&self.member_roles_set, members(MemberChange::RolesSet)),
            unless_empty(&self.members_removed, members(MemberChange::Removed)),
            unless_empty(&self.tenants_deleted, tenant_deleted),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// 事件带来的值 + 它在来源发件箱里的编号(水位)。
pub(super) struct Sequenced<T> {
    pub(super) sequence: i64,
    pub(super) value: T,
}

/// `user.roles_set` 带来的值。
pub(super) struct RolesSet<'event> {
    pub(super) user_id: Uuid,
    /// 平台角色。
    pub(super) roles: &'event [String],
}

/// `profile.updated` 带来的值。
pub(super) struct ProfileUpdated<'event> {
    pub(super) user_id: Uuid,
    pub(super) display_name: Option<&'event str>,
}

/// 成员事件的种类,决定冲突时改哪几列(见 [`member_changed`])。
#[derive(Clone, Copy)]
pub(super) enum MemberChange {
    Added,
    Updated,
    RolesSet,
    Removed,
}

/// 成员事件带来的成员列;事件没带的列留空值([`MemberColumns::new`])。
pub(super) struct MemberColumns<'event> {
    pub(super) tenant: TenantId,
    pub(super) user_id: Uuid,
    pub(super) status: Option<&'event str>,
    /// 租户角色。
    pub(super) roles: &'event [String],
    pub(super) added_at: Option<OffsetDateTime>,
    pub(super) removed: bool,
}

impl MemberColumns<'_> {
    pub(super) fn new(tenant: TenantId, user_id: Uuid) -> Self {
        Self {
            tenant,
            user_id,
            status: None,
            roles: &[],
            added_at: None,
            removed: false,
        }
    }
}

/// `user.created`:账号目录的 idm 列一次填全(含 `deleted=false` 基线;账号更新时间 = 建号时刻)+ `idm_seq`;
/// 已有的成员行同步账号列(不含 roles:那是租户角色)。
pub(super) fn user_created(entries: &[Sequenced<AccountCreated<'_>>]) -> Statement {
    let sql = format!(
        "with entry as (\
           select user_id, username, email, email_verified, {ROLES} as roles, created_at, seq \
           from unnest($1::uuid[], $2::text[], $3::text[], $4::boolean[], $5::text[], $6::timestamptz[], $7::bigint[]) \
                as entry (user_id, username, email, email_verified, roles, created_at, seq)\
         ), members as (\
           update admin_user_index member set \
             username = entry.username, email = entry.email, email_verified = entry.email_verified, \
             created_at = entry.created_at, deleted = false, idm_seq = entry.seq, updated_at = {NOW_UTC} \
           from entry \
           where member.user_id = entry.user_id and (member.idm_seq is null or member.idm_seq < entry.seq)\
         ) \
         insert into account_index \
           (user_id, username, email, email_verified, roles, created_at, account_updated_at, deleted, idm_seq) \
         select user_id, username, email, email_verified, roles, created_at, created_at, false, seq \
         from entry order by user_id \
         on conflict (user_id) do update set \
           username = excluded.username, email = excluded.email, email_verified = excluded.email_verified, \
           roles = excluded.roles, created_at = excluded.created_at, \
           account_updated_at = excluded.account_updated_at, deleted = false, \
           idm_seq = excluded.idm_seq, updated_at = {NOW_UTC} \
         where account_index.idm_seq is null or account_index.idm_seq < excluded.idm_seq"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(column(entries, |entry| entry.value.user_id))
        .bind(column(entries, |entry| entry.value.username))
        .bind(column(entries, |entry| entry.value.email))
        .bind(column(entries, |entry| entry.value.email_verified))
        .bind(roles_column(entries, |entry| entry.value.roles))
        .bind(column(entries, |entry| entry.value.created_at))
        .bind(column(entries, |entry| entry.sequence))
}

/// `user.updated`:只动 username / email / email_verified + `idm_seq`(**不碰** roles / created_at / deleted);
/// 账号更新时间只在账号目录,成员行不存它。
pub(super) fn user_updated(entries: &[Sequenced<AccountUpdated<'_>>]) -> Statement {
    let sql = format!(
        "with entry as (\
           select * from unnest($1::uuid[], $2::text[], $3::text[], $4::boolean[], $5::timestamptz[], $6::bigint[]) \
                as entry (user_id, username, email, email_verified, account_updated_at, seq)\
         ), members as (\
           update admin_user_index member set \
             username = entry.username, email = entry.email, email_verified = entry.email_verified, \
             idm_seq = entry.seq, updated_at = {NOW_UTC} \
           from entry \
           where member.user_id = entry.user_id and (member.idm_seq is null or member.idm_seq < entry.seq)\
         ) \
         insert into account_index (user_id, username, email, email_verified, account_updated_at, idm_seq) \
         select user_id, username, email, email_verified, account_updated_at, seq from entry order by user_id \
         on conflict (user_id) do update set \
           username = excluded.username, email = excluded.email, email_verified = excluded.email_verified, \
           account_updated_at = excluded.account_updated_at, \
           idm_seq = excluded.idm_seq, updated_at = {NOW_UTC} \
         where account_index.idm_seq is null or account_index.idm_seq < excluded.idm_seq"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(column(entries, |entry| entry.value.user_id))
        .bind(column(entries, |entry| entry.value.username))
        .bind(column(entries, |entry| entry.value.email))
        .bind(column(entries, |entry| entry.value.email_verified))
        .bind(column(entries, |entry| entry.value.updated_at))
        .bind(column(entries, |entry| entry.sequence))
}

/// `user.roles_set`(平台角色):只动账号目录的 roles + `idm_seq`。成员行的 roles 是租户角色,不动。
pub(super) fn roles_set(entries: &[Sequenced<RolesSet<'_>>]) -> Statement {
    let sql = format!(
        "insert into account_index (user_id, roles, idm_seq) \
         select user_id, {ROLES}, seq \
         from unnest($1::uuid[], $2::text[], $3::bigint[]) as entry (user_id, roles, seq) \
         order by user_id \
         on conflict (user_id) do update set \
           roles = excluded.roles, idm_seq = excluded.idm_seq, updated_at = {NOW_UTC} \
         where account_index.idm_seq is null or account_index.idm_seq < excluded.idm_seq"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(column(entries, |entry| entry.value.user_id))
        .bind(roles_column(entries, |entry| entry.value.roles))
        .bind(column(entries, |entry| entry.sequence))
}

/// `user.deleted`:只动 `deleted=true` + `idm_seq`。
pub(super) fn user_deleted(entries: &[Sequenced<Uuid>]) -> Statement {
    let sql = format!(
        "with entry as (\
           select * from unnest($1::uuid[], $2::bigint[]) as entry (user_id, seq)\
         ), members as (\
           update admin_user_index member set deleted = true, idm_seq = entry.seq, updated_at = {NOW_UTC} \
           from entry \
           where member.user_id = entry.user_id and (member.idm_seq is null or member.idm_seq < entry.seq)\
         ) \
         insert into account_index (user_id, deleted, idm_seq) \
         select user_id, true, seq from entry order by user_id \
         on conflict (user_id) do update set \
           deleted = true, idm_seq = excluded.idm_seq, updated_at = {NOW_UTC} \
         where account_index.idm_seq is null or account_index.idm_seq < excluded.idm_seq"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(column(entries, |entry| entry.value))
        .bind(column(entries, |entry| entry.sequence))
}

/// `profile.updated`:只动 display_name + `profile_seq`(独立水位,和 idm 列不相交)。
pub(super) fn profile_updated(entries: &[Sequenced<ProfileUpdated<'_>>]) -> Statement {
    let sql = format!(
        "with entry as (\
           select * from unnest($1::uuid[], $2::text[], $3::bigint[]) as entry (user_id, display_name, seq)\
         ), members as (\
           update admin_user_index member set \
             display_name = entry.display_name, profile_seq = entry.seq, updated_at = {NOW_UTC} \
           from entry \
           where member.user_id = entry.user_id \
             and (member.profile_seq is null or member.profile_seq < entry.seq)\
         ) \
         insert into account_index (user_id, display_name, profile_seq) \
         select user_id, display_name, seq from entry order by user_id \
         on conflict (user_id) do update set \
           display_name = excluded.display_name, profile_seq = excluded.profile_seq, updated_at = {NOW_UTC} \
         where account_index.profile_seq is null or account_index.profile_seq < excluded.profile_seq"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(column(entries, |entry| entry.value.user_id))
        .bind(column(entries, |entry| entry.value.display_name))
        .bind(column(entries, |entry| entry.sequence))
}

/// `tenant.member_*`:没有这一行就整行插入(账号列从账号目录抄;账号目录里还没有这个账号时照样插,账号列留空),
/// 有就按 `member_seq` 守卫只改这种事件管的那几列。
pub(super) fn member_changed(
    change: MemberChange,
    entries: &[Sequenced<MemberColumns<'_>>],
) -> Statement {
    let owned_columns = match change {
        MemberChange::Added => {
            "status = excluded.status, roles = excluded.roles, added_at = excluded.added_at, \
             removed = false"
        }
        MemberChange::Updated => "status = excluded.status",
        MemberChange::RolesSet => "roles = excluded.roles",
        MemberChange::Removed => "removed = true",
    };
    let sql = format!(
        "insert into admin_user_index as member \
           (tenant_id, user_id, username, email, email_verified, display_name, created_at, deleted, \
            idm_seq, profile_seq, status, roles, added_at, removed, member_seq) \
         select entry.tenant_id, entry.user_id, account.username, account.email, \
            coalesce(account.email_verified, false), account.display_name, account.created_at, \
            coalesce(account.deleted, false), account.idm_seq, account.profile_seq, \
            entry.status, {ROLES}, entry.added_at, entry.removed, entry.seq \
         from unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::timestamptz[], $6::boolean[], $7::bigint[]) \
              as entry (tenant_id, user_id, status, roles, added_at, removed, seq) \
         left join account_index account on account.user_id = entry.user_id \
         order by entry.tenant_id, entry.user_id \
         on conflict (tenant_id, user_id) do update set \
           {owned_columns}, member_seq = excluded.member_seq, updated_at = {NOW_UTC} \
         where member.member_seq is null or member.member_seq < excluded.member_seq"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(column(entries, |entry| entry.value.tenant.as_uuid()))
        .bind(column(entries, |entry| entry.value.user_id))
        .bind(column(entries, |entry| entry.value.status))
        .bind(roles_column(entries, |entry| entry.value.roles))
        .bind(column(entries, |entry| entry.value.added_at))
        .bind(column(entries, |entry| entry.value.removed))
        .bind(column(entries, |entry| entry.sequence))
}

/// `tenant.deleted`:该租户全部成员行标记移出(水位落后的行)。
pub(super) fn tenant_deleted(entries: &[Sequenced<TenantId>]) -> Statement {
    let sql = format!(
        "update admin_user_index member set removed = true, member_seq = entry.seq, updated_at = {NOW_UTC} \
         from unnest($1::uuid[], $2::bigint[]) as entry (tenant_id, seq) \
         where member.tenant_id = entry.tenant_id \
           and (member.member_seq is null or member.member_seq < entry.seq)"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(column(entries, |entry| entry.value.as_uuid()))
        .bind(column(entries, |entry| entry.sequence))
}

// ── 回填(rebuild_search):无守卫全列覆写 ──

/// 回填撞上死锁最多重来几次。成批写的已经排着队来(见 [`BEGIN_BATCH`]),还可能撞上的是不排队的:一条一条写的投影器(没有
/// 积压时,或者升级期间还没退出的旧版本),它改一个账号的几条成员行时先后和回填不一样。覆写重来一遍结果一样,所以在这里
/// 重来 —— 不然撞一次车,整个回填(多租户升级时部署脚本在等它)就失败了。
const DEADLOCK_RETRIES: usize = 5;

fn is_deadlock(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .is_some_and(|code| code == "40P01")
}

/// 执行一条回填语句,撞上死锁就重来(见 [`DEADLOCK_RETRIES`])。语句执行一次就用掉了,所以每次现拼。
async fn execute_rebuild(pool: &PgPool, statement: impl Fn() -> Statement) -> Result<(), AppError> {
    for _ in 0..DEADLOCK_RETRIES {
        match execute_batch(pool, vec![statement()]).await {
            Err(error) if is_deadlock(&error) => {
                tracing::warn!(%error, "回填和投影器互相等锁,重写这一批");
            }
            result => return result.map_err(internal),
        }
    }
    execute_batch(pool, vec![statement()])
        .await
        .map_err(internal)
}

/// 账号目录:一批行一条语句。
pub(super) async fn rebuild_accounts(
    pool: &PgPool,
    rows: &[AccountIndexRow],
) -> Result<(), AppError> {
    if rows.is_empty() {
        return Ok(());
    }
    let sql = format!(
        "insert into account_index \
         (user_id, username, email, email_verified, display_name, roles, created_at, deleted, \
          idm_seq, profile_seq, account_updated_at) \
         select user_id, username, email, email_verified, display_name, {ROLES}, created_at, deleted, \
          idm_seq, profile_seq, account_updated_at \
         from unnest($1::uuid[], $2::text[], $3::text[], $4::boolean[], $5::text[], $6::text[], \
                     $7::timestamptz[], $8::boolean[], $9::bigint[], $10::bigint[], $11::timestamptz[]) \
              as entry (user_id, username, email, email_verified, display_name, roles, created_at, deleted, \
                        idm_seq, profile_seq, account_updated_at) \
         order by user_id \
         on conflict (user_id) do update set \
           username = excluded.username, \
           email = excluded.email, \
           email_verified = excluded.email_verified, \
           display_name = excluded.display_name, \
           roles = excluded.roles, \
           created_at = excluded.created_at, \
           account_updated_at = excluded.account_updated_at, \
           deleted = excluded.deleted, \
           idm_seq = excluded.idm_seq, \
           profile_seq = excluded.profile_seq, \
           updated_at = (now() at time zone 'utc')"
    );
    execute_rebuild(pool, || {
        sqlx::query(AssertSqlSafe(sql.clone()))
            .bind(column(rows, |row| row.user_id))
            .bind(column(rows, |row| row.username.as_deref()))
            .bind(column(rows, |row| row.email.as_deref()))
            .bind(column(rows, |row| row.email_verified))
            .bind(column(rows, |row| row.display_name.as_deref()))
            .bind(roles_column(rows, |row| &row.roles))
            .bind(column(rows, |row| row.created_at))
            .bind(column(rows, |row| row.deleted))
            .bind(column(rows, |row| row.idm_sequence))
            .bind(column(rows, |row| row.profile_sequence))
            .bind(column(rows, |row| row.account_updated_at))
    })
    .await
}

/// 成员索引:一批行一条语句。
pub(super) async fn rebuild_members(
    pool: &PgPool,
    rows: &[AdminUserIndexRow],
) -> Result<(), AppError> {
    if rows.is_empty() {
        return Ok(());
    }
    let sql = format!(
        "insert into admin_user_index \
         (tenant_id, user_id, username, email, email_verified, display_name, created_at, deleted, \
          idm_seq, profile_seq, roles, status, removed, member_seq, added_at) \
         select tenant_id, user_id, username, email, email_verified, display_name, created_at, deleted, \
          idm_seq, profile_seq, {ROLES}, status, removed, member_seq, added_at \
         from unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::boolean[], $6::text[], \
                     $7::timestamptz[], $8::boolean[], $9::bigint[], $10::bigint[], $11::text[], $12::text[], \
                     $13::boolean[], $14::bigint[], $15::timestamptz[]) \
              as entry (tenant_id, user_id, username, email, email_verified, display_name, created_at, deleted, \
                        idm_seq, profile_seq, roles, status, removed, member_seq, added_at) \
         order by tenant_id, user_id \
         on conflict (tenant_id, user_id) do update set \
           username = excluded.username, email = excluded.email, \
           email_verified = excluded.email_verified, display_name = excluded.display_name, \
           created_at = excluded.created_at, deleted = excluded.deleted, \
           idm_seq = excluded.idm_seq, profile_seq = excluded.profile_seq, \
           roles = excluded.roles, status = excluded.status, removed = excluded.removed, \
           member_seq = excluded.member_seq, added_at = excluded.added_at, \
           updated_at = (now() at time zone 'utc')"
    );
    execute_rebuild(pool, || {
        let tenant_ids: Vec<Uuid> = column(rows, |row| row.tenant_id.as_uuid());
        sqlx::query(AssertSqlSafe(sql.clone()))
            .bind(tenant_ids)
            .bind(column(rows, |row| row.user_id))
            .bind(column(rows, |row| row.username.as_deref()))
            .bind(column(rows, |row| row.email.as_deref()))
            .bind(column(rows, |row| row.email_verified))
            .bind(column(rows, |row| row.display_name.as_deref()))
            .bind(column(rows, |row| row.created_at))
            .bind(column(rows, |row| row.deleted))
            .bind(column(rows, |row| row.idm_sequence))
            .bind(column(rows, |row| row.profile_sequence))
            .bind(roles_column(rows, |row| &row.roles))
            .bind(column(rows, |row| row.status.as_deref()))
            .bind(column(rows, |row| row.removed))
            .bind(column(rows, |row| row.member_sequence))
            .bind(column(rows, |row| row.added_at))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant() -> TenantId {
        TenantId::try_new(Uuid::now_v7()).expect("v7 非 nil")
    }

    /// 编号按给定的先后排。
    fn sequenced(events: Vec<IndexEvent>) -> Vec<SequencedIndexEvent> {
        (1..)
            .zip(events)
            .map(|(sequence, event)| SequencedIndexEvent { sequence, event })
            .collect()
    }

    fn renamed(user_id: Uuid) -> IndexEvent {
        IndexEvent::ProfileUpdated {
            user_id,
            display_name: None,
        }
    }

    /// 一批里能合并的都合并:积压 60 个注册(建号 + 加入组织)是两条语句,不是 120 条。结果对不对由契约测试守,这里守的是
    /// 「真的合并了」。
    #[test]
    fn events_of_different_accounts_share_a_statement() {
        let tenant = tenant();
        let registrations = (0..60).flat_map(|_| {
            let user_id = Uuid::now_v7();
            [
                renamed(user_id),
                IndexEvent::MemberRemoved { tenant, user_id },
            ]
        });
        let events = sequenced(registrations.collect());
        assert_eq!(event_statements(&events).len(), 2);
        assert!(event_statements(&[]).is_empty());
    }

    /// 同一账号的几条不能进同一条语句(一行只许改一次);整个组织删除把前后隔开。
    #[test]
    fn events_that_touch_the_same_rows_stay_apart() {
        let user_id = Uuid::now_v7();
        let events = sequenced(vec![renamed(user_id); 5]);
        assert_eq!(event_statements(&events).len(), 5);

        let deleted = IndexEvent::TenantDeleted { tenant: tenant() };
        let events = sequenced(vec![
            renamed(Uuid::now_v7()),
            deleted.clone(),
            renamed(Uuid::now_v7()),
            deleted,
        ]);
        assert_eq!(event_statements(&events).len(), 4);
    }
}
