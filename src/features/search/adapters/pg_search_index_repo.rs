//! search 仓储端口的 **Postgres 适配器**。两张表:账号目录 `account_index`(全局)、租户成员索引
//! `admin_user_index`(主键 `(tenant_id, user_id)`,FORCE RLS)。
//!
//! - 每个 `apply_*` = 守卫 upsert(`ON CONFLICT ... WHERE`):冲突行只有落后于新 `seq` 才更新。账号事件在
//!   **一个事务**里先写账号目录、再 `update` 该用户在所有租户里的成员行(各行各自的水位守卫);成员事件
//!   `insert … select … from account_index`(新行的账号列从账号目录抄)。
//! - **写侧必须用 search 的 system 池**(BYPASSRLS,投影器 / rebuild):账号事件要改所有租户的行,运行时账号
//!   受 RLS 约束改不到别的租户。成员事件和读方法照样在租户事务里跑(`infra::pg::tenant_transaction`,SQL 也写
//!   `tenant_id = $1`),RLS 是第二道防线。
//! - `query`(某租户成员列表)/ `query_accounts`(平台账号列表,账号目录)动态 filter / 排序 / 分页走 sea-query,
//!   两表共用一套构造(`run_query`);其余是固定 SQL。
//! - 两张表上的 `updated_at` 是**投影写入时刻**;账号的更新时间是账号目录的 `account_updated_at`,成员的加入时间是
//!   成员索引的 `added_at`(迁移 0005)。

use async_trait::async_trait;
use sea_query::extension::postgres::PgBinOper;
use sea_query::{
    ArrayType, CommonTableExpression, Cond, DynIden, Expr, ExprTrait, Func, Iden, IntoIden,
    NullOrdering, Order, PostgresQueryBuilder, Query, SelectStatement, Value,
};
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, Connection, FromRow, PgConnection, PgPool, Postgres, Row, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::features::search::model::{
    AccountCreated, AccountIndexRow, AccountUpdated, AdminUserIndexRow, IndexQuery,
    IndexQueryResult, IndexSort,
};
use crate::features::search::search_index_repo::SearchIndexRepo;
use crate::infra::offset_window::{OffsetWindow, ScanFrom, total_from_page};
use crate::infra::page_gathering::{
    BEGIN_GATHERING, PageGathering, SAMPLE_ROWS, Sample, contains_pattern, has_grams,
};
use crate::infra::pg;
use crate::kernel::app_error::AppError;
use crate::kernel::pagination::PageParams;
use crate::kernel::sort_order::SortOrder;
use crate::kernel::tenant_id::TenantId;

/// search 仓储的 Postgres 实现:账号目录 `account_index` + 租户成员索引 `admin_user_index`。
pub struct PgSearchIndexRepo {
    pool: PgPool,
}

impl PgSearchIndexRepo {
    /// 写侧(投影器 / rebuild)传 search 的 **system 池**;只读(请求路径的成员列表)传运行时池。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn begin_transaction(&self) -> Result<Transaction<'static, Postgres>, AppError> {
        self.pool.begin().await.map_err(internal)
    }

    async fn tenant_transaction(
        &self,
        tenant: TenantId,
    ) -> Result<Transaction<'static, Postgres>, AppError> {
        pg::tenant_transaction(&self.pool, tenant)
            .await
            .map_err(internal)
    }
}

fn internal(error: sqlx::Error) -> AppError {
    AppError::Internal(error.into())
}

/// `account_index` 的一行(数据库形状)。只在本适配器内存在,出门即转成领域行。
#[derive(FromRow)]
struct AccountRecord {
    user_id: Uuid,
    username: Option<String>,
    email: Option<String>,
    email_verified: bool,
    display_name: Option<String>,
    roles: Vec<String>,
    created_at: Option<OffsetDateTime>,
    account_updated_at: Option<OffsetDateTime>,
    deleted: bool,
    idm_seq: Option<i64>,
    profile_seq: Option<i64>,
}

impl From<AccountRecord> for AccountIndexRow {
    fn from(record: AccountRecord) -> Self {
        Self {
            user_id: record.user_id,
            username: record.username,
            email: record.email,
            email_verified: record.email_verified,
            display_name: record.display_name,
            roles: record.roles,
            created_at: record.created_at,
            account_updated_at: record.account_updated_at,
            deleted: record.deleted,
            idm_sequence: record.idm_seq,
            profile_sequence: record.profile_seq,
        }
    }
}

/// `admin_user_index` 的一行(数据库形状)。
#[derive(FromRow)]
struct MemberRecord {
    tenant_id: Uuid,
    user_id: Uuid,
    username: Option<String>,
    email: Option<String>,
    email_verified: bool,
    display_name: Option<String>,
    created_at: Option<OffsetDateTime>,
    deleted: bool,
    idm_seq: Option<i64>,
    profile_seq: Option<i64>,
    roles: Vec<String>,
    status: Option<String>,
    added_at: Option<OffsetDateTime>,
    removed: bool,
    member_seq: Option<i64>,
}

impl TryFrom<MemberRecord> for AdminUserIndexRow {
    type Error = AppError;
    fn try_from(record: MemberRecord) -> Result<Self, AppError> {
        Ok(Self {
            // CHECK 约束保证非 nil;真出现了是数据完整性故障 → 500。
            tenant_id: TenantId::try_new(record.tenant_id).map_err(|error| {
                AppError::Internal(anyhow::anyhow!("admin_user_index.tenant_id: {error}"))
            })?,
            user_id: record.user_id,
            username: record.username,
            email: record.email,
            email_verified: record.email_verified,
            display_name: record.display_name,
            created_at: record.created_at,
            deleted: record.deleted,
            idm_sequence: record.idm_seq,
            profile_sequence: record.profile_seq,
            roles: record.roles,
            status: record.status,
            added_at: record.added_at,
            removed: record.removed,
            member_sequence: record.member_seq,
        })
    }
}

fn decode_members(rows: Vec<MemberRecord>) -> Result<Vec<AdminUserIndexRow>, AppError> {
    rows.into_iter().map(AdminUserIndexRow::try_from).collect()
}

/// sea-query 列标识符(动态 `query` / `query_accounts` 专用)。表名不带 schema 前缀 —— search 账号的
/// `search_path` 已隔离。两张表同名的列(username / roles / created_at …)共用这些标识(不带表名前缀)。
#[derive(Iden, Clone, Copy)]
enum AdminUserIndex {
    Table,
    TenantId,
    UserId,
    Username,
    Email,
    EmailVerified,
    DisplayName,
    Roles,
    CreatedAt,
    /// 账号目录独有:账号更新时间(`updated_at` 列是投影写入时刻,不是它)。
    AccountUpdatedAt,
    Deleted,
    IdmSeq,
    ProfileSeq,
    Status,
    /// 成员索引独有:加入该租户的时刻。
    AddedAt,
    Removed,
    MemberSeq,
}

#[derive(Iden)]
enum AccountIndex {
    Table,
}

/// 只取了主键的那一页(见 [`ListQuery::fetch_window`])。
#[derive(Iden)]
enum PageKeys {
    Table,
    /// 符合条件的总行数(窗口函数,每行都一样;只在「先找全再取」时带)。
    Matched,
}

/// 一页行,和顺手带回来的总数。
struct WindowRows<R> {
    rows: Vec<R>,
    total: Option<u64>,
}

/// 动态查询查哪张表:某租户的成员索引,或全局账号目录。
#[derive(Clone, Copy)]
enum Target {
    Members(TenantId),
    Accounts,
}

impl Target {
    fn table(self) -> &'static str {
        match self {
            Target::Members(_) => "admin_user_index",
            Target::Accounts => "account_index",
        }
    }

    fn table_iden(self) -> DynIden {
        match self {
            Target::Members(_) => AdminUserIndex::Table.into_iden(),
            Target::Accounts => AccountIndex::Table.into_iden(),
        }
    }
}

/// 账号目录的列(列名与成员索引同名)。
const ACCOUNT_QUERY_COLUMNS: [AdminUserIndex; 11] = [
    AdminUserIndex::UserId,
    AdminUserIndex::Username,
    AdminUserIndex::Email,
    AdminUserIndex::EmailVerified,
    AdminUserIndex::DisplayName,
    AdminUserIndex::Roles,
    AdminUserIndex::CreatedAt,
    AdminUserIndex::AccountUpdatedAt,
    AdminUserIndex::Deleted,
    AdminUserIndex::IdmSeq,
    AdminUserIndex::ProfileSeq,
];

const QUERY_COLUMNS: [AdminUserIndex; 15] = [
    AdminUserIndex::TenantId,
    AdminUserIndex::UserId,
    AdminUserIndex::Username,
    AdminUserIndex::Email,
    AdminUserIndex::EmailVerified,
    AdminUserIndex::DisplayName,
    AdminUserIndex::Roles,
    AdminUserIndex::CreatedAt,
    AdminUserIndex::Deleted,
    AdminUserIndex::IdmSeq,
    AdminUserIndex::ProfileSeq,
    AdminUserIndex::Status,
    AdminUserIndex::AddedAt,
    AdminUserIndex::Removed,
    AdminUserIndex::MemberSeq,
];

/// 「看得见的行」:半行(username 未落地)、已删账号永不出现;成员再加「已移出的不出现」。
///
/// 写成字面量、不绑定参数:要和部分索引的谓词(迁移 0007 / 0008)对得上,规划器才认得出这些索引能用。
fn visible(target: Target) -> Expr {
    Expr::cust(match target {
        Target::Members(_) => {
            r#""username" IS NOT NULL AND NOT "admin_user_index"."deleted" AND NOT "removed""#
        }
        Target::Accounts => r#""username" IS NOT NULL AND NOT "account_index"."deleted""#,
    })
}

/// 动态查询的固定起手式:只看得见的行([`visible`]);成员索引再加「只看本租户」(RLS 之外再写一遍,走索引)。
fn base_select(target: Target) -> SelectStatement {
    let mut query = Query::select();
    match target {
        Target::Members(tenant) => {
            query
                .from(AdminUserIndex::Table)
                .and_where(Expr::col(AdminUserIndex::TenantId).eq(tenant.as_uuid()));
        }
        Target::Accounts => {
            query.from(AccountIndex::Table);
        }
    }
    query.and_where(visible(target));
    query
}

/// `roles_any`/`roles_none` 数组重叠(`&&`)判定用的 text[] 参数值(需 `postgres-array` 特性)。
fn roles_array(roles: &[String]) -> Value {
    Value::Array(
        ArrayType::String,
        Some(Box::new(roles.iter().cloned().map(Value::from).collect())),
    )
}

/// 去掉首尾空白后还有内容的搜索词;空的等于没给这个条件。
fn search_term(term: Option<&str>) -> Option<&str> {
    term.map(str::trim).filter(|term| !term.is_empty())
}

/// 子串搜索匹配哪几列。
#[derive(Clone, Copy)]
enum SearchedColumns {
    /// 用户名或显示名。
    UsernameOrDisplayName,
    Username,
}

/// 「包含 `term`」的原始判定(大小写不敏感子串),在当前这张表自己的列上判。
fn contains_term(columns: SearchedColumns, term: &str) -> Cond {
    use sea_query::extension::postgres::PgExpr;

    let pattern = contains_pattern(term);
    let username = Expr::col(AdminUserIndex::Username).ilike(pattern.clone());
    match columns {
        SearchedColumns::UsernameOrDisplayName => Cond::any()
            .add(username)
            .add(Expr::col(AdminUserIndex::DisplayName).ilike(pattern)),
        SearchedColumns::Username => Cond::all().add(username),
    }
}

/// 把子串搜索套到 select 上。结果只由 ILIKE 决定;账号目录上「先找全再取」时,前面加一道二字组索引(迁移 0006)圈出候选行。
///
/// 成员索引开了 RLS,`@>` 不是 leakproof,规划器不会拿它当索引条件;它的默认排序索引带着用户名和显示名(迁移 0008),
/// 在索引里走一遍本组织就判完了。别借账号目录圈候选:两张表各有各的水位,投影乱序重投时同一个人的名字可能暂时对不上,会漏人。
fn apply_term(
    query: &mut SelectStatement,
    target: Target,
    columns: SearchedColumns,
    term: &str,
    gathering: PageGathering,
) {
    if let (Target::Accounts, PageGathering::AllMatches) = (target, gathering)
        && has_grams(term)
    {
        query.and_where(Expr::cust_with_values(
            r#"search_grams("username", "display_name") @> search_grams($1)"#,
            [term],
        ));
    }
    query.cond_where(contains_term(columns, term));
}

/// 持有这些平台角色之一的账号 id(账号目录全局、不开 RLS,租户事务里的运行时账号也读得到;roles 上有 GIN 索引)。
fn platform_role_holders(roles: &[String]) -> SelectStatement {
    Query::select()
        .column(AdminUserIndex::UserId)
        .from(AccountIndex::Table)
        .and_where(
            Expr::col(AdminUserIndex::Roles)
                .binary(PgBinOper::Overlap, Expr::val(roles_array(roles))),
        )
        .take()
}

/// 动态 filter 套到 select 上。主查询与 `COUNT` 查询共用,保证 total 与 rows 同一过滤口径。
fn apply_query_filters(
    query: &mut SelectStatement,
    target: Target,
    filter: &IndexQuery,
    gathering: PageGathering,
) {
    if let Some(term) = search_term(filter.query.as_deref()) {
        apply_term(
            query,
            target,
            SearchedColumns::UsernameOrDisplayName,
            term,
            gathering,
        );
    }
    // username:仅 username 的子串,与上面的 q(username OR display_name)是独立分支,AND 组合。
    if let Some(term) = search_term(filter.username.as_deref()) {
        apply_term(query, target, SearchedColumns::Username, term, gathering);
    }
    if !filter.roles_any.is_empty() {
        query.and_where(Expr::col(AdminUserIndex::Roles).binary(
            PgBinOper::Overlap,
            Expr::val(roles_array(&filter.roles_any)),
        ));
    }
    if let Some(from) = filter.created_from {
        query.and_where(Expr::col(AdminUserIndex::CreatedAt).gte(from));
    }
    if let Some(to) = filter.created_to {
        query.and_where(Expr::col(AdminUserIndex::CreatedAt).lte(to));
    }
    // 要排除的角色只有少数人持有:先(走 GIN)查出是哪些账号,再按 id 剔除。逐行比 roles 得为跳过的每一行回表。
    match target {
        // 账号目录:roles 就是平台角色,两个条件并成一个集合。
        Target::Accounts => {
            let excluded = accounts_excluded_roles(filter);
            if !excluded.is_empty() {
                query.and_where(
                    Expr::col(AdminUserIndex::UserId)
                        .not_in_subquery(platform_role_holders(&excluded)),
                );
            }
        }
        // 成员索引的 roles 是租户角色,就地比;平台角色按 user_id 去账号目录看。
        Target::Members(_) => {
            if !filter.roles_none.is_empty() {
                query.and_where(
                    Expr::col(AdminUserIndex::Roles)
                        .binary(
                            PgBinOper::Overlap,
                            Expr::val(roles_array(&filter.roles_none)),
                        )
                        .not(),
                );
            }
            if !filter.exclude_platform_roles.is_empty() {
                query.and_where(
                    Expr::col(AdminUserIndex::UserId)
                        .not_in_subquery(platform_role_holders(&filter.exclude_platform_roles)),
                );
            }
        }
    }
}

/// 账号目录上要排除的平台角色:`roles_none` 与 `exclude_platform_roles` 的并集。
fn accounts_excluded_roles(filter: &IndexQuery) -> Vec<String> {
    filter
        .roles_none
        .iter()
        .chain(&filter.exclude_platform_roles)
        .cloned()
        .collect()
}

/// 除了「排除某些平台角色」之外没有别的过滤条件 → 总数 = 计数表的数 - 被排除的人数,不用数整张表。
fn counted_by_tally(target: Target, filter: &IndexQuery) -> bool {
    let unfiltered = search_term(filter.query.as_deref()).is_none()
        && search_term(filter.username.as_deref()).is_none()
        && filter.roles_any.is_empty()
        && filter.created_from.is_none()
        && filter.created_to.is_none();
    match target {
        Target::Accounts => unfiltered,
        // 成员的 roles_none 比的是租户角色(持有的人可能很多),照常数。
        Target::Members(_) => unfiltered && filter.roles_none.is_empty(),
    }
}

/// 从计数表(迁移 0009,触发器随写入维护)取总数,减掉被排除的那几个账号。
async fn tallied_total(
    connection: &mut PgConnection,
    target: Target,
    filter: &IndexQuery,
) -> Result<u64, AppError> {
    let total: i64 = match target {
        Target::Accounts => {
            sqlx::query_scalar(
                "select coalesce((select visible from account_index_tally), 0) - (\
                 select count(*) from account_index \
                 where username is not null and not deleted and roles && $1)",
            )
            .bind(accounts_excluded_roles(filter))
            .fetch_one(connection)
            .await
        }
        Target::Members(tenant) => {
            sqlx::query_scalar(
                "select coalesce((select visible from admin_user_index_tally where tenant_id = $1), 0) - (\
                 select count(*) from admin_user_index \
                 where tenant_id = $1 and username is not null and not deleted and not removed \
                   and user_id = any(array(select user_id from account_index where roles && $2)))",
            )
            .bind(tenant.as_uuid())
            .bind(&filter.exclude_platform_roles)
            .fetch_one(connection)
            .await
        }
    }
    .map_err(internal)?;
    Ok(u64::try_from(total).unwrap_or_default())
}

/// 随机抽的几十个数据页:多少行符合条件、散在多少页上。
#[derive(FromRow)]
struct AccountSample {
    matched_rows: i64,
    sampled_rows: i64,
    matched_pages: i64,
    sampled_pages: i64,
}

/// 账号列表的一页怎么取(见 `infra::page_gathering`)。没有过滤条件的按顺序走;有的先抽样:按页随机抽([`SAMPLE_ROWS`] 行左右,
/// 比例由计数表算出来),不能只看最新的一批 —— 按建号时间过滤、或刚批量导入过账号时,最新的那些不代表整张表。
async fn account_gathering(
    connection: &mut PgConnection,
    filter: &IndexQuery,
) -> Result<PageGathering, AppError> {
    if counted_by_tally(Target::Accounts, filter) {
        return Ok(PageGathering::InOrder);
    }
    let sample: AccountSample = sqlx::query_as(
        "select count(*) filter (where matches) as matched_rows, count(*) as sampled_rows, \
                count(distinct page) filter (where matches) as matched_pages, count(distinct page) as sampled_pages \
         from (select (ctid::text::point)[0] as page, \
                      username is not null and not deleted \
                      and ($1::text is null or username ilike $1 or display_name ilike $1) is true \
                      and ($2::text is null or username ilike $2) \
                      and ($3::text[] is null or roles && $3) \
                      and ($4::timestamptz is null or created_at >= $4) is true \
                      and ($5::timestamptz is null or created_at <= $5) is true as matches \
               from account_index tablesample system \
                    (least(100, 100 * $6::float8 / greatest((select visible from account_index_tally), 1)))) sample",
    )
    .bind(search_term(filter.query.as_deref()).map(contains_pattern))
    .bind(search_term(filter.username.as_deref()).map(contains_pattern))
    .bind((!filter.roles_any.is_empty()).then_some(&filter.roles_any))
    .bind(filter.created_from)
    .bind(filter.created_to)
    .bind(SAMPLE_ROWS as f64)
    .fetch_one(connection)
    .await
    .map_err(internal)?;
    Ok(PageGathering::from_random_pages(
        Sample {
            matched: sample.matched_rows,
            sampled: sample.sampled_rows,
        },
        Sample {
            matched: sample.matched_pages,
            sampled: sample.sampled_pages,
        },
    ))
}

/// 成员列表的一页怎么取。带总数又有过滤条件时反正要把本组织过一遍才数得出来,就一遍做完;不带总数、或者 cursor 翻页时
/// 按顺序走、取够就停。
fn member_gathering(target: Target, filter: &IndexQuery, page: &PageParams) -> PageGathering {
    match page {
        PageParams::Offset {
            with_total: true, ..
        } if !counted_by_tally(target, filter) => PageGathering::AllMatches,
        PageParams::Offset { .. } | PageParams::Cursor { .. } => PageGathering::InOrder,
    }
}

/// COUNT(user_id) 同 filter,去 limit/offset/order,保证与 rows 同口径。
async fn counted_total(
    connection: &mut PgConnection,
    target: Target,
    filter: &IndexQuery,
    gathering: PageGathering,
) -> Result<u64, AppError> {
    use sea_query_sqlx::SqlxBinder;

    let mut count_query = base_select(target);
    apply_query_filters(&mut count_query, target, filter, gathering);
    count_query.expr(Func::count(Expr::col(AdminUserIndex::UserId)));
    let (count_sql, count_values) = count_query.build_sqlx(PostgresQueryBuilder);
    let count: i64 = sqlx::query_scalar_with(AssertSqlSafe(count_sql), count_values)
        .fetch_one(connection)
        .await
        .map_err(internal)?;
    Ok(count.unsigned_abs())
}

/// 排序主键:表达式 + 可不可能为空。
struct SortKey {
    expression: Expr,
    /// 可空列恒 NULLS LAST(升降序都是)。username 在看得见的行里恒非空,不写 NULLS:这样升序、降序是同一个索引的
    /// 正反两个方向。
    nullable: bool,
}

/// 排序主键表达式:字符串列加 `COLLATE "C"` 强制字节序,与内存 `str Ord` parity(否则 PG 按列
/// collation 可能大小写混排漂移);时间列无 collation。列名带表名:取整行那一层同时有「这一页的主键」和原表。
fn sort_key(target: Target, sort: IndexSort) -> SortKey {
    let table = target.table();
    let collated = |column: &str| Expr::cust(format!(r#""{table}"."{column}" COLLATE "C""#));
    let timestamp = |column: &str| Expr::cust(format!(r#""{table}"."{column}""#));
    match sort {
        IndexSort::CreatedAt => SortKey {
            expression: timestamp("created_at"),
            nullable: true,
        },
        IndexSort::Username => SortKey {
            expression: collated("username"),
            nullable: false,
        },
        IndexSort::DisplayName => SortKey {
            expression: collated("display_name"),
            nullable: true,
        },
        IndexSort::Email => SortKey {
            expression: collated("email"),
            nullable: true,
        },
        IndexSort::UpdatedAt => SortKey {
            expression: timestamp("account_updated_at"),
            nullable: true,
        },
        IndexSort::AddedAt => SortKey {
            expression: timestamp("added_at"),
            nullable: true,
        },
    }
}

/// 套上排序:排序主键(可空列 NULLS LAST)+ user_id 兜底。`from` = [`ScanFrom::End`] 时整个倒过来
/// (方向和 NULLS 的位置都反),正好是同一个索引倒着扫。
fn apply_order(
    query: &mut SelectStatement,
    target: Target,
    sort: IndexSort,
    order: SortOrder,
    from: ScanFrom,
) {
    let (order, nulls) = match (from, order) {
        (ScanFrom::Start, order) => (order, NullOrdering::Last),
        (ScanFrom::End, SortOrder::Asc) => (SortOrder::Desc, NullOrdering::First),
        (ScanFrom::End, SortOrder::Desc) => (SortOrder::Asc, NullOrdering::First),
    };
    let direction: Order = pg::order(order);
    let key = sort_key(target, sort);
    if key.nullable {
        query.order_by_expr_with_nulls(key.expression, direction.clone(), nulls);
    } else {
        query.order_by_expr(key.expression, direction.clone());
    }
    query.order_by_expr(
        Expr::cust(format!(r#""{}"."user_id""#, target.table())),
        direction,
    );
}

/// 按「列 + user_id」keyset 翻页的键对应的列(`IndexSort::is_timestamp_keyset`);其余键 → `None`(按 user_id keyset)。
/// `query` / `query_accounts` 已先挡掉查错表的键。
fn timestamp_column(sort: IndexSort) -> Option<AdminUserIndex> {
    match sort {
        IndexSort::UpdatedAt => Some(AdminUserIndex::AccountUpdatedAt),
        IndexSort::AddedAt => Some(AdminUserIndex::AddedAt),
        IndexSort::CreatedAt | IndexSort::Username | IndexSort::DisplayName | IndexSort::Email => {
            None
        }
    }
}

/// 动态列表的公共部分:查哪张表、取哪些列、过滤、排序。
struct ListQuery<'a> {
    target: Target,
    columns: &'a [AdminUserIndex],
    filter: &'a IndexQuery,
    sort: IndexSort,
    order: SortOrder,
    /// 一页怎么取([`account_gathering`] / [`member_gathering`])。
    gathering: PageGathering,
}

impl ListQuery<'_> {
    /// offset 翻页取一页:先只在索引里走,取这一页的主键(跳过的行不回表);再按主键取整行、重排一遍(只有一页,不费事)。
    ///
    /// 取整行写成 `= any(array(…))`、只带主键的条件,不用 join 或 `in (…)`:刚导入的组织还不在统计信息里,规划器以为它只有
    /// 一行,那两种写法会为每个主键把整个组织扫一遍。
    async fn fetch_window<R>(
        &self,
        connection: &mut PgConnection,
        window: OffsetWindow,
    ) -> Result<WindowRows<R>, AppError>
    where
        R: for<'r> FromRow<'r, PgRow> + Send + Unpin,
    {
        use sea_query_sqlx::SqlxBinder;

        if window.take == 0 {
            return Ok(WindowRows {
                rows: Vec::new(),
                total: None,
            });
        }
        let mut keys = base_select(self.target);
        keys.column(AdminUserIndex::UserId);
        if self.gathering == PageGathering::AllMatches {
            keys.expr_as(Expr::cust("count(*) over ()"), PageKeys::Matched);
        }
        apply_query_filters(&mut keys, self.target, self.filter, self.gathering);
        apply_order(&mut keys, self.target, self.sort, self.order, window.from);
        keys.limit(window.take).offset(window.skip);

        let mut page = Query::select();
        page.with_cte(
            CommonTableExpression::new()
                .query(keys)
                .table_name(PageKeys::Table)
                .materialized(true)
                .to_owned(),
        )
        .columns(self.columns.iter().copied())
        .from(self.target.table_iden())
        .and_where(Expr::cust(
            "user_id = any(array(select user_id from page_keys))",
        ));
        if let Target::Members(tenant) = self.target {
            page.and_where(Expr::col(AdminUserIndex::TenantId).eq(tenant.as_uuid()));
        }
        if self.gathering == PageGathering::AllMatches {
            page.expr_as(
                Expr::cust("(select matched from page_keys limit 1)"),
                PageKeys::Matched,
            );
        }
        apply_order(&mut page, self.target, self.sort, self.order, window.from);
        let (sql, values) = page.build_sqlx(PostgresQueryBuilder);
        let rows = sqlx::query_with(AssertSqlSafe(sql), values)
            .fetch_all(connection)
            .await
            .map_err(internal)?;
        let total: Option<i64> = match rows.first() {
            Some(row) if self.gathering == PageGathering::AllMatches => {
                Some(row.try_get("matched").map_err(internal)?)
            }
            Some(_) | None => None,
        };
        let rows: sqlx::Result<Vec<R>> = rows.iter().map(R::from_row).collect();
        Ok(WindowRows {
            rows: window.restore(rows.map_err(internal)?),
            total: total.map(i64::unsigned_abs),
        })
    }

    /// cursor 翻页取一段:`bound` 是「越过锚点」的条件,最多取 `limit` 行。
    async fn fetch_after<R>(
        &self,
        connection: &mut PgConnection,
        sort: Option<IndexSort>,
        bound: Option<Expr>,
        limit: u64,
    ) -> Result<Vec<R>, AppError>
    where
        R: for<'r> FromRow<'r, PgRow> + Send + Unpin,
    {
        use sea_query_sqlx::SqlxBinder;

        let mut query = base_select(self.target);
        query.columns(self.columns.iter().copied());
        if self.gathering == PageGathering::AllMatches {
            // 这里用不到总数;带上它是为了先找全(见 `PageGathering::AllMatches`)。
            query.expr_as(Expr::cust("count(*) over ()"), PageKeys::Matched);
        }
        apply_query_filters(&mut query, self.target, self.filter, self.gathering);
        if let Some(bound) = bound {
            query.and_where(bound);
        }
        match sort {
            Some(sort) => {
                apply_order(&mut query, self.target, sort, self.order, ScanFrom::Start);
            }
            None => {
                query.order_by(AdminUserIndex::UserId, pg::order(self.order));
            }
        }
        query.limit(limit);
        let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
        sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_all(connection)
            .await
            .map_err(internal)
    }

    /// 时间列 keyset 的一页,和 offset 的 `ORDER BY 列 <order> NULLS LAST, user_id <order>` 同序:先取非空的
    /// (`(列, user_id)` 整体越过锚点,索引直接定位),不够一页再接着取空值的(空值恒在最后,里面按 user_id 排)。
    /// 分成两条是因为写成一个 OR 条件时索引定位不了,翻到后面和 offset 一样慢;第二条只在翻到末尾时才发。
    async fn fetch_after_timestamp<R>(
        &self,
        connection: &mut PgConnection,
        column: AdminUserIndex,
        after: Option<TimestampAnchor>,
        limit: u64,
    ) -> Result<Vec<R>, AppError>
    where
        R: for<'r> FromRow<'r, PgRow> + Send + Unpin,
    {
        let mut rows: Vec<R> = Vec::new();
        let anchor_in_nulls = after.is_some_and(|anchor| anchor.value.is_none());
        if !anchor_in_nulls {
            let bound = match after {
                Some(TimestampAnchor {
                    value: Some(value),
                    id,
                }) => {
                    let position =
                        Expr::tuple([Expr::col(column), Expr::col(AdminUserIndex::UserId)]);
                    let anchor = Expr::tuple([Expr::val(value), Expr::val(id)]);
                    match self.order {
                        SortOrder::Asc => position.gt(anchor),
                        SortOrder::Desc => position.lt(anchor),
                    }
                }
                Some(TimestampAnchor { value: None, .. }) | None => Expr::col(column).is_not_null(),
            };
            rows = self
                .fetch_after(connection, Some(self.sort), Some(bound), limit)
                .await?;
        }
        let missing = limit.saturating_sub(rows.len() as u64);
        if missing > 0 {
            let nulls = Expr::col(column).is_null();
            let bound = match after {
                Some(TimestampAnchor { value: None, id }) => nulls.and(id_after(self.order, id)),
                Some(TimestampAnchor { value: Some(_), .. }) | None => nulls,
            };
            let tail: Vec<R> = self
                .fetch_after(connection, Some(self.sort), Some(bound), missing)
                .await?;
            rows.extend(tail);
        }
        Ok(rows)
    }
}

/// 时间列 keyset 的锚点:上一页最后一行的 (时间列的值, user_id)。
#[derive(Clone, Copy)]
struct TimestampAnchor {
    value: Option<OffsetDateTime>,
    id: Uuid,
}

/// user_id 按 `order` 方向越过 `id`。
fn id_after(order: SortOrder, id: Uuid) -> Expr {
    match order {
        SortOrder::Asc => Expr::col(AdminUserIndex::UserId).gt(id),
        SortOrder::Desc => Expr::col(AdminUserIndex::UserId).lt(id),
    }
}

/// 动态 filter + 排序 + 分页的执行(两张表共用;`connection` 由调用方给 —— 成员索引是租户事务,账号目录是池连接)。
/// offset:按 `sort` 排(NULLS LAST)+ user_id 兜底,带 total 时同口径的总数(没有过滤条件读计数表,一页没取满直接推出来,
/// 其余 COUNT);cursor:时间 keyset 键(`UpdatedAt` / `AddedAt`)按「列 + user_id」keyset(和 offset 同一个 ORDER BY),
/// 其余键恒按 user_id keyset,方向随 `order`(镜像 idm `PgUserRepo::list`;只有默认 created_at 排序时边界才放行 cursor),
/// 取 limit+1 判 has_more。`key` 取一行的 (user_id, 时间 keyset 列的值) 组下一页锚点。
async fn run_query<R>(
    connection: &mut PgConnection,
    list: ListQuery<'_>,
    page: &PageParams,
    key: fn(&R) -> (Uuid, Option<OffsetDateTime>),
) -> Result<IndexQueryResult<R>, AppError>
where
    R: for<'r> FromRow<'r, PgRow> + Send + Unpin,
{
    let ListQuery {
        target,
        filter,
        sort,
        order,
        ..
    } = list;
    match page {
        PageParams::Offset {
            page,
            size,
            with_total,
        } => {
            let offset = page.saturating_sub(1).saturating_mul(*size);
            if *with_total && counted_by_tally(target, filter) {
                let total = tallied_total(connection, target, filter).await?;
                let window = OffsetWindow::new_with_total(offset, *size, total);
                // 从末尾数的位置取决于总数:两条语句之间有人写入就会错位,必须看同一份快照。成员列表整个在快照事务里;
                // 账号目录平时不开事务(第一页不多花一次往返),要从末尾扫时才开一个,在里面重读总数。
                let (page, total): (WindowRows<R>, u64) = match (window.from, target) {
                    (ScanFrom::End, Target::Accounts) => {
                        let mut snapshot = connection
                            .begin_with(pg::BEGIN_READ_SNAPSHOT)
                            .await
                            .map_err(internal)?;
                        let total = tallied_total(&mut snapshot, target, filter).await?;
                        let window = OffsetWindow::new_with_total(offset, *size, total);
                        let page = list.fetch_window(&mut snapshot, window).await?;
                        (page, total)
                    }
                    (ScanFrom::End, Target::Members(_)) | (ScanFrom::Start, _) => {
                        let page = list.fetch_window(connection, window).await?;
                        (page, total)
                    }
                };
                return Ok(IndexQueryResult {
                    rows: page.rows,
                    total: Some(total),
                    next_after: None,
                });
            }
            let WindowRows { rows, total } = list
                .fetch_window(connection, OffsetWindow::new(offset, *size))
                .await?;
            let total = if *with_total {
                Some(
                    match total.or_else(|| total_from_page(offset, *size, rows.len())) {
                        Some(total) => total,
                        None => counted_total(connection, target, filter, list.gathering).await?,
                    },
                )
            } else {
                None
            };
            Ok(IndexQueryResult {
                rows,
                total,
                next_after: None,
            })
        }
        PageParams::Cursor { after, limit } => {
            let wanted = *limit + 1;
            let mut rows: Vec<R> = if let Some(column) = timestamp_column(sort) {
                let anchor = after
                    .as_ref()
                    .map(|anchor| {
                        Ok::<_, AppError>(TimestampAnchor {
                            value: anchor.timestamp()?,
                            id: anchor.id,
                        })
                    })
                    .transpose()?;
                list.fetch_after_timestamp(connection, column, anchor, wanted)
                    .await?
            } else {
                let bound = after.as_ref().map(|anchor| id_after(order, anchor.id));
                list.fetch_after(connection, None, bound, wanted).await?
            };
            let has_more = rows.len() as u64 > *limit;
            let next_after = if has_more {
                rows.truncate(*limit as usize);
                rows.last().map(|row| {
                    let (user_id, timestamp) = key(row);
                    sort.next_anchor(user_id, timestamp)
                })
            } else {
                None
            };
            Ok(IndexQueryResult {
                rows,
                total: None,
                next_after,
            })
        }
    }
}

const ACCOUNT_COLUMNS: &str = "user_id, username, email, email_verified, display_name, roles, created_at, \
     account_updated_at, deleted, idm_seq, profile_seq";
const MEMBER_COLUMNS: &str = "tenant_id, user_id, username, email, email_verified, display_name, \
     created_at, deleted, idm_seq, profile_seq, roles, status, added_at, removed, member_seq";

/// 成员行时间戳(各 SQL 共用)。
const NOW_UTC: &str = "(now() at time zone 'utc')";

// ── 账号目录(account_index):守卫 upsert,同多租户之前的 admin_user_index ──

/// `user.created`:idm 列一次填全(含 `deleted=false` 基线;账号更新时间 = 建号时刻)+ `idm_seq`。
const ACCOUNT_USER_CREATED_SQL: &str = "insert into account_index \
     (user_id, username, email, email_verified, roles, created_at, account_updated_at, deleted, idm_seq) \
     values ($1, $2, $3, $4, $5, $6, $6, false, $7) \
     on conflict (user_id) do update set \
       username = excluded.username, \
       email = excluded.email, \
       email_verified = excluded.email_verified, \
       roles = excluded.roles, \
       created_at = excluded.created_at, \
       account_updated_at = excluded.account_updated_at, \
       deleted = false, \
       idm_seq = excluded.idm_seq, \
       updated_at = (now() at time zone 'utc') \
     where account_index.idm_seq is null or account_index.idm_seq < excluded.idm_seq";

/// `user.updated`:只动 username/email/email_verified/account_updated_at + `idm_seq`
/// (**不碰** roles/created_at/deleted)。
const ACCOUNT_USER_UPDATED_SQL: &str = "insert into account_index \
     (user_id, username, email, email_verified, idm_seq, account_updated_at) \
     values ($1, $2, $3, $4, $5, $6) \
     on conflict (user_id) do update set \
       username = excluded.username, email = excluded.email, \
       email_verified = excluded.email_verified, idm_seq = excluded.idm_seq, \
       account_updated_at = excluded.account_updated_at, \
       updated_at = (now() at time zone 'utc') \
     where account_index.idm_seq is null or account_index.idm_seq < excluded.idm_seq";

/// `user.roles_set`(平台角色):只动 roles + `idm_seq`。
const ACCOUNT_ROLES_SET_SQL: &str = "insert into account_index (user_id, roles, idm_seq) \
     values ($1, $2, $3) \
     on conflict (user_id) do update set \
       roles = excluded.roles, idm_seq = excluded.idm_seq, \
       updated_at = (now() at time zone 'utc') \
     where account_index.idm_seq is null or account_index.idm_seq < excluded.idm_seq";

/// `user.deleted`:只动 `deleted=true` + `idm_seq`。
const ACCOUNT_USER_DELETED_SQL: &str = "insert into account_index (user_id, deleted, idm_seq) \
     values ($1, true, $2) \
     on conflict (user_id) do update set \
       deleted = true, idm_seq = excluded.idm_seq, \
       updated_at = (now() at time zone 'utc') \
     where account_index.idm_seq is null or account_index.idm_seq < excluded.idm_seq";

/// `profile.updated`:只动 display_name + `profile_seq`(独立水位,和 idm 列不相交)。
const ACCOUNT_PROFILE_UPDATED_SQL: &str = "insert into account_index (user_id, display_name, profile_seq) \
     values ($1, $2, $3) \
     on conflict (user_id) do update set \
       display_name = excluded.display_name, profile_seq = excluded.profile_seq, \
       updated_at = (now() at time zone 'utc') \
     where account_index.profile_seq is null or account_index.profile_seq < excluded.profile_seq";

/// 重建 bin 用:全列 upsert,**无 WHERE 守卫**——无条件覆写(快照重建语义,非事件回放)。
const ACCOUNT_REBUILD_SQL: &str = "insert into account_index \
     (user_id, username, email, email_verified, display_name, roles, created_at, deleted, \
      idm_seq, profile_seq, account_updated_at) \
     values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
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
       updated_at = (now() at time zone 'utc')";

// ── 账号事件同步到该用户的**全部**成员行(每行各自的水位守卫;只有已存在的行,不建新行)──

const MEMBERS_USER_CREATED_SQL: &str = "update admin_user_index set \
       username = $2, email = $3, email_verified = $4, created_at = $5, deleted = false, \
       idm_seq = $6, updated_at = (now() at time zone 'utc') \
     where user_id = $1 and (idm_seq is null or idm_seq < $6)";

const MEMBERS_USER_UPDATED_SQL: &str = "update admin_user_index set \
       username = $2, email = $3, email_verified = $4, \
       idm_seq = $5, updated_at = (now() at time zone 'utc') \
     where user_id = $1 and (idm_seq is null or idm_seq < $5)";

const MEMBERS_USER_DELETED_SQL: &str = "update admin_user_index set \
       deleted = true, idm_seq = $2, updated_at = (now() at time zone 'utc') \
     where user_id = $1 and (idm_seq is null or idm_seq < $2)";

const MEMBERS_PROFILE_UPDATED_SQL: &str = "update admin_user_index set \
       display_name = $2, profile_seq = $3, updated_at = (now() at time zone 'utc') \
     where user_id = $1 and (profile_seq is null or profile_seq < $3)";

// ── 成员事件:没有行就新建(账号列从账号目录抄),有行就按 member_seq 守卫只改本事件的列 ──
// `from (select 1) one left join account_index`:账号目录还没有这个账号时也照样插一行(账号列留空)。

/// 新成员行的账号列(从账号目录抄),拼在各成员 SQL 的 select 里。参数 $1 = tenant_id、$2 = user_id。
const MEMBER_INSERT_HEAD: &str = "insert into admin_user_index \
     (tenant_id, user_id, username, email, email_verified, display_name, created_at, deleted, \
      idm_seq, profile_seq, status, roles, added_at, removed, member_seq) \
     select $1, $2, a.username, a.email, coalesce(a.email_verified, false), a.display_name, \
      a.created_at, coalesce(a.deleted, false), a.idm_seq, a.profile_seq, ";
const MEMBER_INSERT_TAIL: &str = " from (select 1) one left join account_index a on a.user_id = $2 \
     on conflict (tenant_id, user_id) do update set ";
const MEMBER_GUARD: &str = " where admin_user_index.member_seq is null \
     or admin_user_index.member_seq < excluded.member_seq";

/// 拼一条成员事件 SQL:`values` = status, roles, added_at, removed, member_seq 五列的取值表达式;`set` = 冲突时
/// 只改的那几列(本事件拥有的列)。
fn member_sql(values: &str, set: &str) -> String {
    format!(
        "{MEMBER_INSERT_HEAD}{values}{MEMBER_INSERT_TAIL}{set}, \
         member_seq = excluded.member_seq, updated_at = {NOW_UTC}{MEMBER_GUARD}"
    )
}

/// 重建 bin 用:成员行全列 upsert,无守卫。
const MEMBER_REBUILD_SQL: &str = "insert into admin_user_index \
     (tenant_id, user_id, username, email, email_verified, display_name, created_at, deleted, \
      idm_seq, profile_seq, roles, status, removed, member_seq, added_at) \
     values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
     on conflict (tenant_id, user_id) do update set \
       username = excluded.username, email = excluded.email, \
       email_verified = excluded.email_verified, display_name = excluded.display_name, \
       created_at = excluded.created_at, deleted = excluded.deleted, \
       idm_seq = excluded.idm_seq, profile_seq = excluded.profile_seq, \
       roles = excluded.roles, status = excluded.status, removed = excluded.removed, \
       member_seq = excluded.member_seq, added_at = excluded.added_at, \
       updated_at = (now() at time zone 'utc')";

/// `tenant.deleted`:该租户全部成员行标记移出(水位落后的行)。
const TENANT_DELETED_SQL: &str = "update admin_user_index set \
       removed = true, member_seq = $2, updated_at = (now() at time zone 'utc') \
     where tenant_id = $1 and (member_seq is null or member_seq < $2)";

#[async_trait]
impl SearchIndexRepo for PgSearchIndexRepo {
    #[tracing::instrument(name = "pg.search_index.apply_user_created", skip_all)]
    async fn apply_user_created(
        &self,
        account: AccountCreated<'_>,
        sequence: i64,
    ) -> Result<(), AppError> {
        let AccountCreated {
            user_id,
            username,
            email,
            email_verified,
            roles,
            created_at,
        } = account;
        let mut transaction = self.begin_transaction().await?;
        sqlx::query(ACCOUNT_USER_CREATED_SQL)
            .bind(user_id)
            .bind(username)
            .bind(email)
            .bind(email_verified)
            .bind(roles)
            .bind(created_at)
            .bind(sequence)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        sqlx::query(MEMBERS_USER_CREATED_SQL)
            .bind(user_id)
            .bind(username)
            .bind(email)
            .bind(email_verified)
            .bind(created_at)
            .bind(sequence)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    #[tracing::instrument(name = "pg.search_index.apply_user_updated", skip_all)]
    async fn apply_user_updated(
        &self,
        account: AccountUpdated<'_>,
        sequence: i64,
    ) -> Result<(), AppError> {
        let AccountUpdated {
            user_id,
            username,
            email,
            email_verified,
            updated_at,
        } = account;
        let mut transaction = self.begin_transaction().await?;
        // 账号更新时间只在账号目录(成员行不存它),两条 SQL 的参数个数不同,分开绑。
        sqlx::query(ACCOUNT_USER_UPDATED_SQL)
            .bind(user_id)
            .bind(username)
            .bind(email)
            .bind(email_verified)
            .bind(sequence)
            .bind(updated_at)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        sqlx::query(MEMBERS_USER_UPDATED_SQL)
            .bind(user_id)
            .bind(username)
            .bind(email)
            .bind(email_verified)
            .bind(sequence)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    #[tracing::instrument(name = "pg.search_index.apply_roles_set", skip_all)]
    async fn apply_roles_set(
        &self,
        user_id: Uuid,
        roles: &[String],
        sequence: i64,
    ) -> Result<(), AppError> {
        // 平台角色只在账号目录;成员行的 roles 是租户角色,不动。
        sqlx::query(ACCOUNT_ROLES_SET_SQL)
            .bind(user_id)
            .bind(roles)
            .bind(sequence)
            .execute(&self.pool)
            .await
            .map_err(internal)?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.search_index.apply_user_deleted", skip_all)]
    async fn apply_user_deleted(&self, user_id: Uuid, sequence: i64) -> Result<(), AppError> {
        let mut transaction = self.begin_transaction().await?;
        for sql in [ACCOUNT_USER_DELETED_SQL, MEMBERS_USER_DELETED_SQL] {
            sqlx::query(sql)
                .bind(user_id)
                .bind(sequence)
                .execute(&mut *transaction)
                .await
                .map_err(internal)?;
        }
        transaction.commit().await.map_err(internal)
    }

    #[tracing::instrument(name = "pg.search_index.apply_profile_updated", skip_all)]
    async fn apply_profile_updated(
        &self,
        user_id: Uuid,
        display_name: Option<&str>,
        sequence: i64,
    ) -> Result<(), AppError> {
        let mut transaction = self.begin_transaction().await?;
        for sql in [ACCOUNT_PROFILE_UPDATED_SQL, MEMBERS_PROFILE_UPDATED_SQL] {
            sqlx::query(sql)
                .bind(user_id)
                .bind(display_name)
                .bind(sequence)
                .execute(&mut *transaction)
                .await
                .map_err(internal)?;
        }
        transaction.commit().await.map_err(internal)
    }

    #[tracing::instrument(name = "pg.search_index.apply_member_added", skip_all)]
    async fn apply_member_added(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        status: &str,
        roles: &[String],
        added_at: OffsetDateTime,
        sequence: i64,
    ) -> Result<(), AppError> {
        let sql = member_sql(
            "$3, $4, $5, false, $6",
            "status = excluded.status, roles = excluded.roles, added_at = excluded.added_at, \
             removed = false",
        );
        let mut transaction = self.tenant_transaction(tenant).await?;
        sqlx::query(AssertSqlSafe(sql))
            .bind(tenant.as_uuid())
            .bind(user_id)
            .bind(status)
            .bind(roles)
            .bind(added_at)
            .bind(sequence)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    #[tracing::instrument(name = "pg.search_index.apply_member_updated", skip_all)]
    async fn apply_member_updated(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        status: &str,
        sequence: i64,
    ) -> Result<(), AppError> {
        let sql = member_sql("$3, '{}', null, false, $4", "status = excluded.status");
        let mut transaction = self.tenant_transaction(tenant).await?;
        sqlx::query(AssertSqlSafe(sql))
            .bind(tenant.as_uuid())
            .bind(user_id)
            .bind(status)
            .bind(sequence)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    #[tracing::instrument(name = "pg.search_index.apply_member_roles_set", skip_all)]
    async fn apply_member_roles_set(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        roles: &[String],
        sequence: i64,
    ) -> Result<(), AppError> {
        let sql = member_sql("null, $3, null, false, $4", "roles = excluded.roles");
        let mut transaction = self.tenant_transaction(tenant).await?;
        sqlx::query(AssertSqlSafe(sql))
            .bind(tenant.as_uuid())
            .bind(user_id)
            .bind(roles)
            .bind(sequence)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    #[tracing::instrument(name = "pg.search_index.apply_member_removed", skip_all)]
    async fn apply_member_removed(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        sequence: i64,
    ) -> Result<(), AppError> {
        let sql = member_sql("null, '{}', null, true, $3", "removed = true");
        let mut transaction = self.tenant_transaction(tenant).await?;
        sqlx::query(AssertSqlSafe(sql))
            .bind(tenant.as_uuid())
            .bind(user_id)
            .bind(sequence)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    #[tracing::instrument(name = "pg.search_index.apply_tenant_deleted", skip_all)]
    async fn apply_tenant_deleted(&self, tenant: TenantId, sequence: i64) -> Result<(), AppError> {
        let mut transaction = self.tenant_transaction(tenant).await?;
        sqlx::query(TENANT_DELETED_SQL)
            .bind(tenant.as_uuid())
            .bind(sequence)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    // span 名沿用多租户之前的 `rebuild_upsert`(账号目录就是原表;历史按 span 名存,改名会断开)。
    #[tracing::instrument(name = "pg.search_index.rebuild_upsert", skip_all)]
    async fn rebuild_account(&self, row: AccountIndexRow) -> Result<(), AppError> {
        sqlx::query(ACCOUNT_REBUILD_SQL)
            .bind(row.user_id)
            .bind(row.username)
            .bind(row.email)
            .bind(row.email_verified)
            .bind(row.display_name)
            .bind(row.roles)
            .bind(row.created_at)
            .bind(row.deleted)
            .bind(row.idm_sequence)
            .bind(row.profile_sequence)
            .bind(row.account_updated_at)
            .execute(&self.pool)
            .await
            .map_err(internal)?;
        Ok(())
    }

    #[tracing::instrument(name = "pg.search_index.rebuild_member", skip_all)]
    async fn rebuild_member(&self, row: AdminUserIndexRow) -> Result<(), AppError> {
        let mut transaction = self.tenant_transaction(row.tenant_id).await?;
        sqlx::query(MEMBER_REBUILD_SQL)
            .bind(row.tenant_id.as_uuid())
            .bind(row.user_id)
            .bind(row.username)
            .bind(row.email)
            .bind(row.email_verified)
            .bind(row.display_name)
            .bind(row.created_at)
            .bind(row.deleted)
            .bind(row.idm_sequence)
            .bind(row.profile_sequence)
            .bind(row.roles)
            .bind(row.status)
            .bind(row.removed)
            .bind(row.member_sequence)
            .bind(row.added_at)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    // span 名沿用原来的 `get`(同上)。
    #[tracing::instrument(name = "pg.search_index.get", skip_all)]
    async fn get_account(&self, user_id: Uuid) -> Result<Option<AccountIndexRow>, AppError> {
        let sql = format!("select {ACCOUNT_COLUMNS} from account_index where user_id = $1");
        let record: Option<AccountRecord> = sqlx::query_as(AssertSqlSafe(sql))
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        Ok(record.map(AccountIndexRow::from))
    }

    #[tracing::instrument(name = "pg.search_index.get_member", skip_all)]
    async fn get_member(
        &self,
        tenant: TenantId,
        user_id: Uuid,
    ) -> Result<Option<AdminUserIndexRow>, AppError> {
        let sql = format!(
            "select {MEMBER_COLUMNS} from admin_user_index where tenant_id = $1 and user_id = $2"
        );
        let mut transaction = pg::tenant_read_transaction(&self.pool, tenant)
            .await
            .map_err(internal)?;
        let row: Option<MemberRecord> = sqlx::query_as(AssertSqlSafe(sql))
            .bind(tenant.as_uuid())
            .bind(user_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(internal)?;
        row.map(AdminUserIndexRow::try_from).transpose()
    }

    #[tracing::instrument(name = "pg.search_index.query", skip_all)]
    async fn query(
        &self,
        tenant: TenantId,
        filter: &IndexQuery,
        sort: IndexSort,
        order: SortOrder,
        page: &PageParams,
    ) -> Result<IndexQueryResult, AppError> {
        sort.ensure_member_sort()?;
        // 读在租户事务里(运行时账号受 RLS 约束,只看得见本租户);SQL 里也写了 tenant_id = $1。只读,用完丢掉。
        let mut transaction = pg::tenant_read_transaction(&self.pool, tenant)
            .await
            .map_err(internal)?;
        let target = Target::Members(tenant);
        let raw: IndexQueryResult<MemberRecord> = run_query(
            &mut transaction,
            ListQuery {
                target,
                columns: &QUERY_COLUMNS,
                filter,
                sort,
                order,
                gathering: member_gathering(target, filter, page),
            },
            page,
            |record: &MemberRecord| (record.user_id, record.added_at),
        )
        .await?;
        Ok(IndexQueryResult {
            rows: decode_members(raw.rows)?,
            total: raw.total,
            next_after: raw.next_after,
        })
    }

    #[tracing::instrument(name = "pg.search_index.query_accounts", skip_all)]
    async fn query_accounts(
        &self,
        filter: &IndexQuery,
        sort: IndexSort,
        order: SortOrder,
        page: &PageParams,
    ) -> Result<IndexQueryResult<AccountIndexRow>, AppError> {
        sort.ensure_account_sort()?;
        // 账号目录是全局表(不开 RLS),运行时池直接读。
        let mut connection = self.pool.acquire().await.map_err(internal)?;
        let gathering = account_gathering(&mut connection, filter).await?;
        let list = ListQuery {
            target: Target::Accounts,
            columns: &ACCOUNT_QUERY_COLUMNS,
            filter,
            sort,
            order,
            gathering,
        };
        let key = |record: &AccountRecord| (record.user_id, record.account_updated_at);
        let raw: IndexQueryResult<AccountRecord> = match gathering {
            PageGathering::AllMatches => {
                let mut transaction = connection
                    .begin_with(BEGIN_GATHERING)
                    .await
                    .map_err(internal)?;
                run_query(&mut transaction, list, page, key).await?
            }
            PageGathering::InOrder => run_query(&mut connection, list, page, key).await?,
        };
        Ok(IndexQueryResult {
            rows: raw.rows.into_iter().map(AccountIndexRow::from).collect(),
            total: raw.total,
            next_after: raw.next_after,
        })
    }
}
