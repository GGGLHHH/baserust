//! search 仓储端口的 **Postgres 适配器**。两张表:账号目录 `account_index`(全局)、租户成员索引
//! `admin_user_index`(主键 `(tenant_id, user_id)`,FORCE RLS)。
//!
//! - 每个 `apply_*` = 守卫 upsert(`ON CONFLICT ... WHERE`):冲突行只有落后于新 `seq` 才更新。一条和一批
//!   (`apply_batch`)用同一套多行 SQL,连同回填的都在 `pg_search_index_batch`。
//! - **写侧必须用 search 的 system 池**(BYPASSRLS,投影器 / rebuild):账号事件要改所有租户的行,一批事件也会跨租户,
//!   运行时账号受 RLS 约束改不到别的租户。读方法在只读的租户事务里跑(`infra::pg::tenant_read_transaction`,SQL 也写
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
use sqlx::{AssertSqlSafe, Connection, FromRow, PgConnection, PgPool, Postgres, QueryBuilder, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::pg_search_index_batch::{
    self as batch, MemberChange, MemberColumns, ProfileUpdated, RolesSet, Sequenced, Statement,
};
use crate::features::search::index_event::SequencedIndexEvent;
use crate::features::search::model::{
    AccountCreated, AccountIndexRow, AccountUpdated, AdminUserIndexRow, IndexQuery,
    IndexQueryResult, IndexSort,
};
use crate::features::search::search_index_repo::SearchIndexRepo;
use crate::infra::offset_window::{DEEP_OFFSET, OffsetWindow, ScanFrom, total_from_page};
use crate::infra::page_gathering::{
    BEGIN_GATHERING, FilteredList, Gathered, PageGathering, Sample, Wanted, contains_pattern,
    gather, has_grams, look_first, sample_query,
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

    async fn execute(&self, statement: Statement) -> Result<(), AppError> {
        batch::execute(&self.pool, statement).await
    }

    async fn change_member(
        &self,
        change: MemberChange,
        entry: Sequenced<MemberColumns<'_>>,
    ) -> Result<(), AppError> {
        self.execute(batch::member_changed(change, &[entry])).await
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

/// 把子串搜索套到 select 上。结果只由 ILIKE 决定;`by_grams` = 前面加一道二字组索引(迁移 0006)圈出候选行,只有账号目录有。
fn apply_term(query: &mut SelectStatement, columns: SearchedColumns, term: &str, by_grams: bool) {
    if by_grams && has_grams(term) {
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

/// 建号时间的范围。
fn apply_creation_time(query: &mut SelectStatement, filter: &IndexQuery) {
    if let Some(from) = filter.created_from {
        query.and_where(Expr::col(AdminUserIndex::CreatedAt).gte(from));
    }
    if let Some(to) = filter.created_to {
        query.and_where(Expr::col(AdminUserIndex::CreatedAt).lte(to));
    }
}

/// 动态 filter 套到 select 上。主查询与 `COUNT` 查询共用,保证 total 与 rows 同一过滤口径。
fn apply_query_filters(
    query: &mut SelectStatement,
    target: Target,
    filter: &IndexQuery,
    by_grams: bool,
) {
    if let Some(term) = search_term(filter.query.as_deref()) {
        apply_term(
            query,
            SearchedColumns::UsernameOrDisplayName,
            term,
            by_grams,
        );
    }
    // username:仅 username 的子串,与上面的 q(username OR display_name)是独立分支,AND 组合。
    if let Some(term) = search_term(filter.username.as_deref()) {
        apply_term(query, SearchedColumns::Username, term, by_grams);
    }
    if !filter.roles_any.is_empty() {
        query.and_where(Expr::col(AdminUserIndex::Roles).binary(
            PgBinOper::Overlap,
            Expr::val(roles_array(&filter.roles_any)),
        ));
    }
    apply_creation_time(query, filter);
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

/// 建号时间不限。
fn any_creation_time(filter: &IndexQuery) -> bool {
    filter.created_from.is_none() && filter.created_to.is_none()
}

/// 除了建号时间和「排除某些平台角色」,没有别的过滤条件。
fn any_name_or_role(filter: &IndexQuery) -> bool {
    search_term(filter.query.as_deref()).is_none()
        && search_term(filter.username.as_deref()).is_none()
        && filter.roles_any.is_empty()
}

/// 除了「排除某些平台角色」之外没有别的过滤条件 → 总数 = 计数表的数 - 被排除的人数,不用数整张表。
fn counted_by_tally(target: Target, filter: &IndexQuery) -> bool {
    let unfiltered = any_name_or_role(filter) && any_creation_time(filter);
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

/// 账号列表要不要挑取法(见 `infra::page_gathering`)。没有过滤条件、或者只限建号时间又按它排序的,排序索引里挨着的都是要的行,
/// 顺着取就行。
fn needs_gathering(filter: &IndexQuery, sort: IndexSort) -> bool {
    let limits_only_the_sort_key =
        any_creation_time(filter) || matches!(sort, IndexSort::CreatedAt);
    !(any_name_or_role(filter) && limits_only_the_sort_key)
}

/// 搜索词的条件,抽样用(口径同 [`apply_term`])。`only_grams` = 只要有二字组索引可用的那几个。
fn push_terms(query: &mut QueryBuilder<Postgres>, filter: &IndexQuery, only_grams: bool) {
    let wanted = |term: &&str| !only_grams || has_grams(term);
    if let Some(term) = search_term(filter.query.as_deref()).filter(wanted) {
        let pattern = contains_pattern(term);
        query
            .push(" and (username ilike ")
            .push_bind(pattern.clone())
            .push(" or display_name ilike ")
            .push_bind(pattern)
            .push(")");
    }
    if let Some(term) = search_term(filter.username.as_deref()).filter(wanted) {
        query
            .push(" and username ilike ")
            .push_bind(contains_pattern(term));
    }
}

/// 搜索词以外的条件,抽样用。没管「排除某些平台角色」:持有的只有少数人,不影响估计。
fn push_role_and_creation_time(query: &mut QueryBuilder<Postgres>, filter: &IndexQuery) {
    if !filter.roles_any.is_empty() {
        query
            .push(" and roles && ")
            .push_bind(filter.roles_any.clone());
    }
    if let Some(from) = filter.created_from {
        query.push(" and created_at >= ").push_bind(from);
    }
    if let Some(to) = filter.created_to {
        query.push(" and created_at <= ").push_bind(to);
    }
}

/// 带过滤条件的账号列表,取法由 [`gather`] 挑。
struct FilteredAccounts<'a> {
    connection: &'a mut PgConnection,
    list: ListQuery<'a>,
    page: &'a PageParams,
}

impl FilteredList for FilteredAccounts<'_> {
    type Row = AccountRecord;
    type Error = AppError;

    async fn sample(&mut self) -> Result<Sample, AppError> {
        let filter = self.list.filter;
        let has_term = search_term(filter.query.as_deref())
            .or(search_term(filter.username.as_deref()))
            .is_some();
        sample_query(
            "account_index",
            "account_index",
            |query| {
                if has_term {
                    push_terms(query, filter, true);
                } else {
                    // 角色、建号时间各有自己的索引。
                    push_role_and_creation_time(query, filter);
                }
            },
            |query| {
                query.push(" and username is not null and not deleted");
                push_terms(query, filter, false);
                push_role_and_creation_time(query, filter);
            },
        )
        .build_query_as()
        .fetch_one(&mut *self.connection)
        .await
        .map_err(internal)
    }

    async fn fetch(
        &mut self,
        gathering: PageGathering,
    ) -> Result<Gathered<AccountRecord>, AppError> {
        self.list
            .fetch_page(self.connection, self.page, gathering)
            .await
    }

    async fn count(&mut self, by_grams: bool) -> Result<u64, AppError> {
        counted_total(
            self.connection,
            self.list.target,
            self.list.filter,
            by_grams,
        )
        .await
    }
}

/// 成员列表的一页怎么取。带总数又有过滤条件时反正要把本组织过一遍才数得出来,就一遍做完;不带总数、或者 cursor 翻页时
/// 按顺序走、取够就停。
///
/// 用不上二字组索引:成员索引开了 RLS,`@>` 不是 leakproof,规划器不会拿它当索引条件;它的默认排序索引带着用户名和显示名
/// (迁移 0008),在索引里走一遍本组织就判完了。别借账号目录圈候选:两张表各有各的水位,投影乱序重投时同一个人的名字可能暂时
/// 对不上,会漏人。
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
    by_grams: bool,
) -> Result<u64, AppError> {
    use sea_query_sqlx::SqlxBinder;

    let mut count_query = base_select(target);
    apply_query_filters(&mut count_query, target, filter, by_grams);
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
    order_by_key(query, target, sort_key(target, sort), order, from);
}

/// 同 [`apply_order`],但让规划器认不出排序索引(见 [`PageGathering::FullScan`])。
fn apply_order_without_index(
    query: &mut SelectStatement,
    target: Target,
    sort: IndexSort,
    order: SortOrder,
) {
    let SortKey {
        expression,
        nullable,
    } = sort_key(target, sort);
    let expression = Func::coalesce([expression.clone(), expression]).into();
    let key = SortKey {
        expression,
        nullable,
    };
    order_by_key(query, target, key, order, ScanFrom::Start);
}

fn order_by_key(
    query: &mut SelectStatement,
    target: Target,
    key: SortKey,
    order: SortOrder,
    from: ScanFrom,
) {
    let (order, nulls) = match (from, order) {
        (ScanFrom::Start, order) => (order, NullOrdering::Last),
        (ScanFrom::End, SortOrder::Asc) => (SortOrder::Desc, NullOrdering::First),
        (ScanFrom::End, SortOrder::Desc) => (SortOrder::Asc, NullOrdering::First),
    };
    let direction: Order = pg::order(order);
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
#[derive(Clone, Copy)]
struct ListQuery<'a> {
    target: Target,
    columns: &'a [AdminUserIndex],
    filter: &'a IndexQuery,
    sort: IndexSort,
    order: SortOrder,
}

impl ListQuery<'_> {
    /// 从列表的 `from` 那头起,最前面的 `rows` 行([`PageGathering::InOrderWithin`])。名字还叫原表,外层的条件和排序照常写。
    /// `narrow` 接上能让排序索引直接定位的条件(不能是逐行判的:那样数到 `rows` 行之前可能已经走完整张表)。
    fn head(
        &self,
        rows: u64,
        narrow: impl FnOnce(&mut SelectStatement),
        order: impl FnOnce(&mut SelectStatement),
    ) -> SelectStatement {
        let mut head = base_select(self.target);
        head.columns(self.columns.iter().copied());
        narrow(&mut head);
        order(&mut head);
        head.limit(rows);
        Query::select()
            .from_subquery(head, self.target.table_iden())
            .take()
    }

    /// 要不要加二字组条件:只有账号目录有这个索引(成员索引为什么没有,见 [`member_gathering`])。
    fn uses_grams(&self, gathering: PageGathering) -> bool {
        matches!(self.target, Target::Accounts) && gathering == PageGathering::AllMatches
    }

    /// offset 翻页取一页。跳过的行不多时一条语句直接取;翻得深、或者要先找全再排的,分两步([`Self::rows_by_key`])。
    async fn fetch_window<R>(
        &self,
        connection: &mut PgConnection,
        window: OffsetWindow,
        gathering: PageGathering,
    ) -> Result<Gathered<R>, AppError>
    where
        R: for<'r> FromRow<'r, PgRow> + Send + Unpin,
    {
        use sea_query_sqlx::SqlxBinder;

        if window.take == 0 {
            return Ok(Gathered {
                rows: Vec::new(),
                total: None,
            });
        }
        let in_list_order = |query: &mut SelectStatement| {
            apply_order(query, self.target, self.sort, self.order, window.from);
        };
        let mut page = match gathering {
            PageGathering::InOrderWithin(rows) => self.head(
                rows,
                |head| {
                    if matches!(self.sort, IndexSort::CreatedAt) {
                        apply_creation_time(head, self.filter);
                    }
                },
                in_list_order,
            ),
            PageGathering::InOrder | PageGathering::AllMatches | PageGathering::FullScan => {
                base_select(self.target)
            }
        };
        let by_grams = self.uses_grams(gathering);
        apply_query_filters(&mut page, self.target, self.filter, by_grams);
        if gathering == PageGathering::FullScan {
            apply_order_without_index(&mut page, self.target, self.sort, self.order);
        } else {
            in_list_order(&mut page);
        }
        page.limit(window.take).offset(window.skip);
        let is_deep = gathering == PageGathering::InOrder && window.skip >= DEEP_OFFSET;
        if gathering.counts() || is_deep {
            page = self.rows_by_key(page, window.from, gathering.counts());
        } else {
            page.columns(self.columns.iter().copied());
        }
        let (sql, values) = page.build_sqlx(PostgresQueryBuilder);
        let rows = sqlx::query_with(AssertSqlSafe(sql), values)
            .fetch_all(connection)
            .await
            .map_err(internal)?;
        let total: Option<i64> = match rows.first() {
            Some(row) if gathering.counts() => Some(row.try_get("matched").map_err(internal)?),
            Some(_) | None => None,
        };
        let rows: sqlx::Result<Vec<R>> = rows.iter().map(R::from_row).collect();
        Ok(Gathered {
            rows: window.restore(rows.map_err(internal)?),
            total: total.map(i64::unsigned_abs),
        })
    }

    /// 先只在索引里走,取这一页的主键(跳过的行不回表);再按主键取整行、重排一遍(只有一页,不费事)。
    /// `with_matched` = 主键那一层带上 `count(*) over ()`(见 [`PageGathering::AllMatches`])。
    ///
    /// 取整行写成 `= any(array(…))`、只带主键的条件,不用 join 或 `in (…)`:刚导入的组织还不在统计信息里,规划器以为它只有
    /// 一行,那两种写法会为每个主键把整个组织扫一遍。
    fn rows_by_key(
        &self,
        mut keys: SelectStatement,
        from: ScanFrom,
        with_matched: bool,
    ) -> SelectStatement {
        keys.column(AdminUserIndex::UserId);
        if with_matched {
            keys.expr_as(Expr::cust("count(*) over ()"), PageKeys::Matched);
        }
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
        if with_matched {
            page.expr_as(
                Expr::cust("(select matched from page_keys limit 1)"),
                PageKeys::Matched,
            );
        }
        apply_order(&mut page, self.target, self.sort, self.order, from);
        page
    }

    /// cursor 翻页取一段:`bound` 是「越过锚点」的条件,最多取 `limit` 行。`sort` 为空 = 按 user_id 排。
    async fn fetch_after<R>(
        &self,
        connection: &mut PgConnection,
        sort: Option<IndexSort>,
        bound: Option<Expr>,
        limit: u64,
        gathering: PageGathering,
    ) -> Result<Vec<R>, AppError>
    where
        R: for<'r> FromRow<'r, PgRow> + Send + Unpin,
    {
        use sea_query_sqlx::SqlxBinder;

        let past_the_anchor = |query: &mut SelectStatement| {
            if let Some(bound) = bound {
                query.and_where(bound);
            }
        };
        let in_list_order = |query: &mut SelectStatement| match sort {
            Some(sort) => apply_order(query, self.target, sort, self.order, ScanFrom::Start),
            None => {
                query.order_by(AdminUserIndex::UserId, pg::order(self.order));
            }
        };
        let without_index = |query: &mut SelectStatement| match sort {
            Some(sort) => apply_order_without_index(query, self.target, sort, self.order),
            None => {
                let id = Expr::col(AdminUserIndex::UserId);
                query.order_by_expr(
                    Func::coalesce([id.clone(), id]).into(),
                    pg::order(self.order),
                );
            }
        };
        let mut query = match gathering {
            PageGathering::InOrderWithin(rows) => self.head(rows, past_the_anchor, in_list_order),
            PageGathering::InOrder | PageGathering::AllMatches | PageGathering::FullScan => {
                let mut query = base_select(self.target);
                past_the_anchor(&mut query);
                query
            }
        };
        query.columns(self.columns.iter().copied());
        if gathering.counts() {
            // 这里用不到总数;带上它是为了先找全(见 `PageGathering::AllMatches`)。
            query.expr_as(Expr::cust("count(*) over ()"), PageKeys::Matched);
        }
        let by_grams = self.uses_grams(gathering);
        apply_query_filters(&mut query, self.target, self.filter, by_grams);
        if gathering == PageGathering::FullScan {
            without_index(&mut query);
        } else {
            in_list_order(&mut query);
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
        gathering: PageGathering,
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
                .fetch_after(connection, Some(self.sort), Some(bound), limit, gathering)
                .await?;
        }
        // 只看了前面若干行就没凑满时,非空的不一定取完了:不能接着取空值的,那会跳过后面的行。
        let non_nulls_ended =
            anchor_in_nulls || !matches!(gathering, PageGathering::InOrderWithin(_));
        let missing = limit.saturating_sub(rows.len() as u64);
        if missing > 0 && non_nulls_ended {
            let nulls = Expr::col(column).is_null();
            let bound = match after {
                Some(TimestampAnchor { value: None, id }) => nulls.and(id_after(self.order, id)),
                Some(TimestampAnchor { value: Some(_), .. }) | None => nulls,
            };
            let tail: Vec<R> = self
                .fetch_after(connection, Some(self.sort), Some(bound), missing, gathering)
                .await?;
            rows.extend(tail);
        }
        Ok(rows)
    }

    /// 取一页。cursor 翻页多取一行,用来判断后面还有没有([`into_page`])。
    async fn fetch_page<R>(
        &self,
        connection: &mut PgConnection,
        page: &PageParams,
        gathering: PageGathering,
    ) -> Result<Gathered<R>, AppError>
    where
        R: for<'r> FromRow<'r, PgRow> + Send + Unpin,
    {
        let wanted = wanted_rows(page);
        let PageParams::Cursor { after, .. } = page else {
            let window = OffsetWindow::new(wanted.skip, wanted.take);
            return self.fetch_window(connection, window, gathering).await;
        };
        let rows = if let Some(column) = timestamp_column(self.sort) {
            let anchor = after
                .as_ref()
                .map(|anchor| {
                    Ok::<_, AppError>(TimestampAnchor {
                        value: anchor.timestamp()?,
                        id: anchor.id,
                    })
                })
                .transpose()?;
            self.fetch_after_timestamp(connection, column, anchor, wanted.take, gathering)
                .await?
        } else {
            let bound = after.as_ref().map(|anchor| id_after(self.order, anchor.id));
            self.fetch_after(connection, None, bound, wanted.take, gathering)
                .await?
        };
        Ok(Gathered { rows, total: None })
    }
}

/// 这一页要跳过几行、取几行(cursor 翻页多取一行)。
fn wanted_rows(page: &PageParams) -> Wanted {
    match page {
        PageParams::Offset {
            page,
            size,
            with_total,
        } => Wanted {
            skip: page.saturating_sub(1).saturating_mul(*size),
            take: *size,
            with_total: *with_total,
        },
        PageParams::Cursor { limit, .. } => Wanted {
            skip: 0,
            take: *limit + 1,
            with_total: false,
        },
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
    gathering: PageGathering,
    key: fn(&R) -> (Uuid, Option<OffsetDateTime>),
) -> Result<IndexQueryResult<R>, AppError>
where
    R: for<'r> FromRow<'r, PgRow> + Send + Unpin,
{
    let ListQuery { target, filter, .. } = list;
    let wanted = wanted_rows(page);
    if wanted.with_total && counted_by_tally(target, filter) {
        let total = tallied_total(connection, target, filter).await?;
        let window = OffsetWindow::new_with_total(wanted.skip, wanted.take, total);
        // 从末尾数的位置取决于总数:两条语句之间有人写入就会错位,必须看同一份快照。成员列表整个在快照事务里;
        // 账号目录平时不开事务(第一页不多花一次往返),要从末尾扫时才开一个,在里面重读总数。
        let (gathered, total): (Gathered<R>, u64) = match (window.from, target) {
            (ScanFrom::End, Target::Accounts) => {
                let mut snapshot = connection
                    .begin_with(pg::BEGIN_READ_SNAPSHOT)
                    .await
                    .map_err(internal)?;
                let total = tallied_total(&mut snapshot, target, filter).await?;
                let window = OffsetWindow::new_with_total(wanted.skip, wanted.take, total);
                let gathered = list.fetch_window(&mut snapshot, window, gathering).await?;
                (gathered, total)
            }
            (ScanFrom::End, Target::Members(_)) | (ScanFrom::Start, _) => {
                let gathered = list.fetch_window(connection, window, gathering).await?;
                (gathered, total)
            }
        };
        return Ok(IndexQueryResult {
            rows: gathered.rows,
            total: Some(total),
            next_after: None,
        });
    }
    let mut gathered = list.fetch_page(connection, page, gathering).await?;
    if wanted.with_total && gathered.total.is_none() {
        gathered.total = Some(
            match total_from_page(wanted.skip, wanted.take, gathered.rows.len()) {
                Some(total) => total,
                None => counted_total(connection, target, filter, false).await?,
            },
        );
    }
    Ok(into_page(list.sort, page, gathered, key))
}

/// 取回来的行组成一页。cursor 翻页多取的那一行去掉,它只说明后面还有。
fn into_page<R>(
    sort: IndexSort,
    page: &PageParams,
    gathered: Gathered<R>,
    key: fn(&R) -> (Uuid, Option<OffsetDateTime>),
) -> IndexQueryResult<R> {
    let Gathered { mut rows, total } = gathered;
    let next_after = match page {
        PageParams::Cursor { limit, .. } if rows.len() as u64 > *limit => {
            rows.truncate(*limit as usize);
            rows.last().map(|row| {
                let (user_id, timestamp) = key(row);
                sort.next_anchor(user_id, timestamp)
            })
        }
        PageParams::Cursor { .. } | PageParams::Offset { .. } => None,
    };
    IndexQueryResult {
        rows,
        total,
        next_after,
    }
}

const ACCOUNT_COLUMNS: &str = "user_id, username, email, email_verified, display_name, roles, created_at, \
     account_updated_at, deleted, idm_seq, profile_seq";
const MEMBER_COLUMNS: &str = "tenant_id, user_id, username, email, email_verified, display_name, \
     created_at, deleted, idm_seq, profile_seq, roles, status, added_at, removed, member_seq";

#[async_trait]
impl SearchIndexRepo for PgSearchIndexRepo {
    #[tracing::instrument(name = "pg.search_index.apply_user_created", skip_all)]
    async fn apply_user_created(
        &self,
        account: AccountCreated<'_>,
        sequence: i64,
    ) -> Result<(), AppError> {
        self.execute(batch::user_created(&[Sequenced {
            sequence,
            value: account,
        }]))
        .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_user_updated", skip_all)]
    async fn apply_user_updated(
        &self,
        account: AccountUpdated<'_>,
        sequence: i64,
    ) -> Result<(), AppError> {
        self.execute(batch::user_updated(&[Sequenced {
            sequence,
            value: account,
        }]))
        .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_roles_set", skip_all)]
    async fn apply_roles_set(
        &self,
        user_id: Uuid,
        roles: &[String],
        sequence: i64,
    ) -> Result<(), AppError> {
        let value = RolesSet { user_id, roles };
        self.execute(batch::roles_set(&[Sequenced { sequence, value }]))
            .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_user_deleted", skip_all)]
    async fn apply_user_deleted(&self, user_id: Uuid, sequence: i64) -> Result<(), AppError> {
        self.execute(batch::user_deleted(&[Sequenced {
            sequence,
            value: user_id,
        }]))
        .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_profile_updated", skip_all)]
    async fn apply_profile_updated(
        &self,
        user_id: Uuid,
        display_name: Option<&str>,
        sequence: i64,
    ) -> Result<(), AppError> {
        let value = ProfileUpdated {
            user_id,
            display_name,
        };
        self.execute(batch::profile_updated(&[Sequenced { sequence, value }]))
            .await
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
        let value = MemberColumns {
            status: Some(status),
            roles,
            added_at: Some(added_at),
            ..MemberColumns::new(tenant, user_id)
        };
        self.change_member(MemberChange::Added, Sequenced { sequence, value })
            .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_member_updated", skip_all)]
    async fn apply_member_updated(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        status: &str,
        sequence: i64,
    ) -> Result<(), AppError> {
        let value = MemberColumns {
            status: Some(status),
            ..MemberColumns::new(tenant, user_id)
        };
        self.change_member(MemberChange::Updated, Sequenced { sequence, value })
            .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_member_roles_set", skip_all)]
    async fn apply_member_roles_set(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        roles: &[String],
        sequence: i64,
    ) -> Result<(), AppError> {
        let value = MemberColumns {
            roles,
            ..MemberColumns::new(tenant, user_id)
        };
        self.change_member(MemberChange::RolesSet, Sequenced { sequence, value })
            .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_member_removed", skip_all)]
    async fn apply_member_removed(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        sequence: i64,
    ) -> Result<(), AppError> {
        let value = MemberColumns {
            removed: true,
            ..MemberColumns::new(tenant, user_id)
        };
        self.change_member(MemberChange::Removed, Sequenced { sequence, value })
            .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_tenant_deleted", skip_all)]
    async fn apply_tenant_deleted(&self, tenant: TenantId, sequence: i64) -> Result<(), AppError> {
        self.execute(batch::tenant_deleted(&[Sequenced {
            sequence,
            value: tenant,
        }]))
        .await
    }

    #[tracing::instrument(name = "pg.search_index.apply_batch", skip_all)]
    async fn apply_batch(&self, events: &[SequencedIndexEvent]) -> Result<(), AppError> {
        batch::apply(&self.pool, events).await
    }

    // span 名沿用多租户之前的 `rebuild_upsert`(账号目录就是原表;历史按 span 名存,改名会断开)。
    #[tracing::instrument(name = "pg.search_index.rebuild_upsert", skip_all)]
    async fn rebuild_accounts(&self, rows: &[AccountIndexRow]) -> Result<(), AppError> {
        batch::rebuild_accounts(&self.pool, rows).await
    }

    #[tracing::instrument(name = "pg.search_index.rebuild_member", skip_all)]
    async fn rebuild_members(&self, rows: &[AdminUserIndexRow]) -> Result<(), AppError> {
        batch::rebuild_members(&self.pool, rows).await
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
            },
            page,
            member_gathering(target, filter, page),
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
        let list = ListQuery {
            target: Target::Accounts,
            columns: &ACCOUNT_QUERY_COLUMNS,
            filter,
            sort,
            order,
        };
        let key = |record: &AccountRecord| (record.user_id, record.account_updated_at);
        let raw: IndexQueryResult<AccountRecord> = if needs_gathering(filter, sort) {
            let wanted = wanted_rows(page);
            let mut accounts = FilteredAccounts {
                connection: &mut connection,
                list,
                page,
            };
            let gathered = if let Some(first_page) = look_first(&mut accounts, wanted).await? {
                first_page
            } else {
                let mut transaction = connection
                    .begin_with(BEGIN_GATHERING)
                    .await
                    .map_err(internal)?;
                let mut accounts = FilteredAccounts {
                    connection: &mut transaction,
                    list,
                    page,
                };
                gather(&mut accounts, wanted).await?
            };
            into_page(sort, page, gathered, key)
        } else {
            run_query(&mut connection, list, page, PageGathering::InOrder, key).await?
        };
        Ok(IndexQueryResult {
            rows: raw.rows.into_iter().map(AccountIndexRow::from).collect(),
            total: raw.total,
            next_after: raw.next_after,
        })
    }
}
