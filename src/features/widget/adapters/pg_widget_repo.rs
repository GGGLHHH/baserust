//! widget 仓储端口的 **Postgres 适配器** —— sea-query 构建 + sqlx 执行。设了 APP_DB_HOST 才注入(app role 连接)。
//!
//! 数据库的形状只活在这个文件:表/列标识符、`WidgetRow`(`FromRow`)、排序字段到列的映射、
//! 约束违例到领域错误的翻译。出这个文件的一律是领域模型 `Widget`。
//!
//! **租户(spec §4.4)**:每个方法都在自己的事务里跑 —— `infra::pg::tenant_transaction`(读方法用
//! `tenant_read_transaction`)开事务并设事务级 `app.tenant_id`(RLS 策略读它,第二道防线),业务 SQL 再**同时**写
//! `tenant_id = $1`(第一道,走 `(tenant_id, …)` 索引)。连的是运行时账号(非 owner、NOBYPASSRLS),漏写条件也串不了租户。

use async_trait::async_trait;
use sea_query::extension::postgres::PgFunc;
use sea_query::{
    Condition, Expr, ExprTrait, Func, Iden, Order, PostgresQueryBuilder, Query, SelectStatement,
};
use sea_query_sqlx::SqlxBinder;
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::features::widget::model::{Widget, WidgetSortField};
use crate::features::widget::ports::WidgetRepo;
use crate::infra::offset_window::{OffsetWindow, ScanFrom, total_from_page};
use crate::infra::pg::{self, ReadTransaction};
use crate::kernel::app_error::AppError;
use crate::kernel::pagination::{CursorAnchor, OffsetPosition, Page, PageParams};
use crate::kernel::sort_order::SortOrder;
use crate::kernel::tenant_id::TenantId;

/// sea-query 表/列标识符。`#[derive(Iden)]` 按 snake_case 渲染:`Widgets::Table` -> "widgets" 等。
#[derive(Iden)]
enum Widgets {
    Table,
    TenantId,
    Id,
    Name,
    CreatedBy,
    CreatedAt,
    UpdatedBy,
    UpdatedAt,
    DeletedAt,
}

/// 读列(**不含 deleted_at**:领域模型不含它)。列名按 name 映射到 [`WidgetRow`] 的 FromRow 字段。
const COLUMNS: [Widgets; 6] = [
    Widgets::Id,
    Widgets::Name,
    Widgets::CreatedBy,
    Widgets::CreatedAt,
    Widgets::UpdatedBy,
    Widgets::UpdatedAt,
];

/// 子表 `widget_tags` 的 sea-query 标识符(父子双表事务样板用)。
#[derive(Iden)]
enum WidgetTags {
    Table,
    TenantId,
    Id,
    WidgetId,
    Label,
}

/// 一行 `widgets`(读列)。只在本适配器内存在,出门即转成领域模型 [`Widget`]。
#[derive(FromRow)]
struct WidgetRow {
    id: Uuid,
    name: String,
    created_by: Option<String>,
    created_at: OffsetDateTime,
    updated_by: Option<String>,
    updated_at: OffsetDateTime,
}

impl From<WidgetRow> for Widget {
    fn from(row: WidgetRow) -> Self {
        Widget {
            id: row.id,
            name: row.name,
            created_by: row.created_by,
            created_at: row.created_at,
            updated_by: row.updated_by,
            updated_at: row.updated_at,
        }
    }
}

/// 可排序字段 → 列标识符(白名单在领域,列名在这)。
fn column(sort: WidgetSortField) -> Widgets {
    match sort {
        WidgetSortField::CreatedAt => Widgets::CreatedAt,
        WidgetSortField::Name => Widgets::Name,
    }
}

/// 排序主键表达式:字符串列(`name`)加 `COLLATE "C"` 强制字节序,与内存 `str::cmp` parity —— 否则 PG
/// 按列默认 collation(官方镜像多为 en_US.utf8 之类 locale)会大小写/locale 混排,与内存分叉
/// (镜像 search::sort_expr 已确立的口径)。`created_at` 是时间戳,无 collation,直接列。
fn sort_expr(sort: WidgetSortField) -> Expr {
    match sort {
        WidgetSortField::Name => Expr::cust(r#""widgets"."name" COLLATE "C""#),
        WidgetSortField::CreatedAt => Expr::col(column(sort)),
    }
}

/// `ORDER BY <sort_by> <order>, id <order>`。列表的每条查询都用它:和索引(`migrations/app/0010`)同形状,
/// id 兜底让顺序唯一 —— 从哪头扫、分几步取,结果才都一样。
fn order_by(query: &mut SelectStatement, sort_by: WidgetSortField, order: SortOrder) {
    query
        .order_by_expr(sort_expr(sort_by), pg::order(order))
        .order_by(Widgets::Id, pg::order(order));
}

/// 「看得见的行」:本租户 + 没软删 + (`owner = Some(id)` 时)是 TA 创建的。列表、计数、取、改、删都从这里开始,口径才一致。
/// `deleted_at IS NULL` 是字面量、不是绑定参数,规划器才认得出那些 `where deleted_at is null` 的部分索引能用。
fn visible(tenant: TenantId, owner: Option<&str>) -> Condition {
    Condition::all()
        .add(Expr::col(Widgets::TenantId).eq(tenant.as_uuid()))
        .add(Expr::col(Widgets::DeletedAt).is_null())
        .add_option(owner.map(|created_by| Expr::col(Widgets::CreatedBy).eq(created_by)))
}

/// 方向敏感的 keyset 比较(`expression` 按 `order` 排在 `value` 之后):asc 取 `>`、desc 取 `<`。
/// **严格**不等 —— 排除锚点行自身。两边也可以是等长的行值(`Expr::tuple`),按字典序比。
fn strictly_after(expression: Expr, order: SortOrder, value: Expr) -> Expr {
    match order {
        SortOrder::Asc => expression.gt(value),
        SortOrder::Desc => expression.lt(value),
    }
}

/// 翻到多深算深:要跳过这么多行时,先在索引里翻到位置再取整行、先问总数看从哪头扫近,才划算(见
/// [`PgWidgetRepo::list_offset`] / [`PgWidgetRepo::fetch_window`])。更浅的页一条语句就取完,绕一下反而慢。
const DEEP_OFFSET: u64 = 1_000;

/// offset 分页的请求(`PageParams::Offset` 的字段)。
struct OffsetRequest {
    page: u64,
    size: u64,
    with_total: bool,
}

/// cursor 分页的请求(`PageParams::Cursor` 的字段)。
struct CursorRequest {
    after: Option<Uuid>,
    limit: u64,
}

/// `(key, id)` 字典序 keyset 谓词:行值比较 `(key, id) > (a.key, a.id)`(desc 取 `<`)。
/// 写成行值而不是展开成 `key > a.key OR (key = a.key AND id > a.id)`:两者等价,但 PG 只拿行值当索引的起点,直接定位到
/// 锚点;OR 只能从头顺着索引逐行过滤,翻到哪就读到哪,和 OFFSET 一样慢。
///
/// **比较必须复用 `sort_expr`** —— 与 ORDER BY 同一个 collation。两者分叉不会报错,会**漏行**。
fn keyset_after(key: WidgetSortField, order: SortOrder, anchor: &Widget) -> Expr {
    let anchor_key = match key {
        WidgetSortField::Name => Expr::val(anchor.name.clone()),
        WidgetSortField::CreatedAt => Expr::val(anchor.created_at),
    };
    strictly_after(
        Expr::tuple([sort_expr(key), Expr::col(Widgets::Id)]),
        order,
        Expr::tuple([anchor_key, Expr::val(anchor.id)]),
    )
}

/// widget 仓储的 Postgres 实现(运行时账号的连接池;每个方法一个租户事务)。
pub struct PgWidgetRepo {
    pool: PgPool,
}

/// sqlx 错误 → `Internal`(500,原始细节只进日志)。
fn internal(error: sqlx::Error) -> AppError {
    AppError::Internal(error.into())
}

impl PgWidgetRepo {
    /// 用 app schema 的运行时连接池(非 owner、受 RLS 约束)构造。
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 写方法的租户事务(`set_config('app.tenant_id', …, true)`),写完要 commit。
    async fn begin(&self, tenant: TenantId) -> Result<Transaction<'static, Postgres>, AppError> {
        pg::tenant_transaction(&self.pool, tenant)
            .await
            .map_err(internal)
    }

    /// 读方法的租户事务:只读、几条语句看同一份快照,查完丢掉就行(为什么不 commit 见 `infra::pg`)。
    async fn begin_read(&self, tenant: TenantId) -> Result<ReadTransaction, AppError> {
        pg::tenant_read_transaction(&self.pool, tenant)
            .await
            .map_err(internal)
    }

    /// 所有读的唯一起手式:固定 FROM + [`visible`](租户、软删除、ownership 收口,防各方法漏写过滤)。
    /// 返回 owned SelectStatement,调用方 `let mut query = Self::base_select(tenant, owner); query.columns(...)...`。
    fn base_select(tenant: TenantId, owner: Option<&str>) -> SelectStatement {
        let mut query = Query::select();
        query
            .from(Widgets::Table)
            .cond_where(visible(tenant, owner));
        query
    }

    /// 按子查询给出的 id 取行。`ids` 是从 [`Self::base_select`] 来的,看不看得见由它管。
    ///
    /// 规划器把行数估错时(刚导入的组织、换成通用计划的语句,常被估成 1 行),这条语句的两处写法决定了是读一页还是读几百万行:
    /// - **`id = any(array(子查询))`,不写 `id in (子查询)`**:数组先算好,子查询只跑一次。`in` 是半连接(`= any(子查询)` 也是),
    ///   会被排成外层每取一行就把子查询重跑一遍。
    /// - **这一层只有租户和 id 两个条件**:同一条语句看的是同一份快照,软删和归属里层已经筛过。再写一遍,`where deleted_at is null`
    ///   的部分索引就用得上了,会被排成把那里面整个组织(或这个人)的条目读一遍、逐条对 id。
    fn select_by_ids(tenant: TenantId, ids: SelectStatement) -> SelectStatement {
        let ids = Func::cust("ARRAY").arg(ids);
        let mut query = Query::select();
        query
            .from(Widgets::Table)
            .and_where(Expr::col(Widgets::TenantId).eq(tenant.as_uuid()))
            .and_where(Expr::col(Widgets::Id).eq(PgFunc::any(ids)));
        query
    }

    /// 看得见几行(列表的 total 与 `count` 共用),跑在调用方的租户事务上。
    async fn count_visible(
        connection: &mut PgConnection,
        tenant: TenantId,
        owner: Option<&str>,
    ) -> Result<u64, AppError> {
        // 整个租户的:读触发器维护的计数表,和行数无关。
        if owner.is_none() {
            return pg::visible_row_count(connection, tenant, "widgets")
                .await
                .map_err(internal);
        }
        // 只数一个人的:COUNT(id) 只走 (tenant_id, created_by, …) 索引,随 TA 的行数(id 非空 PK,等价 COUNT(*))。
        let mut query = Self::base_select(tenant, owner);
        query.expr(Func::count(Expr::col(Widgets::Id)));
        let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
        let count: i64 = sqlx::query_scalar_with(AssertSqlSafe(sql), values)
            .fetch_one(connection)
            .await
            .map_err(internal)?;
        Ok(count as u64)
    }

    /// 取 cursor 锚点行,只为读它的排序键值。**不走 `base_select`** —— 不过滤软删:
    /// 翻页途中锚点行被软删,后续页仍要翻得下去(软删行还在表里)。**仍按租户过滤**。
    /// 查不到 = cursor 不是本租户本表发出的 → 400,与 `decode_cursor` 解码失败同口径。
    async fn anchor(
        connection: &mut PgConnection,
        tenant: TenantId,
        id: Uuid,
    ) -> Result<Widget, AppError> {
        let mut query = Query::select();
        query
            .columns(COLUMNS)
            .from(Widgets::Table)
            .and_where(Expr::col(Widgets::TenantId).eq(tenant.as_uuid()))
            .and_where(Expr::col(Widgets::Id).eq(id));
        let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
        let row: Option<WidgetRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(connection)
            .await
            .map_err(internal)?;
        row.map(Widget::from)
            .ok_or_else(|| AppError::BadRequest("Invalid cursor".to_owned()))
    }

    /// 本租户一页 offset 列表(+ 可选 total),跑在调用方的租户事务上(几条语句看同一份快照,总数和行才对得上)。
    async fn list_offset(
        connection: &mut PgConnection,
        tenant: TenantId,
        request: OffsetRequest,
        owner: Option<&str>,
        sort_by: WidgetSortField,
        order: SortOrder,
    ) -> Result<Page<Widget>, AppError> {
        let OffsetRequest {
            page,
            size,
            with_total,
        } = request;
        let offset = page.saturating_sub(1) * size;
        // 翻得深:先问总数,离哪头近就从哪头扫。翻得浅:先取行,没取满就到底了,总数直接推出来。
        let known_total = if with_total && offset >= DEEP_OFFSET {
            Some(Self::count_visible(&mut *connection, tenant, owner).await?)
        } else {
            None
        };
        let window = match known_total {
            Some(total) => OffsetWindow::new_with_total(offset, size, total),
            None => OffsetWindow::new(offset, size),
        };
        let rows =
            Self::fetch_window(&mut *connection, tenant, window, owner, sort_by, order).await?;
        let total = match known_total.or_else(|| total_from_page(offset, size, rows.len())) {
            _ if !with_total => None,
            Some(total) => Some(total),
            None => Some(Self::count_visible(connection, tenant, owner).await?),
        };
        Ok(Page::new_with_offset(
            rows,
            OffsetPosition { page, size },
            total,
        ))
    }

    /// 取窗口里的行,返回时已经是 `order` 要的顺序。id 作 tiebreaker(同 name / created_at 值时定序),方向随主键一致。
    async fn fetch_window(
        connection: &mut PgConnection,
        tenant: TenantId,
        window: OffsetWindow,
        owner: Option<&str>,
        sort_by: WidgetSortField,
        order: SortOrder,
    ) -> Result<Vec<Widget>, AppError> {
        if window.take == 0 {
            return Ok(Vec::new()); // 页码超出范围
        }
        let scan_order = match window.from {
            ScanFrom::Start => order,
            ScanFrom::End => order.reversed(),
        };
        let mut page = Self::base_select(tenant, owner);
        page.limit(window.take).offset(window.skip);
        order_by(&mut page, sort_by, scan_order);
        let mut query = if window.skip < DEEP_OFFSET {
            page
        } else {
            // 跳过的行只在索引里走:这一页先只取 id(index-only),再按 id 取整行。直接 OFFSET 会把跳过的每一行也回表读出来再扔掉。
            page.column(Widgets::Id);
            let mut rows = Self::select_by_ids(tenant, page);
            order_by(&mut rows, sort_by, scan_order);
            rows
        };
        query.columns(COLUMNS);
        let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
        let records: Vec<WidgetRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_all(connection)
            .await
            .map_err(internal)?;
        Ok(window.restore(records.into_iter().map(Widget::from).collect()))
    }

    /// 本租户一页 cursor(keyset)列表,跑在调用方的租户事务上(锚点读同一事务)。
    async fn list_cursor(
        connection: &mut PgConnection,
        tenant: TenantId,
        request: CursorRequest,
        owner: Option<&str>,
        sort_by: WidgetSortField,
        order: SortOrder,
    ) -> Result<Page<Widget>, AppError> {
        // ── keyset:**ORDER BY 与谓词必须同一把键**,否则翻页跳行 ──
        // (反面教材见 `search/rebuild.rs` 的注释:ORDER BY created_at 配 id 谓词会漏人。)
        // `created_at` 序复用 v7 id 单列(零额外查询);其余键用 `(key, id)` 复合,
        // 键值从锚点行读 —— 所以 **cursor payload 仍只是 16 字节 id,换排序键不动它的格式**。
        // 取 limit+1 判 has_more。
        let CursorRequest { after, limit } = request;
        let mut query = Self::base_select(tenant, owner);
        query.columns(COLUMNS);
        if let Some(after) = after {
            match sort_by {
                // v7 id 单列严格全序:直接和 cursor 比,不必读锚点行。
                WidgetSortField::CreatedAt => {
                    query.and_where(strictly_after(
                        Expr::col(Widgets::Id),
                        order,
                        Expr::val(after),
                    ));
                }
                WidgetSortField::Name => {
                    let anchor = Self::anchor(&mut *connection, tenant, after).await?;
                    query.and_where(keyset_after(sort_by, order, &anchor));
                }
            }
        }
        match sort_by {
            WidgetSortField::CreatedAt => {
                query.order_by(Widgets::Id, pg::order(order));
            }
            WidgetSortField::Name => order_by(&mut query, sort_by, order),
        }
        query.limit(limit + 1);
        let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
        let records: Vec<WidgetRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_all(&mut *connection)
            .await
            .map_err(internal)?;
        let mut rows: Vec<Widget> = records.into_iter().map(Widget::from).collect();

        let has_more = rows.len() as u64 > limit;
        let next_after = if has_more {
            rows.truncate(limit as usize);
            rows.last().map(|w| CursorAnchor::new(w.id))
        } else {
            None
        };
        Ok(Page::new_with_cursor(rows, limit, next_after))
    }
}

#[async_trait]
impl WidgetRepo for PgWidgetRepo {
    #[tracing::instrument(name = "pg.widgets.list", skip_all)]
    async fn list(
        &self,
        tenant: TenantId,
        page: &PageParams,
        owner: Option<&str>,
        sort_by: WidgetSortField,
        order: SortOrder,
    ) -> Result<Page<Widget>, AppError> {
        let mut transaction = self.begin_read(tenant).await?;
        match page {
            PageParams::Offset {
                page,
                size,
                with_total,
            } => {
                let request = OffsetRequest {
                    page: *page,
                    size: *size,
                    with_total: *with_total,
                };
                Self::list_offset(&mut transaction, tenant, request, owner, sort_by, order).await
            }
            PageParams::Cursor { after, limit } => {
                // widget 的 keyset 锚点是 id(复合键的排序值回表取,见 `anchor()`)。
                let request = CursorRequest {
                    after: after.map(|anchor| anchor.id),
                    limit: *limit,
                };
                Self::list_cursor(&mut transaction, tenant, request, owner, sort_by, order).await
            }
        }
    }

    #[tracing::instrument(name = "pg.widgets.count", skip_all)]
    async fn count(&self, tenant: TenantId, owner: Option<&str>) -> Result<u64, AppError> {
        let mut transaction = self.begin_read(tenant).await?;
        Self::count_visible(&mut transaction, tenant, owner).await
    }

    #[tracing::instrument(name = "pg.widgets.get", skip_all)]
    async fn get(&self, tenant: TenantId, id: Uuid) -> Result<Widget, AppError> {
        let mut transaction = self.begin_read(tenant).await?;
        let mut query = Self::base_select(tenant, None);
        query
            .columns(COLUMNS)
            .and_where(Expr::col(Widgets::Id).eq(id));
        let (sql, values) = query.build_sqlx(PostgresQueryBuilder);
        let row: Option<WidgetRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(internal)?;
        row.map(Widget::from).ok_or(AppError::NotFound)
    }

    #[tracing::instrument(name = "pg.widgets.create", skip_all)]
    async fn create(
        &self,
        tenant: TenantId,
        name: String,
        by: Option<String>,
    ) -> Result<Widget, AppError> {
        let mut transaction = self.begin(tenant).await?;
        let id = Uuid::now_v7();
        // created_at/updated_at 不入列 → 走 DB default;created_by=updated_by=by
        let (sql, values) = Query::insert()
            .into_table(Widgets::Table)
            .columns([
                Widgets::TenantId,
                Widgets::Id,
                Widgets::Name,
                Widgets::CreatedBy,
                Widgets::UpdatedBy,
            ])
            .values_panic([
                tenant.as_uuid().into(),
                id.into(),
                name.into(),
                by.clone().into(),
                by.into(),
            ])
            .returning(Query::returning().columns(COLUMNS))
            .build_sqlx(PostgresQueryBuilder);
        let row: WidgetRow = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_db_err)?; // 本租户内重名 → 23505 → Conflict(409)
        transaction.commit().await.map_err(internal)?;
        Ok(Widget::from(row))
    }

    #[tracing::instrument(name = "pg.widgets.update", skip_all)]
    async fn update(
        &self,
        tenant: TenantId,
        id: Uuid,
        owner: Option<&str>,
        name: String,
        by: Option<String>,
    ) -> Result<Widget, AppError> {
        let mut transaction = self.begin(tenant).await?;
        // updated_at 由触发器自动盖;够不着的行命中 0 行 —— 也就轮不到唯一约束说话,NotFound 先于 Conflict
        let (sql, values) = Query::update()
            .table(Widgets::Table)
            .value(Widgets::Name, name)
            .value(Widgets::UpdatedBy, by)
            .cond_where(visible(tenant, owner))
            .and_where(Expr::col(Widgets::Id).eq(id))
            .returning(Query::returning().columns(COLUMNS))
            .build_sqlx(PostgresQueryBuilder);
        let row: Option<WidgetRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(map_db_err)?; // 改名撞本租户已有名 → 23505 → Conflict(409)
        let row = row.ok_or(AppError::NotFound)?;
        transaction.commit().await.map_err(internal)?;
        Ok(Widget::from(row))
    }

    #[tracing::instrument(name = "pg.widgets.soft_delete", skip_all)]
    async fn soft_delete(
        &self,
        tenant: TenantId,
        id: Uuid,
        owner: Option<&str>,
        by: Option<String>,
    ) -> Result<Widget, AppError> {
        let mut transaction = self.begin(tenant).await?;
        // 软删 = 盖 deleted_at(+ updated_by;updated_at 触发器自动);幂等:已删行不再命中
        let (sql, values) = Query::update()
            .table(Widgets::Table)
            .value(Widgets::DeletedAt, OffsetDateTime::now_utc())
            .value(Widgets::UpdatedBy, by)
            .cond_where(visible(tenant, owner))
            .and_where(Expr::col(Widgets::Id).eq(id))
            .returning(Query::returning().columns(COLUMNS))
            .build_sqlx(PostgresQueryBuilder);
        let row: Option<WidgetRow> = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(internal)?;
        let row = row.ok_or(AppError::NotFound)?;
        transaction.commit().await.map_err(internal)?;
        Ok(Widget::from(row))
    }

    // ── 父子双表事务范式:整个原子操作 = 一个方法;`Transaction` 只活在方法体,不进 trait 签名。──
    #[tracing::instrument(name = "pg.widgets.create_with_tags", skip_all)]
    async fn create_with_tags(
        &self,
        tenant: TenantId,
        name: String,
        labels: Vec<String>,
        by: Option<String>,
    ) -> Result<Widget, AppError> {
        // 事务边界归实现体(租户事务:同一个 tx 里父子两表都受 RLS 约束)。
        // 任一步 `?` 提前返回 → tx drop → 自动 ROLLBACK(全有或全无)。
        let mut transaction = self.begin(tenant).await?;

        // 父:建 widget(撞本租户存活名 → 23505 → Conflict)。执行器从 `&self.pool` 换成 `&mut *transaction`。
        let widget_id = Uuid::now_v7();
        let (sql, values) = Query::insert()
            .into_table(Widgets::Table)
            .columns([
                Widgets::TenantId,
                Widgets::Id,
                Widgets::Name,
                Widgets::CreatedBy,
                Widgets::UpdatedBy,
            ])
            .values_panic([
                tenant.as_uuid().into(),
                widget_id.into(),
                name.into(),
                by.clone().into(),
                by.into(),
            ])
            .returning(Query::returning().columns(COLUMNS))
            .build_sqlx(PostgresQueryBuilder);
        let row: WidgetRow = sqlx::query_as_with(AssertSqlSafe(sql), values)
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_db_err)?;
        let widget = Widget::from(row);

        // 子:逐个建 tag(与父同租户)。批内/已有重复 label → (widget_id,label) 唯一违例 → 23505 → Conflict → 回滚父行。
        for label in labels {
            let (sql, values) = Query::insert()
                .into_table(WidgetTags::Table)
                .columns([
                    WidgetTags::TenantId,
                    WidgetTags::Id,
                    WidgetTags::WidgetId,
                    WidgetTags::Label,
                ])
                .values_panic([
                    tenant.as_uuid().into(),
                    Uuid::now_v7().into(),
                    widget_id.into(),
                    label.into(),
                ])
                .build_sqlx(PostgresQueryBuilder);
            sqlx::query_with(AssertSqlSafe(sql), values)
                .execute(&mut *transaction)
                .await
                .map_err(map_db_err)?;
        }

        transaction.commit().await.map_err(internal)?;
        Ok(widget)
    }

    #[tracing::instrument(name = "pg.widgets.tags_of", skip_all)]
    async fn tags_of(&self, tenant: TenantId, widget_id: Uuid) -> Result<Vec<String>, AppError> {
        let mut transaction = self.begin_read(tenant).await?;
        let (sql, values) = Query::select()
            .column(WidgetTags::Label)
            .from(WidgetTags::Table)
            .and_where(Expr::col(WidgetTags::TenantId).eq(tenant.as_uuid()))
            .and_where(Expr::col(WidgetTags::WidgetId).eq(widget_id))
            .order_by(WidgetTags::Label, Order::Asc)
            .build_sqlx(PostgresQueryBuilder);
        sqlx::query_scalar_with(AssertSqlSafe(sql), values)
            .fetch_all(&mut *transaction)
            .await
            .map_err(internal)
    }
}

/// sqlx 错误下钻:**unique 违例(SQLSTATE 23505)→ `Conflict`(409)**;其余 → `Internal`(500,
/// 原始细节只进日志)。写操作(create/update)专用 —— 把 DB 约束违例翻成对客户端有意义的 409 而非裸 500。
/// 范式:照抄者给某列加 unique 后,记得把对应写路径的 `map_err` 换成这个,别让约束违例漏成 500。
/// 文案**通用**(本表只 name 一个唯一索引);要按列给具体文案,用 `db.constraint()` 分辨命中的是哪个索引。
fn map_db_err(error: sqlx::Error) -> AppError {
    if error
        .as_database_error()
        .is_some_and(|db| db.is_unique_violation())
    {
        AppError::Conflict("resource already exists".to_owned())
    } else {
        AppError::Internal(error.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 深翻页取整行的两处写法(为什么这么写见 [`PgWidgetRepo::select_by_ids`])。写回去结果不变,只在数据多、规划器估错行数时才慢,
    /// 所以钉住 SQL 的形状。
    #[test]
    fn rows_are_looked_up_by_an_array_of_ids() {
        let tenant = TenantId::try_new(Uuid::now_v7()).unwrap();
        let mut ids = PgWidgetRepo::base_select(tenant, Some("u1"));
        ids.column(Widgets::Id);
        let sql = PgWidgetRepo::select_by_ids(tenant, ids).to_string(PostgresQueryBuilder);

        let (outer, inner) = sql
            .split_once(r#""id" = ANY(ARRAY("#)
            .unwrap_or_else(|| panic!("应先把 id 收成数组: {sql}"));
        for repeated in ["deleted_at", "created_by"] {
            assert!(!outer.contains(repeated), "外层不该再筛一遍: {sql}");
            assert!(inner.contains(repeated), "由里层筛: {sql}");
        }
    }

    /// keyset 谓词与 ORDER BY **必须用同一个 collation**:分叉不会报错,只会静默漏行。
    /// 行为对拍归 PG conformance(要 DB);这条无 DB 也能钉住 SQL 形状,守住那个静默失败。
    #[test]
    fn name_keyset_predicate_and_order_share_collation() {
        let now = OffsetDateTime::now_utc();
        let anchor = Widget {
            id: Uuid::now_v7(),
            name: "m".to_owned(),
            created_by: None,
            created_at: now,
            updated_by: None,
            updated_at: now,
        };
        let mut query = Query::select();
        query
            .column(Widgets::Id)
            .from(Widgets::Table)
            .and_where(keyset_after(
                WidgetSortField::Name,
                SortOrder::Desc,
                &anchor,
            ))
            .order_by_expr(sort_expr(WidgetSortField::Name), Order::Desc)
            .order_by(Widgets::Id, Order::Desc);
        let sql = query.to_string(PostgresQueryBuilder);

        // 谓词一处 + ORDER BY 一处,一个都不能少。
        assert_eq!(
            sql.matches(r#"COLLATE "C""#).count(),
            2,
            "谓词与 ORDER BY 的 collation 必须一致: {sql}"
        );
        // 名字和 id 作为一个整体比,方向随 order(desc → `<`):同名行靠 id 接上,不翻重、不翻漏。
        assert!(
            sql.contains(r#"("widgets"."name" COLLATE "C", "id") < ('m', "#),
            "应是方向随 order 的行值比较: {sql}"
        );
    }
}
