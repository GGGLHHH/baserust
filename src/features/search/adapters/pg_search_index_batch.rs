//! 账号目录 / 成员索引的**整批写入 SQL**(回填的一页),供 [`PgSearchIndexRepo`](super::pg_search_index_repo::PgSearchIndexRepo) 转调。
//!
//! 一批一条多行语句:参数是「一列一个数组」,`unnest` 拼回行。角色是变长数组,`unnest` 会把二维数组摊平,所以按 JSON 文本传、
//! 在 SQL 里还原([`ROLES`])。插入按主键排序:投影器和回填同时锁很多行时先后尽量一致,少互相等。
//!
//! 只能用 search 的 system 池(BYPASSRLS):一批可以跨租户,每行的 `tenant_id` 由调用方写对。

use sqlx::postgres::{PgArguments, PgPool};
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, Postgres};
use uuid::Uuid;

use crate::features::search::model::{AccountIndexRow, AdminUserIndexRow};
use crate::infra::pg::column;
use crate::kernel::app_error::AppError;

/// 一条参数都绑好、只差执行的语句。
type Statement = Query<'static, Postgres, PgArguments>;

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

// ── 回填(rebuild_search):无守卫全列覆写 ──

/// 回填撞上死锁最多重来几次。投影器一个事务里锁很多行,先后跟着事件走,可能和回填的一页互相等;PG 约 1 秒后挑一个报
/// 40P01。覆写重来一遍结果一样,所以在这里重来 —— 不然撞一次车,整个回填(多租户升级时部署脚本在等它)就失败了。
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
        match statement().execute(pool).await {
            Err(error) if is_deadlock(&error) => {
                tracing::warn!(%error, "回填和投影器互相等锁,重写这一批");
            }
            result => return result.map(|_| ()).map_err(internal),
        }
    }
    statement()
        .execute(pool)
        .await
        .map(|_| ())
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
