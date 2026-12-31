//! `auth_event` 的批量写入,供 [`PgAuthEventRepo`](super::pg_auth_event_repo::PgAuthEventRepo) 转调。

use std::collections::HashSet;

use sqlx::PgPool;

use crate::features::auth_audit::model::NewAuthEvent;
use crate::infra::pg::column;
use crate::kernel::app_error::AppError;

/// **一条多行 INSERT** 写完整批(一列一个数组):一次往返、一次落盘,语句级触发器也只触发一次。富化列不写 → DB 默认 null。
///
/// 按编号插入:两个写入方的编号有重叠时,锁唯一键的先后一致,不会互相等死。同一编号来了两条,留先来的(`position`)。
/// ip 传文本再转 `inet`(sqlx 的 inet 类型要另开特性)。
const INSERT_BATCH: &str = "insert into auth_event \
     (id, event_type, occurred_at, channel, auth_method, user_id, identifier_attempted, \
      session_id, actor, outcome, failure_reason, ip, forwarded_chain, user_agent, request_id, event_seq, tenant_id) \
     select id, event_type, occurred_at, channel, auth_method, user_id, identifier_attempted, \
      session_id, actor, outcome, failure_reason, ip, forwarded_chain, user_agent, request_id, event_seq, tenant_id \
     from unnest($1::uuid[], $2::text[], $3::timestamptz[], $4::text[], $5::text[], $6::uuid[], $7::text[], \
                 $8::uuid[], $9::text[], $10::text[], $11::text[], $12::inet[], $13::text[], $14::text[], $15::text[], \
                 $16::bigint[], $17::uuid[]) \
          with ordinality as entry (id, event_type, occurred_at, channel, auth_method, user_id, identifier_attempted, \
                                    session_id, actor, outcome, failure_reason, ip, forwarded_chain, user_agent, \
                                    request_id, event_seq, tenant_id, position) \
     order by event_seq, position \
     on conflict (event_seq) do nothing \
     returning event_seq";

/// 见 [`AuthEventRepo::insert_batch`](crate::features::auth_audit::auth_event_repo::AuthEventRepo::insert_batch)。
pub(super) async fn insert_batch(
    pool: &PgPool,
    events: &[NewAuthEvent],
) -> Result<Vec<bool>, AppError> {
    if events.is_empty() {
        return Ok(Vec::new());
    }
    let inserted: Vec<i64> = sqlx::query_scalar(INSERT_BATCH)
        .bind(column(events, |event| event.id))
        .bind(column(events, |event| event.event_type.as_str()))
        .bind(column(events, |event| event.occurred_at))
        .bind(column(events, |event| event.channel.as_str()))
        .bind(column(events, |event| event.auth_method.as_str()))
        .bind(column(events, |event| event.user_id))
        .bind(column(events, |event| {
            event.identifier_attempted.as_deref()
        }))
        .bind(column(events, |event| event.session_id))
        .bind(column(events, |event| event.actor.as_deref()))
        .bind(column(events, |event| event.outcome.as_str()))
        .bind(column(events, |event| event.failure_reason.as_deref()))
        .bind(column(events, |event| event.ip.map(|ip| ip.to_string())))
        .bind(column(events, |event| event.forwarded_chain.as_deref()))
        .bind(column(events, |event| event.user_agent.as_deref()))
        .bind(column(events, |event| event.request_id.as_deref()))
        .bind(column(events, |event| event.event_sequence))
        .bind(column(events, |event| event.tenant_id))
        .fetch_all(pool)
        .await
        .map_err(|error| AppError::Internal(error.into()))?;
    // 一个编号只返回一次:批里第一次见到它的那条是真插入的,后面的是重投。
    let mut inserted: HashSet<i64> = inserted.into_iter().collect();
    Ok(column(events, |event| {
        inserted.remove(&event.event_sequence)
    }))
}
