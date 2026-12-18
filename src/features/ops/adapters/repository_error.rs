//! Postgres 出错时怎么报给端口：先记日志，再转成 `Unavailable`。两个仓储共用。

use std::error::Error;

use crate::features::ops::OpsError;

pub(crate) fn from_sqlx(error: &sqlx::Error) -> OpsError {
    tracing::error!(?error, "ops postgres repository error");
    OpsError::Unavailable("database error".to_owned())
}

/// 库里的值不认识：被手工改过，或者两边版本不一致。和别的坏数据一样按列解码失败处理。
pub(crate) fn decode(
    column: &'static str,
    source: impl Error + Send + Sync + 'static,
) -> sqlx::Error {
    sqlx::Error::ColumnDecode {
        index: column.into(),
        source: Box::new(source),
    }
}
