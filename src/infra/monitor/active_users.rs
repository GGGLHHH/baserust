//! 在线人数:最近 [`ONLINE_WINDOW`] 内发过请求的登录用户,前台、后台分开数(同一个人两边都在用,两边各算一个)。
//!
//! 鉴权中间件认出是谁就记进 [`ActiveUsers`](进程内存),落盘任务每分钟写进存储;数人在存储里数 —— 一个人的请求可能落在
//! 几个进程上,各数各的再相加会重复。

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use super::lock_or_reset;
use super::store::UnknownLabel;

/// 多久没有请求就不算在线。
pub const ONLINE_WINDOW: Duration = Duration::minutes(5);

/// 在用哪一边。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Audience {
    Frontend,
    Admin,
}

impl Audience {
    /// 存储里的名字。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Audience::Frontend => "frontend",
            Audience::Admin => "admin",
        }
    }
}

impl FromStr for Audience {
    type Err = UnknownLabel;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "frontend" => Ok(Audience::Frontend),
            "admin" => Ok(Audience::Admin),
            _ => Err(UnknownLabel { kind: "audience" }),
        }
    }
}

/// 某个人在某一边最近一次请求的时间。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveUser {
    pub audience: Audience,
    pub user_id: Uuid,
    pub last_seen_at: OffsetDateTime,
}

/// 在线人数。不含隐藏账号(系统所有者)。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OnlineUsers {
    pub frontend: u64,
    pub admin: u64,
}

/// 上次落盘以来发过请求的人。
#[derive(Default)]
pub struct ActiveUsers {
    seen: Mutex<HashMap<(Audience, Uuid), OffsetDateTime>>,
}

impl ActiveUsers {
    pub fn record(&self, audience: Audience, user_id: Uuid, at: OffsetDateTime) {
        lock_or_reset(&self.seen, HashMap::new).insert((audience, user_id), at);
    }

    /// 取出来写进存储,并从头记。
    #[must_use]
    pub fn take(&self) -> Vec<ActiveUser> {
        lock_or_reset(&self.seen, HashMap::new)
            .drain()
            .map(|((audience, user_id), last_seen_at)| ActiveUser {
                audience,
                user_id,
                last_seen_at,
            })
            .collect()
    }
}
