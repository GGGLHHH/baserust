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

/// 在用哪一边。请求算在发出它的页面那一边:后台页面也调公共接口,只看接口地址会算错。
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Frontend,
    Admin,
}

impl Audience {
    pub const ALL: [Audience; 2] = [Audience::Frontend, Audience::Admin];

    /// 页面(路由模板)在哪一边;认不出来的页面都记成 `other`,说不清在哪边。
    #[must_use]
    pub fn of_page(page: &str) -> Option<Self> {
        match page.strip_prefix("/admin") {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => Some(Audience::Admin),
            _ => page.starts_with('/').then_some(Audience::Frontend),
        }
    }

    /// 某个进程在这一边的指标,存储里用的进程名,如 `app/admin`。和整个进程的那份(`app`)并排存,不用另建表;
    /// 不认识这种名字的旧版本会跳过它们。
    #[must_use]
    pub fn instance_name(self, instance: &str) -> String {
        format!("{instance}/{}", self.as_str())
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_belong_to_a_side() {
        for (page, side) in [
            ("/admin", Some(Audience::Admin)),
            ("/admin/users/$userId", Some(Audience::Admin)),
            ("/administer", Some(Audience::Frontend)),
            ("/", Some(Audience::Frontend)),
            ("other", None),
        ] {
            assert_eq!(Audience::of_page(page), side, "{page}");
        }
    }
}
