//! 随机的索引事件序列:投影器(打真 NATS)和仓储契约(内存 / PG)共用,用来证明「整批应用 = 逐条应用」。
//!
//! 标准答案 = 内存仓储用逐条的 `apply_*` 按顺序应用同一串事件(它的语义由 `search_repo_conformance` 的契约钉死)。
//! 序列里故意有:同一账号连着几条、旧编号重来(重投)、成员事件先于账号事件、移出后再加回、整个组织删除。

use baserust::features::search::{
    AccountIndexRow, AdminUserIndexRow, InMemorySearchIndexRepo, IndexEvent, SearchIndexRepo,
    SequencedIndexEvent,
};
use baserust::kernel::tenant_id::TenantId;
#[cfg(feature = "nats-conformance")]
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// 一条事件在线上的样子:和 idm / app 发件箱里的一行同形状。
#[cfg(feature = "nats-conformance")]
pub struct Wire {
    pub schema: &'static str,
    pub event_type: &'static str,
    pub data: Value,
}

#[cfg(feature = "nats-conformance")]
pub fn wire(event: &IndexEvent) -> Wire {
    let (schema, event_type, data) = match event {
        IndexEvent::UserCreated {
            user_id,
            username,
            email,
            email_verified,
            roles,
            created_at,
        } => (
            "idm",
            "user.created",
            json!({
                "user_id": user_id, "username": username, "email": email, "email_verified": email_verified,
                "phone": null, "roles": roles, "created_at": created_at,
            }),
        ),
        IndexEvent::UserUpdated {
            user_id,
            username,
            email,
            email_verified,
            updated_at,
        } => (
            "idm",
            "user.updated",
            json!({
                "user_id": user_id, "username": username, "email": email, "email_verified": email_verified,
                "phone": null, "updated_at": updated_at,
            }),
        ),
        IndexEvent::RolesSet { user_id, roles } => (
            "idm",
            "user.roles_set",
            json!({ "user_id": user_id, "roles": roles }),
        ),
        IndexEvent::UserDeleted { user_id } => {
            ("idm", "user.deleted", json!({ "user_id": user_id }))
        }
        IndexEvent::ProfileUpdated {
            user_id,
            display_name,
        } => (
            "app",
            "profile.updated",
            json!({ "user_id": user_id, "display_name": display_name, "avatar_url": null }),
        ),
        IndexEvent::MemberAdded {
            tenant,
            user_id,
            status,
            roles,
            added_at,
        } => (
            "idm",
            "tenant.member_added",
            json!({
                "tenant_id": tenant, "user_id": user_id, "status": status, "roles": roles,
                "added_at": added_at,
            }),
        ),
        IndexEvent::MemberUpdated {
            tenant,
            user_id,
            status,
        } => (
            "idm",
            "tenant.member_updated",
            json!({ "tenant_id": tenant, "user_id": user_id, "status": status }),
        ),
        IndexEvent::MemberRolesSet {
            tenant,
            user_id,
            roles,
        } => (
            "idm",
            "tenant.member_roles_set",
            json!({ "tenant_id": tenant, "user_id": user_id, "roles": roles }),
        ),
        IndexEvent::MemberRemoved { tenant, user_id } => (
            "idm",
            "tenant.member_removed",
            json!({ "tenant_id": tenant, "user_id": user_id }),
        ),
        IndexEvent::TenantDeleted { tenant } => (
            "idm",
            "tenant.deleted",
            json!({ "tenant_id": tenant, "slug": "gone" }),
        ),
    };
    Wire {
        schema,
        event_type,
        data,
    }
}

/// 够用的伪随机数(xorshift64*):同一个种子得到同一串,失败时照着种子就能重现。
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    /// `0..bound` 里的一个数。
    pub fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % bound
    }

    fn pick<T: Clone>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())].clone()
    }
}

/// 一小批账号和组织,事件都落在它们身上(全新的 id:PG 上的表跨测试共享)。
pub struct World {
    pub users: Vec<Uuid>,
    pub tenants: Vec<TenantId>,
}

/// 整秒的时刻:PG 的 `timestamptz` 只到微秒,整秒才能和内存里的值逐个比。
fn moment(offset_seconds: usize) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_767_225_600).expect("有效时间戳")
        + Duration::seconds(offset_seconds as i64)
}

impl World {
    pub fn new(users: usize, tenants: usize) -> Self {
        Self {
            users: (0..users).map(|_| Uuid::now_v7()).collect(),
            tenants: (0..tenants)
                .map(|_| TenantId::try_new(Uuid::now_v7()).expect("v7 非 nil"))
                .collect(),
        }
    }

    /// `count` 条随机事件。编号大体递增;约六分之一是把前面某一条原样再来一次(重投),约十分之一编号往回跳(乱序)。
    pub fn random_events(&self, random: &mut Random, count: usize) -> Vec<SequencedIndexEvent> {
        let mut events: Vec<SequencedIndexEvent> = Vec::with_capacity(count);
        while events.len() < count {
            if !events.is_empty() && random.below(6) == 0 {
                let redelivered = random.pick(&events);
                events.push(redelivered);
                continue;
            }
            let mut sequence = events.len() as i64 + 10;
            if random.below(10) == 0 {
                sequence -= random.below(9) as i64;
            }
            let event = self.random_event(random, events.len());
            events.push(SequencedIndexEvent { sequence, event });
        }
        events
    }

    fn random_event(&self, random: &mut Random, nth: usize) -> IndexEvent {
        let user_id = random.pick(&self.users);
        let tenant = random.pick(&self.tenants);
        // 引号、逗号、花括号、反斜杠、空串、非 ASCII:批量写要把它们原样带过去。
        let roles = random.pick(&[
            vec![],
            vec!["user".to_owned()],
            vec!["admin".to_owned(), "user".to_owned()],
            vec![
                "a,b".to_owned(),
                "{\"quoted\"}".to_owned(),
                "back\\slash".to_owned(),
                "管理员".to_owned(),
                String::new(),
            ],
        ]);
        let status = random.pick(&["active".to_owned(), "inactive".to_owned()]);
        let email = random.pick(&[None, Some(format!("mail{nth}@example.com"))]);
        match random.below(20) {
            0..=3 => IndexEvent::UserCreated {
                user_id,
                username: format!("created-{nth}"),
                email,
                email_verified: nth.is_multiple_of(2),
                roles,
                created_at: moment(nth),
            },
            4..=6 => IndexEvent::UserUpdated {
                user_id,
                username: format!("up'dated \"{nth}\" ☃"),
                email,
                email_verified: nth.is_multiple_of(3),
                updated_at: moment(nth + 100_000),
            },
            7 => IndexEvent::RolesSet { user_id, roles },
            8 => IndexEvent::UserDeleted { user_id },
            9..=11 => IndexEvent::ProfileUpdated {
                user_id,
                display_name: random.pick(&[
                    None,
                    Some(format!("显示名 {nth}")),
                    Some(String::new()),
                ]),
            },
            12..=14 => IndexEvent::MemberAdded {
                tenant,
                user_id,
                status,
                roles,
                added_at: moment(nth + 200_000),
            },
            15 => IndexEvent::MemberUpdated {
                tenant,
                user_id,
                status,
            },
            16 => IndexEvent::MemberRolesSet {
                tenant,
                user_id,
                roles,
            },
            17..=18 => IndexEvent::MemberRemoved { tenant, user_id },
            _ => IndexEvent::TenantDeleted { tenant },
        }
    }

    /// 标准答案:逐条应用到内存仓储之后的全部行。
    pub async fn expected(&self, events: &[SequencedIndexEvent]) -> Rows {
        let reference = InMemorySearchIndexRepo::new();
        for event in events {
            reference.apply(event).await.expect("内存仓储不会失败");
        }
        self.rows(&reference).await
    }

    /// 这批账号 / 组织在读模型里的全部行(账号目录 + 每个组织的成员行;没有的是 `None`)。
    pub async fn rows(&self, reader: &dyn SearchIndexRepo) -> Rows {
        let mut rows = Rows::default();
        for user_id in &self.users {
            rows.accounts
                .push(reader.get_account(*user_id).await.expect("读账号目录"));
            for tenant in &self.tenants {
                rows.members.push(
                    reader
                        .get_member(*tenant, *user_id)
                        .await
                        .expect("读成员索引"),
                );
            }
        }
        rows
    }
}

/// [`World::rows`] 的结果。
#[derive(Debug, Default, PartialEq)]
pub struct Rows {
    pub accounts: Vec<Option<AccountIndexRow>>,
    pub members: Vec<Option<AdminUserIndexRow>>,
}
