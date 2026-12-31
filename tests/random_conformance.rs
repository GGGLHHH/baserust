//! **内存实现 ↔ PG 实现随机对拍**:以内存实现为准(逻辑直白、逐行判),随机造数据、过滤条件、排序和页码,要求 PG 实现返回
//! 一模一样的行、顺序和总数。手写的契约测试(`*_conformance.rs`)管语义,这里管组合:索引、计数表、汇总表、倒着扫这些
//! 只为省力的写法,在任何条件组合下都不许改变结果。
//!
//! 每次用新的随机种子,失败信息里带着它;重放:`RANDOM_SEED=<种子> just test-pg`。改了这几处查询想多跑一会儿:
//! `RANDOM_FACTOR=20 just test-pg`(轮数放大 20 倍)。
//! 库是共享的,数据都圈在本轮独有的租户 / 时间窗 / 进程名里,跑完删掉。
//!
//! **每组查询跑两遍**:一页怎么取由抽样定(`infra::page_gathering`:符合条件的行常见就按顺序走,少见就先找全再取)。库里没别的
//! 数据时抽到的全是本轮自己造的行,什么条件都「常见」,所以先垫 1000 行不符合任何条件的填充行(逼它先找全),撤掉再跑一遍
//! (逼它按顺序走)。填充行自己不会出现在被比较的结果里。
#![cfg(feature = "pg-conformance")]

use baserust::features::auth_audit::auth_event_repo::AuthEventRepo;
use baserust::features::auth_audit::model::{
    AuthEventExclusion, AuthEventQuery, AuthEventType, AuthOutcome, NewAuthEvent,
};
use baserust::features::auth_audit::{InMemoryAuthEventRepo, PgAuthEventRepo};
use baserust::features::search::{
    AccountIndexRow, AdminUserIndexRow, InMemorySearchIndexRepo, IndexEvent, IndexQuery, IndexSort,
    PgSearchIndexRepo, SearchIndexRepo, SequencedIndexEvent,
};
use baserust::infra::monitor::histogram::Histogram;
use baserust::infra::monitor::pg_ops_store::PgOpsStore;
use baserust::infra::monitor::store::{
    DbOperationTotals, LogEntry, LogPage, LogQuery, MemoryOpsStore, MinuteRecord, OpsStore,
    PeriodTotals, RouteTotals, Service, Severity, Tier,
};
use baserust::kernel::pagination::{PageInfo, PageParams};
use baserust::kernel::sort_order::SortOrder;
use baserust::kernel::tenant_id::TenantId;
use baserust::kernel::time_range::TimeRange;
use sqlx::{AssertSqlSafe, PgPool};
use std::env;
use std::net::{IpAddr, Ipv4Addr};
use time::{Duration, OffsetDateTime, UtcOffset};
use uuid::{Builder, Uuid};

/// 够用的小随机数发生器(splitmix64):可重放,不为测试引一个依赖。
struct Random {
    state: u64,
}

impl Random {
    /// 种子取自 `RANDOM_SEED`,没给就用当前时刻。打印出来,失败时测试框架会带上。
    fn from_env(test: &str) -> Self {
        let seed = env::var("RANDOM_SEED")
            .ok()
            .and_then(|seed| seed.parse().ok())
            .unwrap_or_else(|| Uuid::now_v7().as_u128() as u64);
        println!("{test}:RANDOM_SEED={seed}");
        Self { state: seed }
    }

    /// 跑几轮:`base` × `RANDOM_FACTOR`(没给 = 1)。
    fn rounds(base: usize) -> usize {
        let factor: usize = env::var("RANDOM_FACTOR")
            .ok()
            .and_then(|factor| factor.parse().ok())
            .unwrap_or(1);
        base * factor
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    /// 分出一个独立的发生器。
    fn fork(&mut self) -> Self {
        Self { state: self.next() }
    }

    /// `[0, bound)`。
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    fn uuid(&mut self) -> Uuid {
        let bits = (u128::from(self.next()) << 64) | u128::from(self.next());
        Builder::from_random_bytes(bits.to_be_bytes()).into_uuid()
    }

    /// 短文本:字母表故意小(好撞上搜索词),带 LIKE 元字符、大小写、汉字、空格。
    fn text(&mut self, longest: usize) -> String {
        const ALPHABET: [char; 16] = [
            'a', 'b', 'A', 'B', '1', '%', '_', '\\', '\'', ' ', '-', '王', '芳', '伟', '李', 'é',
        ];
        let length = 1 + self.below(longest);
        (0..length).map(|_| *self.pick(&ALPHABET)).collect()
    }

    /// 搜索词:多半是某个已有文本的一段(搜得到),偶尔是随机的,偶尔首尾带空白。
    fn term(&mut self, texts: &[String]) -> String {
        let term = if texts.is_empty() || self.chance(20) {
            self.text(4)
        } else {
            let text: Vec<char> = self.pick(texts).chars().collect();
            let start = self.below(text.len());
            let length = 1 + self.below(text.len() - start);
            text[start..start + length].iter().collect()
        };
        if self.chance(15) {
            format!(" {term} ")
        } else {
            term
        }
    }
}

fn url(var: &str, user: &str) -> String {
    env::var(var).unwrap_or_else(|_| {
        format!("postgres://{user}:pwd@localhost:5821/baserust?sslmode=disable")
    })
}

/// 迁移(owner,幂等)后返回 (system 池, 运行时池)。
async fn search_pools() -> (PgPool, PgPool) {
    let owner = PgPool::connect(&url("SEARCH_OWNER_DATABASE_URL", "search_owner"))
        .await
        .expect("连 search_owner 失败(先 just up + just db-ensure-roles)");
    sqlx::migrate!("migrations/search")
        .run(&owner)
        .await
        .expect("跑 migrations/search 失败");
    owner.close().await;
    let system = PgPool::connect(&url("SEARCH_SYSTEM_DATABASE_URL", "search_system"))
        .await
        .expect("连 search_system 失败");
    let runtime = PgPool::connect(&url("SEARCH_DATABASE_URL", "search"))
        .await
        .expect("连 search 运行时账号失败");
    (system, runtime)
}

/// 2300~2400 年之间随便一天的零点:真实数据、别的测试都碰不到,同时在跑的保留期清理(只删过去的)也不会动它。
fn far_future(random: &mut Random) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(10_413_792_000).unwrap()
        + Duration::days(random.below(36_000) as i64)
}

/// 随机切成几批,每批 1 到 `longest` 个,先后不变。
fn random_batches<'items, T>(
    random: &mut Random,
    mut items: &'items [T],
    longest: usize,
) -> Vec<&'items [T]> {
    let mut batches = Vec::new();
    while !items.is_empty() {
        let (batch, rest) = items.split_at((1 + random.below(longest)).min(items.len()));
        batches.push(batch);
        items = rest;
    }
    batches
}

/// 页码:第一页、中间、最后一页附近、越界都要有。
fn random_page(random: &mut Random, rows: usize) -> PageParams {
    let size = 1 + random.below(12) as u64;
    let pages = rows as u64 / size + 3;
    PageParams::Offset {
        page: 1 + random.below(usize::try_from(pages).unwrap()) as u64,
        size,
        with_total: random.chance(80),
    }
}

// ── 账号目录 / 成员索引 ──

const PLATFORM_ROLES: [&str; 3] = ["owner", "superadmin", "platform_admin"];
const TENANT_ROLES: [&str; 2] = ["admin", "user"];

fn random_roles(random: &mut Random, names: &[&str], percent: usize) -> Vec<String> {
    names
        .iter()
        .filter(|_| random.chance(percent))
        .map(|name| (*name).to_owned())
        .collect()
}

struct Directory {
    tenant: TenantId,
    accounts: Vec<AccountIndexRow>,
    members: Vec<AdminUserIndexRow>,
    texts: Vec<String>,
    /// 建号时间都在 `[from, to]` 里,本轮独有。
    window: TimeRange,
}

/// 随机的一批账号和它们在一个新租户里的成员行:含半行(username 为空)、已删、已移出、空时间、重复时间。
fn random_directory(random: &mut Random, size: usize) -> Directory {
    // 1700~1800 年之间随便一天起的 10 天:别的测试、真实数据都碰不到。
    let from = OffsetDateTime::from_unix_timestamp(-8_520_336_000).unwrap()
        + Duration::days(random.below(36_000) as i64);
    let to = from + Duration::days(10);
    let tenant = TenantId::try_new(Uuid::now_v7()).expect("v7 非 nil");
    // 时刻只取 40 种:制造大量并列,逼出 user_id 兜底排序。
    let moment = |random: &mut Random| from + Duration::hours(random.below(40) as i64 * 5);
    let mut texts = Vec::new();
    let mut accounts = Vec::new();
    let mut members = Vec::new();
    for _ in 0..size {
        let user_id = random.uuid();
        let username = (!random.chance(5)).then(|| random.text(6));
        let display_name = random.chance(70).then(|| random.text(5));
        let email = random
            .chance(60)
            .then(|| format!("{}@{}", random.text(4), random.below(9)));
        let created_at = random.chance(95).then(|| moment(random));
        let deleted = random.chance(10);
        texts.extend(username.iter().chain(&display_name).cloned());
        accounts.push(AccountIndexRow {
            user_id,
            username: username.clone(),
            email: email.clone(),
            email_verified: random.chance(50),
            display_name: display_name.clone(),
            roles: random_roles(random, &PLATFORM_ROLES, 8),
            created_at,
            account_updated_at: random.chance(85).then(|| moment(random)),
            deleted,
            idm_sequence: Some(1),
            profile_sequence: Some(1),
        });
        members.push(AdminUserIndexRow {
            username,
            email,
            display_name,
            created_at,
            deleted,
            idm_sequence: Some(1),
            profile_sequence: Some(1),
            roles: random_roles(random, &TENANT_ROLES, 60),
            status: Some("active".to_owned()),
            added_at: random.chance(85).then(|| moment(random)),
            removed: random.chance(10),
            member_sequence: Some(1),
            ..AdminUserIndexRow::new(tenant, user_id)
        });
    }
    Directory {
        tenant,
        accounts,
        members,
        texts,
        window: TimeRange { from, to },
    }
}

fn random_index_query(random: &mut Random, directory: &Directory) -> IndexQuery {
    let mut filter = IndexQuery::default();
    if random.chance(35) {
        filter.query = Some(random.term(&directory.texts));
    }
    if random.chance(15) {
        filter.username = Some(random.term(&directory.texts));
    }
    if random.chance(60) {
        filter.exclude_platform_roles = vec!["owner".to_owned()];
    }
    if random.chance(20) {
        filter.created_from =
            Some(directory.window.from + Duration::hours(random.below(120) as i64));
    }
    if random.chance(20) {
        filter.created_to = Some(directory.window.from + Duration::hours(random.below(240) as i64));
    }
    filter
}

/// 用 cursor 从头翻到尾:每一页的 id。页的边界也要一样 —— 最后一页恰好取满时不能多给一个空页。
async fn walk_members(
    repo: &dyn SearchIndexRepo,
    tenant: TenantId,
    filter: &IndexQuery,
    sort: IndexSort,
    order: SortOrder,
    limit: u64,
) -> Vec<Vec<Uuid>> {
    let mut pages = Vec::new();
    let mut after = None;
    loop {
        let page = PageParams::Cursor { after, limit };
        let result = repo
            .query(tenant, filter, sort, order, &page)
            .await
            .unwrap();
        pages.push(result.rows.iter().map(|row| row.user_id).collect());
        match result.next_after {
            Some(anchor) => after = Some(anchor),
            None => return pages,
        }
    }
}

async fn walk_accounts(
    repo: &dyn SearchIndexRepo,
    filter: &IndexQuery,
    sort: IndexSort,
    order: SortOrder,
    limit: u64,
) -> Vec<Vec<Uuid>> {
    let mut pages = Vec::new();
    let mut after = None;
    loop {
        let page = PageParams::Cursor { after, limit };
        let result = repo
            .query_accounts(filter, sort, order, &page)
            .await
            .unwrap();
        pages.push(result.rows.iter().map(|row| row.user_id).collect());
        match result.next_after {
            Some(anchor) => after = Some(anchor),
            None => return pages,
        }
    }
}

const ORDERS: [SortOrder; 2] = [SortOrder::Asc, SortOrder::Desc];

async fn compare_member_queries(
    random: &mut Random,
    reader: &dyn SearchIndexRepo,
    memory: &dyn SearchIndexRepo,
    directory: &Directory,
) {
    for _ in 0..Random::rounds(50) {
        let mut filter = random_index_query(random, directory);
        let sort = *random.pick(&[IndexSort::CreatedAt, IndexSort::AddedAt]);
        let order = *random.pick(&ORDERS);
        if random.chance(15) {
            filter.roles_any = random_roles(random, &TENANT_ROLES, 50);
        }
        if random.chance(10) {
            filter.roles_none = random_roles(random, &TENANT_ROLES, 50);
        }
        let page = random_page(random, directory.members.len());
        let expected = memory
            .query(directory.tenant, &filter, sort, order, &page)
            .await
            .unwrap();
        let actual = reader
            .query(directory.tenant, &filter, sort, order, &page)
            .await
            .unwrap();
        let context = format!("成员 {filter:?} {sort:?} {order:?} {page:?}");
        assert_eq!(actual.rows, expected.rows, "{context}");
        assert_eq!(actual.total, expected.total, "{context}");
        let limit = 1 + random.below(9) as u64;
        assert_eq!(
            walk_members(reader, directory.tenant, &filter, sort, order, limit).await,
            walk_members(memory, directory.tenant, &filter, sort, order, limit).await,
            "cursor {context} limit={limit}"
        );
    }
}

async fn compare_account_queries(
    random: &mut Random,
    reader: &dyn SearchIndexRepo,
    memory: &dyn SearchIndexRepo,
    directory: &Directory,
) {
    const SORTS: [IndexSort; 5] = [
        IndexSort::CreatedAt,
        IndexSort::Username,
        IndexSort::DisplayName,
        IndexSort::Email,
        IndexSort::UpdatedAt,
    ];
    for _ in 0..Random::rounds(50) {
        // 账号目录是全局表:用本轮独有的建号时间窗圈住。
        let mut filter = random_index_query(random, directory);
        filter.created_from = filter.created_from.or(Some(directory.window.from));
        filter.created_to = filter.created_to.or(Some(directory.window.to));
        if random.chance(25) {
            filter.roles_any = random_roles(random, &PLATFORM_ROLES, 50);
        }
        if random.chance(25) {
            filter.roles_none = random_roles(random, &PLATFORM_ROLES, 50);
        }
        let sort = *random.pick(&SORTS);
        let order = *random.pick(&ORDERS);
        let page = random_page(random, directory.accounts.len());
        let expected = memory
            .query_accounts(&filter, sort, order, &page)
            .await
            .unwrap();
        let actual = reader
            .query_accounts(&filter, sort, order, &page)
            .await
            .unwrap();
        let context = format!("账号 {filter:?} {sort:?} {order:?} {page:?}");
        assert_eq!(actual.rows, expected.rows, "{context}");
        assert_eq!(actual.total, expected.total, "{context}");
        let limit = 1 + random.below(9) as u64;
        assert_eq!(
            walk_accounts(reader, &filter, sort, order, limit).await,
            walk_accounts(memory, &filter, sort, order, limit).await,
            "cursor {context} limit={limit}"
        );
    }
}

#[tokio::test]
async fn search_index_matches_memory() {
    let mut random = Random::from_env("search_index_matches_memory");
    let (system, runtime) = search_pools().await;
    let writer = PgSearchIndexRepo::new(system.clone());
    let reader = PgSearchIndexRepo::new(runtime);
    let memory = InMemorySearchIndexRepo::new();
    let directory = random_directory(&mut random, 90);
    for account in &directory.accounts {
        memory.rebuild_account(account.clone()).await.unwrap();
        writer.rebuild_account(account.clone()).await.unwrap();
    }
    for member in &directory.members {
        memory.rebuild_member(member.clone()).await.unwrap();
        writer.rebuild_member(member.clone()).await.unwrap();
    }

    // 填充行:用户名为空的「半行」,列表和计数里都没有它,抽样看得到它。
    sqlx::query(
        "insert into account_index (user_id, display_name)
         select ('ffffffff-ffff-4fff-bfff-' || lpad(to_hex(number), 12, '0'))::uuid, '~'
         from generate_series(1, 1000) number on conflict (user_id) do nothing",
    )
    .execute(&system)
    .await
    .unwrap();
    compare_member_queries(&mut random, &reader, &memory, &directory).await;
    compare_account_queries(&mut random, &reader, &memory, &directory).await;
    sqlx::query(
        "delete from account_index where user_id >= 'ffffffff-ffff-4fff-bfff-000000000000'",
    )
    .execute(&system)
    .await
    .unwrap();
    compare_member_queries(&mut random, &reader, &memory, &directory).await;
    compare_account_queries(&mut random, &reader, &memory, &directory).await;

    tallies_match_the_tables(&system, "写入后").await;
    // 随机改可见性、删行,计数要跟得上。
    for sql in [
        "update account_index set deleted = not deleted where user_id = any($1)",
        "update account_index set username = null where user_id = any($1)",
        "update admin_user_index set removed = not removed, username = 'x' where user_id = any($1)",
        "delete from admin_user_index where user_id = any($1)",
        "delete from account_index where user_id = any($1)",
    ] {
        let some: Vec<Uuid> = directory
            .accounts
            .iter()
            .filter(|_| random.chance(40))
            .map(|account| account.user_id)
            .collect();
        sqlx::query(sql).bind(&some).execute(&system).await.unwrap();
        tallies_match_the_tables(&system, sql).await;
    }
    let all: Vec<Uuid> = directory
        .accounts
        .iter()
        .map(|account| account.user_id)
        .collect();
    for sql in [
        "delete from admin_user_index where user_id = any($1)",
        "delete from account_index where user_id = any($1)",
    ] {
        sqlx::query(sql).bind(&all).execute(&system).await.unwrap();
    }
    tallies_match_the_tables(&system, "清空后").await;
}

/// 随机的一条事件,落在这批账号和它们的组织身上。
fn random_index_event(random: &mut Random, directory: &Directory) -> IndexEvent {
    let user_id = random.pick(&directory.accounts).user_id;
    let tenant = directory.tenant;
    let username = random.text(6);
    let email = random
        .chance(60)
        .then(|| format!("{}@{}", random.text(4), random.below(9)));
    let email_verified = random.chance(50);
    let moment = directory.window.from + Duration::hours(random.below(40) as i64 * 5);
    match random.below(20) {
        0..=3 => IndexEvent::UserCreated {
            user_id,
            username,
            email,
            email_verified,
            roles: random_roles(random, &PLATFORM_ROLES, 8),
            created_at: moment,
        },
        4..=6 => IndexEvent::UserUpdated {
            user_id,
            username,
            email,
            email_verified,
            updated_at: moment,
        },
        7 => IndexEvent::RolesSet {
            user_id,
            roles: random_roles(random, &PLATFORM_ROLES, 30),
        },
        8 => IndexEvent::UserDeleted { user_id },
        9..=11 => IndexEvent::ProfileUpdated {
            user_id,
            display_name: random.chance(70).then(|| random.text(5)),
        },
        12..=14 => IndexEvent::MemberAdded {
            tenant,
            user_id,
            status: "active".to_owned(),
            roles: random_roles(random, &TENANT_ROLES, 60),
            added_at: moment,
        },
        15 => IndexEvent::MemberUpdated {
            tenant,
            user_id,
            status: "inactive".to_owned(),
        },
        16 | 17 => IndexEvent::MemberRolesSet {
            tenant,
            user_id,
            roles: random_roles(random, &TENANT_ROLES, 60),
        },
        18 => IndexEvent::MemberRemoved { tenant, user_id },
        // 整个组织删掉要少见:之后加回来的才又看得见
        _ if random.chance(20) => IndexEvent::TenantDeleted { tenant },
        _ => IndexEvent::MemberRemoved { tenant, user_id },
    }
}

/// 投影器会收到的一串事件:编号多半递增,偶尔往回跳(乱序),偶尔把前面某一条原样再来一次(重投)。
fn random_index_events(
    random: &mut Random,
    directory: &Directory,
    count: usize,
) -> Vec<SequencedIndexEvent> {
    let mut events: Vec<SequencedIndexEvent> = Vec::with_capacity(count);
    for nth in 0..count {
        if nth > 0 && random.chance(15) {
            events.push(random.pick(&events).clone());
            continue;
        }
        // 从 10 起,往回跳也盖得过回填的行(水位都是 1)
        let back = if random.chance(10) {
            random.below(9)
        } else {
            0
        };
        events.push(SequencedIndexEvent {
            sequence: (10 + nth - back) as i64,
            event: random_index_event(random, directory),
        });
    }
    events
}

/// 这批账号和成员的每一行都相同(包括列表里看不见的:半行、已删、已移出),水位也相同。
async fn compare_index_rows(
    reader: &dyn SearchIndexRepo,
    memory: &dyn SearchIndexRepo,
    directory: &Directory,
    step: &str,
) {
    for user_id in directory.accounts.iter().map(|account| account.user_id) {
        assert_eq!(
            reader.get_account(user_id).await.unwrap(),
            memory.get_account(user_id).await.unwrap(),
            "{step}:账号"
        );
        assert_eq!(
            reader.get_member(directory.tenant, user_id).await.unwrap(),
            memory.get_member(directory.tenant, user_id).await.unwrap(),
            "{step}:成员"
        );
    }
}

/// **成批写和逐条写结果一样**:回填的行、投影器的事件,PG 随机切成几批写,内存仓储一条一条写;每一行、列表、总数、触发器维护的
/// 计数都要相同。
#[tokio::test]
async fn batched_index_writes_match_one_by_one() {
    let mut random = Random::from_env("batched_index_writes_match_one_by_one");
    let (system, runtime) = search_pools().await;
    let writer = PgSearchIndexRepo::new(system.clone());
    let reader = PgSearchIndexRepo::new(runtime);
    let memory = InMemorySearchIndexRepo::new();
    let mut directory = random_directory(&mut random, 90);

    // 先回填前一半,另一半只由事件带进来;最后整个再回填一遍,盖掉事件写的。
    let half = directory.accounts.len() / 2;
    let events = random_index_events(&mut random, &directory, 600);
    for event in &events {
        if let IndexEvent::UserCreated { username, .. } | IndexEvent::UserUpdated { username, .. } =
            &event.event
        {
            directory.texts.push(username.clone());
        }
    }
    for (rows, step) in [(half, "回填一半"), (90, "整个回填")] {
        for accounts in random_batches(&mut random, &directory.accounts[..rows], 40) {
            writer.rebuild_accounts(accounts).await.unwrap();
        }
        for members in random_batches(&mut random, &directory.members[..rows], 40) {
            writer.rebuild_members(members).await.unwrap();
        }
        for account in &directory.accounts[..rows] {
            memory.rebuild_account(account.clone()).await.unwrap();
        }
        for member in &directory.members[..rows] {
            memory.rebuild_member(member.clone()).await.unwrap();
        }
        compare_index_rows(&reader, &memory, &directory, step).await;
        tallies_match_the_tables(&system, step).await;

        // 整个回填之后水位退回 1,同一串事件又能从头应用一遍
        for batch in random_batches(&mut random, &events, 128) {
            writer.apply_batch(batch).await.unwrap();
        }
        for event in &events {
            memory.apply(event).await.unwrap();
        }
        let step = format!("{step},再应用事件");
        compare_index_rows(&reader, &memory, &directory, &step).await;
        tallies_match_the_tables(&system, &step).await;
        compare_member_queries(&mut random, &reader, &memory, &directory).await;
        compare_account_queries(&mut random, &reader, &memory, &directory).await;
    }

    let all: Vec<Uuid> = directory.accounts.iter().map(|row| row.user_id).collect();
    for sql in [
        "delete from admin_user_index where user_id = any($1)",
        "delete from account_index where user_id = any($1)",
    ] {
        sqlx::query(sql).bind(&all).execute(&system).await.unwrap();
    }
    tallies_match_the_tables(&system, "清空后").await;
}

/// 计数表 = 直接数。一条语句里比(同一个快照),别的测试同时在写也不影响。
async fn tallies_match_the_tables(system: &PgPool, step: &str) {
    let (accounts, members): (bool, bool) = sqlx::query_as(
        "select coalesce((select visible from account_index_tally), 0)
                  = (select count(*) from account_index where username is not null and not deleted),
                not exists (
                  select from admin_user_index_tally tally
                  full join (
                    select tenant_id, count(*) as visible from admin_user_index
                    where username is not null and not deleted and not removed group by tenant_id
                  ) counted using (tenant_id)
                  where coalesce(tally.visible, 0) <> coalesce(counted.visible, 0))",
    )
    .fetch_one(system)
    .await
    .unwrap();
    assert!(accounts, "{step}:账号计数和表对不上");
    assert!(members, "{step}:成员计数和表对不上");
}

// ── 登录日志 ──

const EVENT_TYPES: [AuthEventType; 4] = [
    AuthEventType::LoginSucceeded,
    AuthEventType::LoginFailed,
    AuthEventType::Refreshed,
    AuthEventType::AdminAccessDenied,
];

struct EventLog {
    events: Vec<NewAuthEvent>,
    texts: Vec<String>,
    users: Vec<Uuid>,
    ips: Vec<IpAddr>,
    window: TimeRange,
}

/// 随机的一批事件,落在本轮独有的 4 天里,时刻精确到秒、故意常落在整点上。
fn random_event_log(random: &mut Random, size: usize) -> EventLog {
    let from = far_future(random);
    let users: Vec<Uuid> = (0..6).map(|_| random.uuid()).collect();
    let names: Vec<String> = (0..8).map(|_| random.text(6)).collect();
    let ips: Vec<IpAddr> = (0..9)
        .map(|_| {
            IpAddr::V4(Ipv4Addr::new(
                10,
                random.below(3) as u8,
                0,
                random.below(30) as u8,
            ))
        })
        .collect();
    let first_sequence = (random.next() >> 2) as i64;
    let events: Vec<NewAuthEvent> = (0..size)
        .map(|index| {
            let event_type = *random.pick(&EVENT_TYPES);
            let failed = matches!(
                event_type,
                AuthEventType::LoginFailed | AuthEventType::AdminAccessDenied
            );
            let seconds = if random.chance(30) {
                random.below(96) as i64 * 3600
            } else {
                random.below(96 * 3600) as i64
            };
            NewAuthEvent {
                id: random.uuid(),
                event_type: event_type.as_str().to_owned(),
                occurred_at: from + Duration::seconds(seconds),
                channel: "public".to_owned(),
                auth_method: "password".to_owned(),
                user_id: random.chance(70).then(|| *random.pick(&users)),
                identifier_attempted: random.chance(50).then(|| random.pick(&names).clone()),
                session_id: None,
                actor: random.chance(60).then(|| random.pick(&names).clone()),
                outcome: if failed { "failure" } else { "success" }.to_owned(),
                failure_reason: (failed && random.chance(80)).then(|| {
                    (*random.pick(&["bad_password", "unknown_user", "no_admin_perm"])).to_owned()
                }),
                ip: random.chance(85).then(|| *random.pick(&ips)),
                forwarded_chain: None,
                user_agent: None,
                request_id: None,
                tenant_id: None,
                event_sequence: first_sequence + index as i64,
            }
        })
        .collect();
    EventLog {
        events,
        texts: names,
        users,
        ips,
        window: TimeRange {
            from,
            to: from + Duration::days(4),
        },
    }
}

/// 窗口里随便一段:常常正好落在整点 / 整天上,也常常落在同一个小时里;时刻带着各种时区(请求里可以这么写)。
fn random_range(random: &mut Random, window: TimeRange) -> TimeRange {
    let moment = |random: &mut Random| match random.below(4) {
        0 => window.from + Duration::days(random.below(5) as i64),
        1 => window.from + Duration::hours(random.below(97) as i64),
        _ => window.from + Duration::seconds(random.below(96 * 3600) as i64),
    };
    let first = moment(random);
    let second = if random.chance(20) {
        first + Duration::minutes(random.below(50) as i64)
    } else {
        moment(random)
    };
    let offset = UtcOffset::from_hms(random.below(27) as i8 - 12, 0, 0).unwrap();
    TimeRange {
        from: first.min(second).to_offset(offset),
        to: first.max(second).min(window.to).to_offset(offset),
    }
}

fn random_exclusion(random: &mut Random, log: &EventLog) -> AuthEventExclusion {
    if random.chance(40) {
        return AuthEventExclusion::default();
    }
    AuthEventExclusion::new(
        log.users.iter().take(random.below(3)).copied().collect(),
        log.texts.iter().take(random.below(3)).cloned(),
    )
}

async fn compare_login_logs(
    random: &mut Random,
    reader: &dyn AuthEventRepo,
    memory: &dyn AuthEventRepo,
    log: &EventLog,
) {
    for _ in 0..Random::rounds(60) {
        let range = random_range(random, log.window);
        let filter = AuthEventQuery {
            user_id: random.chance(15).then(|| *random.pick(&log.users)),
            event_type: random.chance(35).then(|| *random.pick(&EVENT_TYPES)),
            outcome: random
                .chance(35)
                .then(|| *random.pick(&[AuthOutcome::Success, AuthOutcome::Failure])),
            query: random.chance(30).then(|| random.term(&log.texts)),
            ip: random.chance(15).then(|| *random.pick(&log.ips)),
            from: Some(range.from),
            to: Some(range.to),
            exclude: random_exclusion(random, log),
        };
        let page = random_page(random, log.events.len());
        let expected = memory.list(&filter, page.clone()).await.unwrap();
        let actual = reader.list(&filter, page.clone()).await.unwrap();
        let context = format!("{filter:?} {page:?}");
        assert_eq!(actual.items, expected.items, "{context}");
        assert_eq!(actual.page_info, expected.page_info, "{context}");

        let limit = 1 + random.below(30) as u64;
        let mut walked: [Vec<Vec<Uuid>>; 2] = [Vec::new(), Vec::new()];
        for (repo, pages) in [reader, memory].into_iter().zip(&mut walked) {
            let mut after = None;
            loop {
                let page = repo
                    .list(&filter, PageParams::Cursor { after, limit })
                    .await
                    .unwrap();
                pages.push(page.items.iter().map(|event| event.id).collect());
                match page.page_info {
                    PageInfo::Cursor {
                        next_after: Some(anchor),
                        ..
                    } => after = Some(anchor),
                    PageInfo::Cursor {
                        next_after: None, ..
                    }
                    | PageInfo::Offset { .. } => break,
                }
            }
        }
        assert_eq!(walked[0], walked[1], "cursor {context} limit={limit}");
    }
}

async fn compare_login_stats(
    random: &mut Random,
    reader: &dyn AuthEventRepo,
    memory: &dyn AuthEventRepo,
    log: &EventLog,
) {
    for _ in 0..Random::rounds(60) {
        let range = random_range(random, log.window);
        let exclude = random_exclusion(random, log);
        let actual = reader.stats(range, &exclude).await.unwrap();
        let expected = memory.stats(range, &exclude).await.unwrap();
        assert_eq!(actual, expected, "统计 {range:?} {exclude:?}");
        // 时刻相等不代表写出来一样:响应里的每小时一格一律是 UTC。
        for stats in [actual, expected] {
            assert!(
                stats
                    .activity
                    .iter()
                    .all(|bucket| bucket.bucket_start.offset() == UtcOffset::UTC),
                "统计的时间轴不是 UTC:{range:?}"
            );
        }
    }
}

/// **成批插入和逐条插入结果一样**:PG 随机切成几批写,内存仓储一条一条写。重投的(编号已经有了,id 是投影器新造的)混在批里:
/// 哪几条是新的、列表、统计、触发器维护的汇总都要相同。
#[tokio::test]
async fn batched_login_log_matches_one_by_one() {
    let mut random = Random::from_env("batched_login_log_matches_one_by_one");
    let (system, runtime) = search_pools().await;
    let writer = PgAuthEventRepo::new(system.clone());
    let reader = PgAuthEventRepo::new(runtime);
    let memory = InMemoryAuthEventRepo::new();
    let log = random_event_log(&mut random, 400);
    let mut delivered: Vec<NewAuthEvent> = Vec::new();
    for event in &log.events {
        delivered.push(event.clone());
        if random.chance(20) {
            delivered.push(NewAuthEvent {
                id: random.uuid(),
                ..random.pick(&delivered).clone()
            });
        }
    }

    let mut inserted = Vec::new();
    for batch in random_batches(&mut random, &delivered, 128) {
        inserted.extend(writer.insert_batch(batch).await.unwrap());
    }
    let mut expected = Vec::new();
    for event in &delivered {
        expected.push(memory.insert(event).await.unwrap());
    }
    assert_eq!(inserted, expected, "哪几条是新的");
    compare_login_logs(&mut random, &reader, &memory, &log).await;
    compare_login_stats(&mut random, &reader, &memory, &log).await;
    rollups_match_the_log(&system, "成批写入后").await;

    let ids: Vec<Uuid> = log.events.iter().map(|event| event.id).collect();
    sqlx::query("delete from auth_event where id = any($1)")
        .bind(&ids)
        .execute(&system)
        .await
        .unwrap();
    rollups_match_the_log(&system, "清空后").await;
}

#[tokio::test]
async fn login_log_matches_memory() {
    let mut random = Random::from_env("login_log_matches_memory");
    let (system, runtime) = search_pools().await;
    let writer = PgAuthEventRepo::new(system.clone());
    let reader = PgAuthEventRepo::new(runtime);
    let memory = InMemoryAuthEventRepo::new();
    let log = random_event_log(&mut random, 400);
    for event in &log.events {
        assert!(writer.insert(event).await.unwrap());
        assert!(memory.insert(event).await.unwrap());
    }
    // 重投同一条不重复计入汇总。
    assert!(!writer.insert(&log.events[0]).await.unwrap());

    // 填充行:id 最大(抽样先看到它)、时间在 2500 年(不在任何查询的范围里)。
    let filler: Vec<Uuid> = sqlx::query_scalar(
        "insert into auth_event (id, event_type, occurred_at, channel, auth_method, outcome, actor, event_seq)
         select ('ffffffff-ffff-4fff-bfff-' || lpad(to_hex(number), 12, '0'))::uuid, 'auth.refreshed',
                '2500-01-01', 'public', 'password', 'success', '~', -number
         from generate_series(1, 1000) number on conflict do nothing returning id",
    )
    .fetch_all(&system)
    .await
    .unwrap();
    compare_login_logs(&mut random, &reader, &memory, &log).await;
    sqlx::query("delete from auth_event where id = any($1)")
        .bind(&filler)
        .execute(&system)
        .await
        .unwrap();
    compare_login_logs(&mut random, &reader, &memory, &log).await;
    compare_login_stats(&mut random, &reader, &memory, &log).await;

    rollups_match_the_log(&system, "写入后").await;
    let ids: Vec<Uuid> = log.events.iter().map(|event| event.id).collect();
    for sql in [
        "update auth_event set outcome = 'failure', failure_reason = null, ip = '10.9.9.9' where id = any($1)",
        "update auth_event set occurred_at = occurred_at + interval '90 minutes' where id = any($1)",
        "delete from auth_event where id = any($1)",
    ] {
        let some: Vec<Uuid> = ids.iter().filter(|_| random.chance(40)).copied().collect();
        sqlx::query(sql).bind(&some).execute(&system).await.unwrap();
        rollups_match_the_log(&system, sql).await;
    }
    sqlx::query("delete from auth_event where id = any($1)")
        .bind(&ids)
        .execute(&system)
        .await
        .unwrap();
    rollups_match_the_log(&system, "清空后").await;
}

/// 最后一页是从末尾倒着扫的,位置由总数算出来:别人正在写的时候,总数和行也必须是同一时刻的。
/// 事件按 1、2、3 … 编号、id **递减**(后写的排在末尾那一侧,正是会把「从末尾数」弄错位的那种写入):第 offset + 1 条的编号
/// 就是 offset + 1,错一行就看得出来。
#[tokio::test]
async fn last_page_agrees_with_its_total_while_events_arrive() {
    let mut random = Random::from_env("last_page_agrees_with_its_total_while_events_arrive");
    let (system, runtime) = search_pools().await;
    let reader = PgAuthEventRepo::new(runtime);
    let window = TimeRange {
        from: far_future(&mut random),
        to: far_future(&mut random) + Duration::days(40_000),
    };
    let first_sequence = (random.next() >> 2) as i64;
    let template = random_event_log(&mut random, 1).events.remove(0);
    let prefix = random.next() & 0xffff_ffff_0000;
    let event = |number: u64| NewAuthEvent {
        id: Uuid::from_u128((u128::from(prefix) << 64) | u128::from(10_000 - number)),
        occurred_at: window.from + Duration::seconds(number as i64),
        actor: Some(number.to_string()),
        event_sequence: first_sequence + number as i64,
        ..template.clone()
    };
    let writer = PgAuthEventRepo::new(system.clone());
    for number in 1..=40 {
        writer.insert(&event(number)).await.unwrap();
    }
    let writing = tokio::spawn({
        let events: Vec<NewAuthEvent> = (41..=400).map(event).collect();
        async move {
            for event in &events {
                writer.insert(event).await.unwrap();
            }
        }
    });
    let size = 7;
    while !writing.is_finished() {
        let filter = AuthEventQuery {
            from: Some(window.from),
            to: Some(window.from + Duration::hours(1)),
            ..AuthEventQuery::default()
        };
        let first = PageParams::Offset {
            page: 1,
            size,
            with_total: true,
        };
        let PageInfo::Offset {
            total: Some(total), ..
        } = reader.list(&filter, first).await.unwrap().page_info
        else {
            panic!("要了总数");
        };
        let last = PageParams::Offset {
            page: total.div_ceil(size),
            size,
            with_total: true,
        };
        let page = reader.list(&filter, last).await.unwrap();
        let PageInfo::Offset {
            page: number,
            total: Some(total),
            ..
        } = page.page_info
        else {
            panic!("要了总数");
        };
        let offset = (number - 1) * size;
        let expected: Vec<String> = (offset + 1..=total.min(offset + size))
            .map(|number| number.to_string())
            .collect();
        let actual: Vec<String> = page
            .items
            .iter()
            .filter_map(|event| event.actor.clone())
            .collect();
        assert_eq!(actual, expected, "total={total} offset={offset}");
    }
    writing.await.unwrap();
    sqlx::query("delete from auth_event where event_seq between $1 and $2")
        .bind(first_sequence)
        .bind(first_sequence + 400)
        .execute(&system)
        .await
        .unwrap();
}

/// 两张汇总表 = 直接从事件表分组数出来的(同一条语句、同一个快照),而且没有留下空格子;id 范围包得住格子里的每一条。
async fn rollups_match_the_log(system: &PgPool, step: &str) {
    let (hours, ip_days, id_ranges): (bool, bool, bool) = sqlx::query_as(
        "select not exists (
                  select from auth_event_hour rollup
                  full join (
                    select date_trunc('hour', occurred_at, 'UTC') as hour, event_type, outcome,
                           coalesce(failure_reason, '') as failure_reason, count(*) as events
                    from auth_event group by 1, 2, 3, 4
                  ) counted using (hour, event_type, outcome, failure_reason)
                  where rollup.events is distinct from counted.events),
                not exists (
                  select from auth_event_ip_day rollup
                  full join (
                    select (occurred_at at time zone 'UTC')::date as day, ip, count(*) as events,
                           count(*) filter (where outcome = 'failure') as failures
                    from auth_event where ip is not null group by 1, 2
                  ) counted using (day, ip)
                  where (rollup.events, rollup.failures) is distinct from (counted.events, counted.failures)),
                not exists (
                  select from auth_event event
                  join auth_event_hour rollup
                    on rollup.hour = date_trunc('hour', event.occurred_at, 'UTC')
                   and rollup.event_type = event.event_type and rollup.outcome = event.outcome
                   and rollup.failure_reason = coalesce(event.failure_reason, '')
                  where event.id not between rollup.first_id and rollup.last_id)",
    )
    .fetch_one(system)
    .await
    .unwrap();
    assert!(hours, "{step}:小时汇总和事件表对不上");
    assert!(ip_days, "{step}:ip 汇总和事件表对不上");
    assert!(id_ranges, "{step}:有事件落在汇总记的 id 范围之外");
}

// ── 监控 ──

fn random_histogram(random: &mut Random) -> Histogram {
    let mut histogram = Histogram::default();
    for _ in 0..random.below(6) {
        histogram.record(random.below(20_000) as f64 / 3.0);
    }
    histogram
}

fn random_totals(random: &mut Random) -> PeriodTotals {
    let mut count = |bound: usize| random.below(bound) as u64;
    let mut totals = PeriodTotals {
        requests: count(50),
        errors_4xx: count(5),
        errors_5xx: count(3),
        db_calls: count(90),
        outbox_published: count(9),
        outbox_failures: count(2),
        projector_processed: count(9),
        projector_failed: count(2),
        in_flight_max: count(9),
        pool_in_use_max: count(9),
        pool_max: count(11),
        sse_max: count(9),
        projector_pending_max: count(9),
        ..PeriodTotals::default()
    };
    totals.latency = random_histogram(random);
    totals.db_latency = random_histogram(random);
    totals.rss_bytes_max = random.chance(80).then(|| random.below(9_000) as u64);
    totals.cpu_percent_max = random.chance(80).then(|| random.below(400) as f64 / 4.0);
    totals
}

#[tokio::test]
async fn monitoring_history_matches_memory() {
    let mut random = Random::from_env("monitoring_history_matches_memory");
    let pool = PgPool::connect(&url("OPS_DATABASE_URL", "ops"))
        .await
        .expect("连 ops 库");
    sqlx::migrate!("migrations/ops")
        .run(&pool)
        .await
        .expect("跑 migrations/ops 失败");
    let pg = PgOpsStore::new(pool.clone());
    let memory = MemoryOpsStore::new();
    let instances = [
        format!("r{:x}", random.next() >> 32),
        format!("s{:x}", random.next() >> 32),
    ];
    let start = far_future(&mut random);
    let mut minutes: Vec<i64> = (0..220).map(|_| random.below(4 * 24 * 60) as i64).collect();
    minutes.sort_unstable();
    minutes.dedup();
    for minute in minutes {
        for instance in &instances {
            if random.chance(30) {
                continue;
            }
            // 两个闭包(挑哪些、填什么)各要一个可变借用:挑的那个用分出来的发生器。
            let mut routes = random.fork();
            let mut operations = random.fork();
            let record = MinuteRecord {
                instance: instance.clone(),
                bucket: start + Duration::minutes(minute),
                totals: random_totals(&mut random),
                routes: ["/a", "/b", "/A"]
                    .iter()
                    .filter(|_| routes.chance(60))
                    .map(|route| RouteTotals {
                        method: "GET".to_owned(),
                        route: (*route).to_owned(),
                        requests: random.below(30) as u64,
                        errors_4xx: random.below(4) as u64,
                        errors_5xx: random.below(4) as u64,
                        latency: random_histogram(&mut random),
                    })
                    .collect(),
                db_operations: ["pg.x.list", "pg.x.get"]
                    .iter()
                    .filter(|_| operations.chance(60))
                    .map(|operation| DbOperationTotals {
                        operation: (*operation).to_owned(),
                        latency: random_histogram(&mut random),
                    })
                    .collect(),
            };
            pg.record_minute(&record).await.unwrap();
            memory.record_minute(&record).await.unwrap();
        }
    }

    for _ in 0..Random::rounds(25) {
        // 明细的最小单位是小时:起止都落在整点(整天的概率也不小)。
        let first = random.below(97) as i64;
        let second = random.below(97) as i64;
        let range = TimeRange {
            from: start + Duration::hours(first.min(second)),
            to: start + Duration::hours(first.max(second)),
        };
        let (tier, step) = *random.pick(&[
            (Tier::Minute, Duration::MINUTE),
            (Tier::Minute, Duration::minutes(5)),
            (Tier::Minute, Duration::minutes(30)),
            (Tier::Hour, Duration::HOUR),
            (Tier::Hour, Duration::hours(6)),
            (Tier::Hour, Duration::DAY),
        ]);
        let context = format!("{tier:?} {range:?} step={step}");
        let mut series = [Vec::new(), Vec::new()];
        let mut routes = [Vec::new(), Vec::new()];
        let mut operations = [Vec::new(), Vec::new()];
        for (index, store) in [&pg as &dyn OpsStore, &memory].into_iter().enumerate() {
            for row in store.series(tier, range, step).await.unwrap() {
                if instances.contains(&row.instance) {
                    series[index].push((row.bucket, row.instance, row.totals));
                }
            }
            for row in store.route_totals(range).await.unwrap() {
                if instances.contains(&row.instance) {
                    routes[index].push((row.instance, row.totals));
                }
            }
            for row in store.db_operation_totals(range).await.unwrap() {
                if instances.contains(&row.instance) {
                    operations[index].push((row.instance, row.totals));
                }
            }
        }
        assert_eq!(series[0], series[1], "汇总 {context}");
        assert_eq!(routes[0], routes[1], "接口明细 {context}");
        assert_eq!(operations[0], operations[1], "数据库明细 {context}");
    }

    detail_days_match_the_hours(&pool, "写入后").await;
    sqlx::query("delete from route_hour where instance = $1 and bucket < $2")
        .bind(&instances[0])
        .bind(start + Duration::hours(30))
        .execute(&pool)
        .await
        .unwrap();
    detail_days_match_the_hours(&pool, "清理一部分后").await;
    for table in ["metric_minute", "metric_hour", "route_hour", "db_op_hour"] {
        sqlx::query(AssertSqlSafe(format!(
            "delete from {table} where instance = any($1)"
        )))
        .bind(&instances)
        .execute(&pool)
        .await
        .unwrap();
    }
    detail_days_match_the_hours(&pool, "清空后").await;
}

/// 按天的明细 = 小时明细分组加出来的,没有留下多余的天。
async fn detail_days_match_the_hours(pool: &PgPool, step: &str) {
    let (routes, operations): (bool, bool) = sqlx::query_as(
        "select not exists (
                  select from route_day daily
                  full join (
                    select instance, (bucket at time zone 'UTC')::date as day, method, route, sum(requests) as requests,
                           sum(errors_4xx) as errors_4xx, sum(errors_5xx) as errors_5xx,
                           sum_buckets(latency_buckets) as latency_buckets
                    from route_hour group by 1, 2, 3, 4
                  ) hourly using (instance, day, method, route)
                  where (daily.requests, daily.errors_4xx, daily.errors_5xx, daily.latency_buckets)
                        is distinct from (hourly.requests, hourly.errors_4xx, hourly.errors_5xx, hourly.latency_buckets)),
                not exists (
                  select from db_op_day daily
                  full join (
                    select instance, (bucket at time zone 'UTC')::date as day, operation, sum(calls) as calls,
                           sum_buckets(latency_buckets) as latency_buckets
                    from db_op_hour group by 1, 2, 3
                  ) hourly using (instance, day, operation)
                  where (daily.calls, daily.latency_buckets) is distinct from (hourly.calls, hourly.latency_buckets))",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(routes, "{step}:接口按天合计和小时明细对不上");
    assert!(operations, "{step}:数据库操作按天合计和小时明细对不上");
}

async fn compare_log_queries(
    random: &mut Random,
    pg: &dyn OpsStore,
    memory: &dyn OpsStore,
    instance: &str,
    start: OffsetDateTime,
    bodies: &[String],
) {
    for _ in 0..Random::rounds(60) {
        let moment =
            |random: &mut Random| start + Duration::minutes(random.below(32 * 60 / 10) as i64 * 10);
        let query = LogQuery {
            from: random.chance(50).then(|| moment(random)),
            to: random.chance(50).then(|| moment(random)),
            min_severity: random
                .chance(50)
                .then(|| *random.pick(&[Severity::Warn, Severity::Error])),
            instance: Some(instance.to_owned()),
            service: random
                .chance(30)
                .then(|| *random.pick(&[Service::App, Service::Idm, Service::Web])),
            query: random.chance(35).then(|| random.term(bodies)),
            request_id: random.chance(20).then(|| format!("q{}", random.below(5))),
            page: 1 + random.below(25) as u64,
            size: 1 + random.below(20) as u64,
        };
        let expected = memory.logs(&query).await.unwrap();
        let actual = pg.logs(&query).await.unwrap();
        // id 是各自分配的,只比内容;同一时刻的先后由 id 定,两边写入顺序相同所以一致。
        let entries = |page: &LogPage| -> Vec<LogEntry> {
            page.logs.iter().map(|log| log.entry.clone()).collect()
        };
        assert_eq!(entries(&actual), entries(&expected), "{query:?}");
        assert_eq!(actual.total, expected.total, "{query:?}");
    }
}

#[tokio::test]
async fn monitoring_logs_match_memory() {
    let mut random = Random::from_env("monitoring_logs_match_memory");
    let pool = PgPool::connect(&url("OPS_DATABASE_URL", "ops"))
        .await
        .expect("连 ops 库");
    sqlx::migrate!("migrations/ops")
        .run(&pool)
        .await
        .expect("跑 migrations/ops 失败");
    let pg = PgOpsStore::new(pool.clone());
    let memory = MemoryOpsStore::new();
    let instance = format!("l{:x}", random.next() >> 16);
    let start = far_future(&mut random);
    let bodies: Vec<String> = (0..12).map(|_| random.text(10)).collect();
    let logs: Vec<LogEntry> = (0..300)
        .map(|_| LogEntry {
            // 只取 90 种时刻:制造并列,逼出 id 兜底排序。
            timestamp: start + Duration::minutes(random.below(90) as i64 * 20),
            instance: instance.clone(),
            service: *random.pick(&[Service::App, Service::Idm, Service::Web]),
            severity: *random.pick(&[Severity::Warn, Severity::Error]),
            target: random.pick(&["baserust::http", "王::x"]).to_string(),
            body: random.pick(&bodies).clone(),
            request_id: random.chance(40).then(|| format!("q{}", random.below(5))),
            method: None,
            route: random.chance(50).then(|| "/api/%x".to_owned()),
            status: None,
            duration_ms: None,
            attributes: serde_json::Map::new(),
        })
        .collect();
    for batch in logs.chunks(37) {
        pg.insert_logs(batch).await.unwrap();
        memory.insert_logs(batch).await.unwrap();
    }

    // 填充行:时间最新(抽样先看到它)、进程名不同(不在被比较的结果里)。
    let filler: Vec<LogEntry> = (0..1000)
        .map(|_| LogEntry {
            timestamp: start + Duration::days(40_000),
            instance: format!("{instance}-filler"),
            body: "~".to_owned(),
            target: "~".to_owned(),
            route: None,
            ..logs[0].clone()
        })
        .collect();
    pg.insert_logs(&filler).await.unwrap();
    compare_log_queries(&mut random, &pg, &memory, &instance, start, &bodies).await;
    sqlx::query("delete from log_record where instance = $1")
        .bind(&filler[0].instance)
        .execute(&pool)
        .await
        .unwrap();
    compare_log_queries(&mut random, &pg, &memory, &instance, start, &bodies).await;

    let matches = "select not exists (
          select from log_record_hour rollup
          full join (
            select date_trunc('hour', ts, 'UTC') as hour, instance, service, severity, count(*) as records
            from log_record group by 1, 2, 3, 4
          ) counted using (hour, instance, service, severity)
          where rollup.records is distinct from counted.records)";
    let consistent: bool = sqlx::query_scalar(matches).fetch_one(&pool).await.unwrap();
    assert!(consistent, "日志小时汇总和日志表对不上");
    sqlx::query("delete from log_record where instance = $1")
        .bind(&instance)
        .execute(&pool)
        .await
        .unwrap();
    let consistent: bool = sqlx::query_scalar(matches).fetch_one(&pool).await.unwrap();
    assert!(consistent, "清理之后日志小时汇总和日志表对不上");
}
