//! widget 的 **HTTP 行为契约**:内存 / PG 两种仓储各起一个真服务,同一套请求、同一套断言。
//!
//! 仓储契约(`widget_repo_conformance`)钉的是端口,这里钉端到端看得见的那一层:写接口先查什么、后查什么
//! (400 → 403 → 404 → 422 → 409),被拒的写不改数据、不发事件,列表和计数在每个边界上都对得上,并发时只有一个赢家。
//! 合并往返、换计数办法、换仓储都不许动到它。
//!
//! 服务是真实的组合根 + 中间件栈(`http_support::TestServer`),只把 widget 仓储换成要测的那个。
//! 内存入口默认就跑;PG 入口要 `--features pg-conformance`(`just test-pg`)。

// 分组根 http.rs 已经引入了它;这里按路径再引一次,不在 conformance.rs 里登记(守卫不许同一个名字登记两次)。
#[path = "http_support/mod.rs"]
mod http_support;

use std::sync::Arc;

use baserust::features::widget::{
    EventBus, InMemoryWidgetRepo, MemoryEventBus, StaticUserDirectory, WidgetRepo, WidgetService,
};
use baserust::kernel::authorization::{Permission, Policy};
use futures_util::future;
use http_support::{Client, TestServer, expect, expect_error, expect_json, mint, next_sse_event};
use reqwest::{Method, Response, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

const WIDGETS: &str = "/api/v1/frontend/widgets";

/// admin = 本组织的全部可读可写;user = 只管自己建的(读、写、删都没有 `:all`)。
fn policy() -> Policy {
    Policy::new([
        (
            "admin".to_owned(),
            vec![
                Permission::WidgetRead,
                Permission::WidgetReadAll,
                Permission::WidgetWrite,
                Permission::WidgetWriteAll,
                Permission::WidgetDelete,
            ],
        ),
        (
            "user".to_owned(),
            vec![
                Permission::WidgetRead,
                Permission::WidgetWrite,
                Permission::WidgetDelete,
            ],
        ),
    ])
}

/// 起一个服务,widget 仓储和事件总线换成给定的。
async fn serve_with(repo: Arc<dyn WidgetRepo>, events: Arc<dyn EventBus>) -> TestServer {
    TestServer::start_with(|state| {
        state.policy = Arc::new(policy());
        state.widgets =
            WidgetService::new(repo, Arc::new(StaticUserDirectory::new()), events.clone());
        state.widget_events = events;
    })
    .await
}

/// 一个组织里的几个人。每段契约用一个新组织,数据互不干扰。
struct Cast {
    tenant: Uuid,
    /// 普通成员,契约里的行多半是 TA 建的。
    author: Client,
    author_id: Uuid,
    /// 同组织的另一个普通成员。
    colleague: Client,
    /// 本组织管理员(读写全部)。
    admin: Client,
    admin_id: Uuid,
    /// 令牌只带读权限的成员。
    reader: Client,
    /// 别的组织的管理员。
    outsider: Client,
}

impl Cast {
    fn new(server: &TestServer) -> Self {
        let tenant = Uuid::now_v7();
        let member = |id: Uuid, role: &str, scope: Vec<Permission>| {
            server.bearer(&mint(id, role, &[], Some(tenant), &[role], scope))
        };
        let (author_id, admin_id) = (Uuid::now_v7(), Uuid::now_v7());
        Self {
            tenant,
            author: member(author_id, "user", vec![]),
            author_id,
            colleague: member(Uuid::now_v7(), "user", vec![]),
            admin: member(admin_id, "admin", vec![]),
            admin_id,
            reader: member(Uuid::now_v7(), "admin", vec![Permission::WidgetRead]),
            outsider: server.bearer(&mint(
                Uuid::now_v7(),
                "admin",
                &[],
                Some(Uuid::now_v7()),
                &["admin"],
                vec![],
            )),
        }
    }
}

fn path_of(id: &str) -> String {
    format!("{WIDGETS}/{id}")
}

async fn create(client: &Client, name: &str) -> String {
    let widget = expect_json(
        client.post_json(WIDGETS, &json!({ "name": name })).await,
        StatusCode::CREATED,
    )
    .await;
    widget["id"].as_str().unwrap().to_owned()
}

async fn rename(client: &Client, id: &str, name: &str) -> Response {
    client
        .put_json(&path_of(id), &json!({ "name": name }))
        .await
}

async fn send_malformed_json(client: &Client, id: &str) -> Response {
    client
        .request(Method::PUT, &path_of(id))
        .header("content-type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap()
}

/// 写接口的检查顺序:请求本身(400)→ 权限(403)→ 够不够得着这一行(404)→ 内容合不合法(422)→ 撞名(409)。
/// 前面的先报,后面的不泄露 —— 够不着的行不管名字写得对不对、撞不撞,一律 404。被拒之后那一行原样不动。
async fn writes_are_checked_in_order(server: &TestServer) {
    let cast = Cast::new(server);
    let mine = create(&cast.author, "mine").await;
    create(&cast.admin, "taken").await;
    let gone = create(&cast.author, "gone").await;
    expect(
        cast.author.delete(&path_of(&gone)).await,
        StatusCode::NO_CONTENT,
    )
    .await;
    let missing = Uuid::now_v7().to_string();
    let before = expect_json(cast.author.get(&path_of(&mine)).await, StatusCode::OK).await;

    // 没登录、没有当前组织:先于一切。
    let platform = server.bearer(&mint(
        Uuid::now_v7(),
        "superadmin",
        &["superadmin"],
        None,
        &[],
        vec![],
    ));
    for id in [mine.as_str(), "not-a-uuid"] {
        expect_error(
            rename(&server.anonymous(), id, "").await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        )
        .await;
        expect_error(
            rename(&platform, id, "").await,
            StatusCode::FORBIDDEN,
            "tenant_required",
        )
        .await;
        expect_error(
            platform.delete(&path_of(id)).await,
            StatusCode::FORBIDDEN,
            "tenant_required",
        )
        .await;
    }

    // 400 先于 403 / 404:路径不是 UUID、body 不是 JSON。
    for client in [&cast.reader, &cast.author, &cast.outsider] {
        expect_error(
            rename(client, "not-a-uuid", "x").await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        )
        .await;
        expect_error(
            client.delete(&path_of("not-a-uuid")).await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        )
        .await;
        for id in [&mine, &missing] {
            expect_error(
                send_malformed_json(client, id).await,
                StatusCode::BAD_REQUEST,
                "bad_request",
            )
            .await;
        }
    }

    // 403 先于 404 / 422 / 409:没有写权限的人看不出这一行在不在、名字对不对。
    for id in [&mine, &missing, &gone] {
        for name in ["", "fine", "taken"] {
            expect_error(
                rename(&cast.reader, id, name).await,
                StatusCode::FORBIDDEN,
                "forbidden",
            )
            .await;
        }
        expect_error(
            cast.reader.delete(&path_of(id)).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        )
        .await;
    }

    // 404 先于 422 / 409:不存在、已删、同组织别人建的、别的组织的 —— 名字是空的、撞名的、好的都一样。
    let too_long = "x".repeat(101);
    let with_nul = "a\0b"; // Postgres 存不了,得在写之前挡住
    let out_of_reach = [
        (&cast.author, &missing),
        (&cast.author, &gone),
        (&cast.admin, &missing),
        (&cast.admin, &gone),
        (&cast.colleague, &mine),
        (&cast.outsider, &mine),
    ];
    for (client, id) in out_of_reach {
        for name in ["", too_long.as_str(), with_nul, "taken", "fine"] {
            expect_error(
                rename(client, id, name).await,
                StatusCode::NOT_FOUND,
                "not_found",
            )
            .await;
        }
        expect_error(
            client.delete(&path_of(id)).await,
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await;
    }

    // 够得着:422 先于 409;撞名 409。
    for client in [&cast.author, &cast.admin] {
        for name in ["", too_long.as_str(), with_nul] {
            let created = client.post_json(WIDGETS, &json!({ "name": name })).await;
            for refused in [created, rename(client, &mine, name).await] {
                expect_error(refused, StatusCode::UNPROCESSABLE_ENTITY, "validation").await;
            }
        }
        expect_error(
            rename(client, &mine, "taken").await,
            StatusCode::CONFLICT,
            "conflict",
        )
        .await;
    }

    // 以上全部被拒:那一行一个字段都没变。
    let after = expect_json(cast.author.get(&path_of(&mine)).await, StatusCode::OK).await;
    assert_eq!(after, before, "被拒的写不该碰到数据");

    // 放行的写:改成自己现在的名字、100 个字符整、管理员改别人的(创建人不变,修改人是管理员)。
    let longest = "x".repeat(100);
    for name in ["mine", longest.as_str()] {
        let widget = expect_json(rename(&cast.author, &mine, name).await, StatusCode::OK).await;
        assert_eq!(widget["name"], name);
    }
    let widget = expect_json(
        rename(&cast.admin, &mine, "renamed-by-admin").await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(widget["created_by"], json!(cast.author_id), "{widget}");
    assert_eq!(widget["updated_by"], json!(cast.admin_id), "{widget}");
    assert_eq!(widget["created_at"], before["created_at"], "{widget}");
    let read = expect_json(cast.author.get(&path_of(&mine)).await, StatusCode::OK).await;
    assert_eq!(read, widget, "PUT 返回的就是落库后的那一行");

    // 删除:第一次 204,之后 404(幂等);删掉的名字可以再用。
    expect(
        cast.admin.delete(&path_of(&mine)).await,
        StatusCode::NO_CONTENT,
    )
    .await;
    for client in [&cast.admin, &cast.author] {
        expect_error(
            client.delete(&path_of(&mine)).await,
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await;
    }
    create(&cast.colleague, "renamed-by-admin").await;
}

/// 一帧 SSE 拆成 (事件名, data 的 JSON)。
fn parse_frame(frame: &str) -> (String, Value) {
    let field = |name: &str| {
        frame
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or_else(|| panic!("帧里没有 {name}: {frame}"))
            .trim()
            .to_owned()
    };
    let data = serde_json::from_str(&field("data:")).unwrap();
    (field("event:"), data)
}

/// 事件只跟着成功的写走:被拒的写不发;顺序和写的顺序一样;删除事件带得出是谁建的(订阅侧靠它判能不能看)。
async fn events_follow_successful_writes(server: &TestServer) {
    let cast = Cast::new(server);
    let events = format!("{WIDGETS}/events");
    let mut admin_stream = cast.admin.get(&events).await.bytes_stream();
    let mut author_stream = cast.author.get(&events).await.bytes_stream();
    let (mut admin_buffer, mut author_buffer) = (String::new(), String::new());

    let taken = create(&cast.admin, "taken").await;
    let mine = create(&cast.author, "mine").await;
    for (client, name, status) in [
        (&cast.author, "", StatusCode::UNPROCESSABLE_ENTITY),
        (&cast.author, "taken", StatusCode::CONFLICT),
        (&cast.colleague, "pwned", StatusCode::NOT_FOUND),
        (&cast.outsider, "pwned", StatusCode::NOT_FOUND),
        (&cast.reader, "pwned", StatusCode::FORBIDDEN),
    ] {
        expect(rename(client, &mine, name).await, status).await;
    }
    for client in [&cast.colleague, &cast.outsider] {
        expect(client.delete(&path_of(&mine)).await, StatusCode::NOT_FOUND).await;
    }
    let renamed = expect_json(rename(&cast.author, &mine, "renamed").await, StatusCode::OK).await;
    expect(
        cast.admin.delete(&path_of(&mine)).await,
        StatusCode::NO_CONTENT,
    )
    .await;

    let deleted = json!({
        "type": "deleted",
        "tenant_id": cast.tenant,
        "id": mine,
        "created_by": cast.author_id,
    });
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.push(parse_frame(
            &next_sse_event(&mut admin_stream, &mut admin_buffer).await,
        ));
    }
    let names: Vec<&str> = seen.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["created", "created", "updated", "deleted"]);
    assert_eq!(seen[0].1["widget"]["id"], json!(taken));
    assert_eq!(seen[1].1["widget"]["id"], json!(mine));
    assert_eq!(seen[2].1["widget"], renamed);
    assert_eq!(seen[3].1, deleted);

    // 普通成员只收得到自己那一行的事件(管理员建的 taken 收不到),同一个顺序。
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(parse_frame(
            &next_sse_event(&mut author_stream, &mut author_buffer).await,
        ));
    }
    let names: Vec<&str> = seen.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["created", "updated", "deleted"]);
    assert_eq!(seen[0].1["widget"]["id"], json!(mine));
    assert_eq!(seen[2].1, deleted);
}

async fn total_at(client: &Client, endpoint: &str) -> Value {
    let body = expect_json(
        client.get(&format!("{WIDGETS}/{endpoint}")).await,
        StatusCode::OK,
    )
    .await;
    body["total"].clone()
}

/// 一页列表的 (条数, page_info)。
async fn list_page(client: &Client, query: &str) -> (usize, Value) {
    let body = expect_json(
        client.get(&format!("{WIDGETS}?{query}")).await,
        StatusCode::OK,
    )
    .await;
    let count = body["items"].as_array().unwrap().len();
    (count, body["page_info"].clone())
}

/// 空的、差一条满、刚好一页、多一条、刚好两页:列表的条数 / 总数 / 总页数,和四个计数接口,都对得上;
/// 越界的页是空的、总数照给;不要总数就不给。
async fn totals_agree_at_every_boundary(server: &TestServer) {
    let cast = Cast::new(server);
    // 别的组织、同组织的别人各有一行:前者谁也看不见,后者只进管理员看的总数。
    create(&cast.outsider, "elsewhere").await;
    create(&cast.colleague, "colleagues").await;

    let mut ids = Vec::new();
    for expected in [0_usize, 1, 4, 5, 6, 10, 11] {
        while ids.len() < expected {
            ids.push(create(&cast.author, &format!("w-{}", ids.len())).await);
        }
        for (client, visible) in [(&cast.author, expected), (&cast.admin, expected + 1)] {
            let pages = visible.div_ceil(5);
            for page in 1..=pages + 2 {
                let on_page = visible.saturating_sub((page - 1) * 5).min(5);
                let info = json!({"mode": "offset", "page": page, "size": 5,
                                  "total": visible, "total_pages": pages});
                for sort in ["", "&order=asc", "&sort_by=name", "&sort_by=name&order=asc"] {
                    let query = format!("page={page}&size=5{sort}");
                    assert_eq!(
                        list_page(client, &query).await,
                        (on_page, info.clone()),
                        "{visible} 行,{query}"
                    );
                }
                let query = format!("page={page}&size=5&with_total=false");
                let info = json!({"mode": "offset", "page": page, "size": 5,
                                  "total": null, "total_pages": null});
                assert_eq!(list_page(client, &query).await, (on_page, info), "{query}");
            }
        }
        assert_eq!(total_at(&cast.author, "my-count").await, expected);
        assert_eq!(total_at(&cast.author, "purge-preview").await, expected);
        assert_eq!(total_at(&cast.author, "stats").await, expected + 1);
        assert_eq!(total_at(&cast.author, "overview").await, expected + 1);
        assert_eq!(total_at(&cast.admin, "my-count").await, 0);
        assert_eq!(total_at(&cast.colleague, "my-count").await, 1);
        assert_eq!(total_at(&cast.outsider, "stats").await, 1);
    }

    // 删掉的马上不算;页码再大也只是空页。
    for id in &ids[..7] {
        expect(
            cast.author.delete(&path_of(id)).await,
            StatusCode::NO_CONTENT,
        )
        .await;
    }
    assert_eq!(total_at(&cast.author, "my-count").await, 4);
    assert_eq!(total_at(&cast.author, "stats").await, 5);
    let far = u64::MAX;
    let (count, info) = list_page(&cast.admin, &format!("page={far}&size=100")).await;
    assert_eq!((count, &info["total"]), (0, &json!(5)), "{info}");
}

/// 并发:同一个名字只有一个建得成、同一行只有一个删得掉,其余拿到 409 / 404;事后总数是对的。
async fn concurrent_writes_have_one_winner(server: &TestServer) {
    let cast = Cast::new(server);
    let body = json!({ "name": "contested" });
    let created = future::join_all((0..8).map(|_| cast.author.post_json(WIDGETS, &body))).await;
    let mut winner = None;
    for response in created {
        if response.status() == StatusCode::CREATED {
            let widget: Value = response.json().await.unwrap();
            assert!(winner.is_none(), "同名建成了两个");
            winner = Some(widget["id"].as_str().unwrap().to_owned());
        } else {
            expect_error(response, StatusCode::CONFLICT, "conflict").await;
        }
    }
    let contested = winner.expect("总得有一个建成");
    assert_eq!(total_at(&cast.author, "stats").await, 1);

    let path = path_of(&contested);
    let deleted = future::join_all((0..8).map(|_| cast.author.delete(&path))).await;
    let mut wins = 0;
    for response in deleted {
        if response.status() == StatusCode::NO_CONTENT {
            wins += 1;
        } else {
            expect_error(response, StatusCode::NOT_FOUND, "not_found").await;
        }
    }
    assert_eq!(wins, 1, "同一行只能删成一次");
    assert_eq!(total_at(&cast.author, "stats").await, 0);

    let names: Vec<Value> = (0..24)
        .map(|i| json!({ "name": format!("c-{i}") }))
        .collect();
    let created = future::join_all(
        names
            .iter()
            .map(|body| cast.author.post_json(WIDGETS, body)),
    )
    .await;
    for response in created {
        expect(response, StatusCode::CREATED).await;
    }
    assert_eq!(total_at(&cast.author, "stats").await, 24);
    assert_eq!(total_at(&cast.author, "my-count").await, 24);
}

// ── 入口 1:内存(零 DB)──
async fn memory_server() -> TestServer {
    serve_with(
        Arc::new(InMemoryWidgetRepo::new()),
        Arc::new(MemoryEventBus::new()),
    )
    .await
}

#[tokio::test]
async fn memory_writes_are_checked_in_order() {
    writes_are_checked_in_order(&memory_server().await).await;
}

#[tokio::test]
async fn memory_events_follow_successful_writes() {
    events_follow_successful_writes(&memory_server().await).await;
}

#[tokio::test]
async fn memory_totals_agree_at_every_boundary() {
    totals_agree_at_every_boundary(&memory_server().await).await;
}

#[tokio::test]
async fn memory_concurrent_writes_have_one_winner() {
    concurrent_writes_have_one_winner(&memory_server().await).await;
}

// ── 入口 2:PG(需 --features pg-conformance;运行时账号连临时库,RLS 真的生效)──
#[cfg(feature = "pg-conformance")]
mod pg {
    use baserust::features::widget::{BrokerEventBus, PgWidgetRepo};
    use sqlx::PgPool;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::support;

    /// 一个 widget 数据、事件都走 PG 的服务。
    struct PgServer {
        server: TestServer,
        runtime_pool: PgPool,
        /// 收 widget 事件的后台任务和它的关停信号。
        receiving: JoinHandle<()>,
        shutdown: watch::Sender<bool>,
    }

    impl PgServer {
        /// 临时库建好 app schema,起服务。
        async fn start(pool: &PgPool) -> Self {
            support::bootstrap_app_schema(pool)
                .await
                .expect("bootstrap app schema + 跑 migrations/app");
            let runtime_pool = support::runtime_pool(pool)
                .await
                .expect("运行时账号连临时库");
            let events = Arc::new(BrokerEventBus::new_with_postgres(runtime_pool.clone()));
            let (shutdown, receiver) = watch::channel(false);
            let receiving = tokio::spawn(events.clone().run(receiver));
            let repo = Arc::new(PgWidgetRepo::new(runtime_pool.clone()));
            Self {
                server: serve_with(repo, events).await,
                runtime_pool,
                receiving,
                shutdown,
            }
        }

        /// 收尾:断开全部连接,sqlx 才删得掉这个临时库。
        async fn stop(self) {
            self.shutdown.send(true).unwrap();
            self.receiving.await.unwrap();
            self.runtime_pool.close().await;
        }
    }

    #[sqlx::test(migrations = false)]
    async fn pg_writes_are_checked_in_order(pool: PgPool) {
        let pg = PgServer::start(&pool).await;
        writes_are_checked_in_order(&pg.server).await;
        pg.stop().await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_events_follow_successful_writes(pool: PgPool) {
        let pg = PgServer::start(&pool).await;
        events_follow_successful_writes(&pg.server).await;
        pg.stop().await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_totals_agree_at_every_boundary(pool: PgPool) {
        let pg = PgServer::start(&pool).await;
        totals_agree_at_every_boundary(&pg.server).await;
        pg.stop().await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_concurrent_writes_have_one_winner(pool: PgPool) {
        let pg = PgServer::start(&pool).await;
        concurrent_writes_have_one_winner(&pg.server).await;
        pg.stop().await;
    }
}
