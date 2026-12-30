//! WidgetRepo 契约一致性:**同一批断言对 InMemoryWidgetRepo 与 PgWidgetRepo 各跑一遍**,
//! 钉死两实现的行为 parity —— 软删过滤 / 排序 / keyset / offset / with_total / 幂等 / 审计字段透传 / **租户隔离**。
//! "内存绿不保证 PG 绿"的漂移,全靠这一套契约抓。
//!
//! 内存入口:默认 `cargo test` 就跑(零 DB)。
//! PG 入口:`cargo test --features pg-conformance`(DATABASE_URL 连 app_owner 建库迁移、仓储走运行时账号 app;用 `just test-pg`)。

use baserust::features::widget::model::Widget;
use baserust::features::widget::{WidgetRepo, WidgetSortField};
use baserust::kernel::app_error::AppError;
use baserust::kernel::pagination::{CursorAnchor, PageInfo, PageParams};
use baserust::kernel::sort_order::SortOrder;
use baserust::kernel::tenant_id::TenantId;
use futures_util::future;
use uuid::Uuid;

/// 契约唯一真相源。内存与 PG 都调它 —— 加实现/加断言只改这一处。
/// 只断言顺序·相对关系(updated_at >= created_at)·可见性,绝不断言绝对时间戳
/// (PG `now()` ≠ memory `now_utc()`,断绝对值必假漂移)。
/// 每个契约用自己的新租户:数据互不干扰,顺带证明「别的租户的行不进本租户的列表 / total」。
fn fresh_tenant() -> TenantId {
    TenantId::try_new(Uuid::now_v7()).unwrap()
}

fn offset_all() -> PageParams {
    PageParams::Offset {
        page: 1,
        size: 100,
        with_total: true,
    }
}

/// **租户隔离契约**(spec §4.4 / §4.9):每个方法只在传入的租户里读写。内存实现靠这个参数过滤(唯一防线),
/// PG 实现靠 `tenant_id = $1` + RLS(运行时账号跑,RLS 真生效)。两边同一份断言。
async fn tenant_isolation(repo: &dyn WidgetRepo) {
    let tenant_a = fresh_tenant();
    let tenant_b = fresh_tenant();
    let widget_a = repo
        .create(tenant_a, "shared".into(), Some("ua".into()))
        .await
        .unwrap();

    // ── 名字唯一只在租户内:别的租户可以同名;同租户重名仍 Conflict ──
    let widget_b = repo
        .create(tenant_b, "shared".into(), Some("ub".into()))
        .await
        .expect("别的租户里同名应可建");
    assert!(matches!(
        repo.create(tenant_b, "shared".into(), None).await,
        Err(AppError::Conflict(_))
    ));

    // ── 按 id 取 / 改 / 删别的租户的行 → NotFound(不泄露存在),原行不动 ──
    assert!(matches!(
        repo.get(tenant_b, widget_a.id).await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        repo.update(tenant_b, widget_a.id, None, "pwned".into(), None)
            .await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        repo.soft_delete(tenant_b, widget_a.id, None, None).await,
        Err(AppError::NotFound)
    ));
    let still = repo.get(tenant_a, widget_a.id).await.unwrap();
    assert_eq!(still.name, "shared");
    assert_eq!(
        still.updated_by.as_deref(),
        Some("ua"),
        "别的租户的写不该碰到它"
    );

    // ── 改名撞名也只看本租户:B 里有 only-b,A 的行改叫 only-b 不冲突 ──
    repo.create(tenant_b, "only-b".into(), None).await.unwrap();
    assert_eq!(
        repo.update(tenant_a, widget_a.id, None, "only-b".into(), None)
            .await
            .expect("别的租户的名字不算撞名")
            .name,
        "only-b"
    );

    // ── 列表 / total 只含本租户(offset 与 cursor 都是)──
    let page_a = repo
        .list(
            tenant_a,
            &offset_all(),
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        page_a.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        vec![widget_a.id]
    );
    assert!(matches!(
        page_a.page_info,
        PageInfo::Offset { total: Some(1), .. }
    ));
    let page_b = repo
        .list(
            tenant_b,
            &offset_all(),
            None,
            WidgetSortField::Name,
            SortOrder::Asc,
        )
        .await
        .unwrap();
    assert_eq!(
        page_b
            .items
            .iter()
            .map(|w| w.name.as_str())
            .collect::<Vec<_>>(),
        vec!["only-b", "shared"]
    );
    assert!(page_b.items.iter().all(|w| w.id != widget_a.id));
    let cursor_page = repo
        .list(
            tenant_a,
            &PageParams::Cursor {
                after: None,
                limit: 10,
            },
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        cursor_page.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        vec![widget_a.id]
    );
    // owner 过滤叠在租户之上:B 里 ub 建的那行,在 A 里按 ub 过滤也是空
    let by_ub = repo
        .list(
            tenant_a,
            &offset_all(),
            Some("ub"),
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert!(by_ub.items.is_empty());

    // ── cursor 锚点是别的租户的行 → BadRequest(不是本租户发出的 cursor,同伪造)──
    assert!(matches!(
        repo.list(
            tenant_a,
            &PageParams::Cursor {
                after: Some(CursorAnchor::new(widget_b.id)),
                limit: 2
            },
            None,
            WidgetSortField::Name,
            SortOrder::Asc,
        )
        .await,
        Err(AppError::BadRequest(_))
    ));

    // ── 父子事务:tag 跟父行同租户;别的租户读不到 tag;同名父行在别的租户照样能建 ──
    let tagged = repo
        .create_with_tags(tenant_a, "tagged".into(), vec!["x".into()], None)
        .await
        .unwrap();
    assert_eq!(
        repo.tags_of(tenant_a, tagged.id).await.unwrap(),
        vec!["x".to_owned()]
    );
    assert!(repo.tags_of(tenant_b, tagged.id).await.unwrap().is_empty());
    repo.create_with_tags(tenant_b, "tagged".into(), vec!["x".into()], None)
        .await
        .expect("别的租户里同名父行 + 同 label 应可建");
}

async fn widget_repo_contract(repo: &dyn WidgetRepo, tenant: TenantId) {
    // ── create:审计字段透传(created_by = updated_by = by)──
    let alpha = repo
        .create(tenant, "alpha".into(), Some("tester".into()))
        .await
        .unwrap();
    assert_eq!(alpha.created_by.as_deref(), Some("tester"));
    assert_eq!(alpha.updated_by.as_deref(), Some("tester"));

    // ── get 回环 + 不存在 → NotFound ──
    assert_eq!(repo.get(tenant, alpha.id).await.unwrap().name, "alpha");
    assert!(matches!(
        repo.get(tenant, Uuid::now_v7()).await,
        Err(AppError::NotFound)
    ));

    // 再造两行(uuid v7 单调递增:a.id < b.id < c.id)
    let bravo = repo.create(tenant, "bravo".into(), None).await.unwrap();
    let charlie = repo.create(tenant, "charlie".into(), None).await.unwrap();

    // ── offset:ORDER BY id DESC,with_total 计存活数 ──
    let first_page = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 1,
                size: 2,
                with_total: true,
            },
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        first_page.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        vec![charlie.id, bravo.id]
    );
    assert!(matches!(
        first_page.page_info,
        PageInfo::Offset { total: Some(3), .. }
    ));
    let second_page = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 2,
                size: 2,
                with_total: false,
            },
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        second_page.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        vec![alpha.id]
    );

    // ── cursor keyset:首页 has_more,next_after 作锚点续翻 ──
    let cursor1 = repo
        .list(
            tenant,
            &PageParams::Cursor {
                after: None,
                limit: 2,
            },
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        cursor1.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        vec![charlie.id, bravo.id]
    );
    let next = match cursor1.page_info {
        PageInfo::Cursor {
            has_more,
            next_after,
            ..
        } => {
            assert!(has_more);
            next_after.unwrap()
        }
        PageInfo::Offset { .. } => panic!("应是 cursor 模式"),
    };
    let cursor2 = repo
        .list(
            tenant,
            &PageParams::Cursor {
                after: Some(next),
                limit: 2,
            },
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        cursor2.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        vec![alpha.id]
    );
    assert!(matches!(
        cursor2.page_info,
        PageInfo::Cursor {
            has_more: false,
            ..
        }
    ));

    // ── ownership 过滤:owner=Some 只列该 created_by 的行,total 也按 owner 算(memory↔PG parity)──
    let mine = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 1,
                size: 50,
                with_total: true,
            },
            Some("tester"), // a 的 created_by;b/c 是 None
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        mine.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        vec![alpha.id]
    );
    assert!(matches!(
        mine.page_info,
        PageInfo::Offset { total: Some(1), .. }
    ));

    // ── update:改名 + updated_by + updated_at 推进;软删行不可改 ──
    let updated = repo
        .update(
            tenant,
            alpha.id,
            None,
            "alpha2".into(),
            Some("editor".into()),
        )
        .await
        .unwrap();
    assert_eq!(updated.name, "alpha2");
    assert_eq!(updated.updated_by.as_deref(), Some("editor"));
    assert!(updated.updated_at >= updated.created_at); // 触发器 / now_utc() 都须满足

    // ── soft_delete 幂等 + 软删后不可见 ──
    repo.soft_delete(tenant, alpha.id, None, None)
        .await
        .unwrap();
    assert!(matches!(
        repo.get(tenant, alpha.id).await,
        Err(AppError::NotFound)
    ));
    assert!(matches!(
        repo.soft_delete(tenant, alpha.id, None, None).await,
        Err(AppError::NotFound)
    )); // 二次删幂等
    assert!(matches!(
        repo.update(tenant, alpha.id, None, "x".into(), None).await,
        Err(AppError::NotFound)
    )); // 改软删行
    let after = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 1,
                size: 50,
                with_total: true,
            },
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert!(after.items.iter().all(|w| w.id != alpha.id)); // list 不含软删行
    assert!(matches!(
        after.page_info,
        PageInfo::Offset { total: Some(2), .. }
    ));

    // ── name 存活行内唯一 → DB 约束违例下钻成 Conflict(409),memory↔PG parity ──
    // 此刻存活:b(bravo)、c(charlie);a(alpha2)已软删。
    assert!(
        matches!(
            repo.create(tenant, "bravo".into(), None).await,
            Err(AppError::Conflict(_))
        ),
        "重名 create 应 Conflict"
    );
    assert!(
        matches!(
            repo.update(tenant, charlie.id, None, "bravo".into(), None)
                .await,
            Err(AppError::Conflict(_))
        ),
        "改名撞已有存活名应 Conflict"
    );
    // a 此前叫 alpha2 且已软删 → 同名可被新行复用(部分唯一索引 WHERE deleted_at IS NULL)。
    repo.create(tenant, "alpha2".into(), None)
        .await
        .expect("软删行的名字应可复用");

    // NotFound 先于 Conflict:对已软删的 a 改成**存活名**(bravo)→ NotFound,不因撞名变 Conflict。
    // (PG 靠 WHERE deleted_at IS NULL 不命中软删行;memory 须先判存活再判唯一 —— 此用例钉死该顺序。)
    assert!(
        matches!(
            repo.update(tenant, alpha.id, None, "bravo".into(), None)
                .await,
            Err(AppError::NotFound)
        ),
        "软删行 + 撞存活名应 NotFound(先判存活,再判唯一)"
    );
    // self-rename no-op:改成自己当前的名 → Ok 且名不变(唯一检查须排己 r.id != id,不误判 Conflict)。
    let same = repo
        .update(tenant, charlie.id, None, "charlie".into(), None)
        .await
        .expect("改成自己当前的名应 Ok(no-op rename)");
    assert_eq!(same.name, "charlie");

    // ── 父子双表事务:全有或全无(单条语句演示不出的东西)──
    // 成功:一笔里建 widget(父)+ 2 个 tag(子),回读 tag(label 升序)。
    let tagged = repo
        .create_with_tags(
            tenant,
            "tx-ok".into(),
            vec!["red".into(), "blue".into()],
            Some("u".into()),
        )
        .await
        .unwrap();
    assert_eq!(
        repo.tags_of(tenant, tagged.id).await.unwrap(),
        vec!["blue".to_owned(), "red".to_owned()]
    );
    assert_eq!(repo.get(tenant, tagged.id).await.unwrap().name, "tx-ok");

    // **原子性**:批内重复 label → 子表 (widget_id,label) 唯一违例 → 整笔回滚,**widget 父行也不该存在**。
    // PG:父先插、子失败 → ROLLBACK 撤掉父;memory:先校验后落盘 → 父根本没插。两者外部都是"全有或全无"。
    let before = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 1,
                size: 50,
                with_total: true,
            },
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert!(matches!(
        repo.create_with_tags(
            tenant,
            "tx-rollback".into(),
            vec!["dup".into(), "dup".into()],
            None
        )
        .await,
        Err(AppError::Conflict(_))
    ));
    let after = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 1,
                size: 50,
                with_total: true,
            },
            None,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        before.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        after.items.iter().map(|w| w.id).collect::<Vec<_>>(),
        "事务失败必须全回滚:widget 父行不该出现"
    );

    // ── name 排序 parity:大小写混排必须字节序(PG COLLATE "C" == 内存 str::cmp)。否则 locale
    //    collation(en_US.utf8 等)会把 "apple" 排到 "Banana" 前,内存↔PG 分叉。──
    repo.create(tenant, "Banana".into(), None).await.unwrap();
    repo.create(tenant, "apple".into(), None).await.unwrap();
    let by_name = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 1,
                size: 100,
                with_total: false,
            },
            None,
            WidgetSortField::Name,
            SortOrder::Asc,
        )
        .await
        .unwrap();
    let names: Vec<&str> = by_name.items.iter().map(|w| w.name.as_str()).collect();
    let banana_index = names.iter().position(|n| *n == "Banana").unwrap();
    let apple_index = names.iter().position(|n| *n == "apple").unwrap();
    assert!(
        banana_index < apple_index,
        "name 排序必须字节序('B'=66 < 'a'=97 → Banana 在 apple 前),实际: {names:?}"
    );

    // ── cursor keyset 按 **name**(非 id 键的样例):(name, id) 复合 keyset ──
    // 此刻 name 字节序与创建序(id 序)完全不同 —— 实现若偷偷按 id 翻,下面的拼接必然对不上。
    // 期望序取自 offset 同 sort(它的 collation 口径刚在上面钉过)。
    let expected: Vec<String> = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 1,
                size: 100,
                with_total: false,
            },
            None,
            WidgetSortField::Name,
            SortOrder::Asc,
        )
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|w| w.name)
        .collect();
    assert!(expected.len() >= 5, "样本太少,测不出 keyset 翻页");

    // 逐页拼接必须**逐位**等于 offset 全量。上限保护:漏掉严格不等会翻不完(否则死循环挂 CI)。
    let mut got: Vec<String> = Vec::new();
    let mut after: Option<CursorAnchor> = None;
    let mut done = false;
    for _ in 0..expected.len() + 2 {
        let page = repo
            .list(
                tenant,
                &PageParams::Cursor { after, limit: 2 },
                None,
                WidgetSortField::Name,
                SortOrder::Asc,
            )
            .await
            .unwrap();
        got.extend(page.items.iter().map(|w| w.name.clone()));
        match page.page_info {
            PageInfo::Cursor {
                next_after: Some(anchor),
                ..
            } => after = Some(anchor),
            PageInfo::Cursor { .. } => {
                done = true;
                break;
            }
            PageInfo::Offset { .. } => panic!("应是 cursor 模式"),
        }
    }
    assert!(
        done,
        "cursor 翻页未在有限页内结束(keyset 谓词可能漏了严格不等)"
    );
    assert_eq!(
        got, expected,
        "cursor 按 name 翻页拼接须等于 offset 全量同序"
    );

    // 方向跟随 `order`(不是恒 desc):desc 首条 = name 最大者。
    let desc1 = repo
        .list(
            tenant,
            &PageParams::Cursor {
                after: None,
                limit: 1,
            },
            None,
            WidgetSortField::Name,
            SortOrder::Desc,
        )
        .await
        .unwrap();
    assert_eq!(desc1.items[0].name, *expected.last().unwrap());

    // 锚点行不存在(伪造 / 别的表的 cursor)→ BadRequest,与 decode 失败同口径。
    // **仅非 id 键如此**:`CreatedAt` 复用 v7 id 直接比较,不读锚点,伪造 cursor 只会翻到空页。
    assert!(
        matches!(
            repo.list(
                tenant,
                &PageParams::Cursor {
                    after: Some(CursorAnchor::new(Uuid::now_v7())),
                    limit: 2
                },
                None,
                WidgetSortField::Name,
                SortOrder::Asc,
            )
            .await,
            Err(AppError::BadRequest(_))
        ),
        "锚点不存在的 cursor 应 400"
    );

    // 锚点行在翻页途中被**软删**:后续页仍要翻得下去(锚点查询不过滤软删,软删行还在表里)。
    let first = repo
        .list(
            tenant,
            &PageParams::Cursor {
                after: None,
                limit: 1,
            },
            None,
            WidgetSortField::Name,
            SortOrder::Asc,
        )
        .await
        .unwrap();
    let anchor_cursor = match first.page_info {
        PageInfo::Cursor {
            next_after: Some(anchor),
            ..
        } => anchor,
        _ => panic!("首页之后应还有下一页"),
    };
    repo.soft_delete(tenant, first.items[0].id, None, None)
        .await
        .unwrap();
    let next = repo
        .list(
            tenant,
            &PageParams::Cursor {
                after: Some(anchor_cursor),
                limit: 1,
            },
            None,
            WidgetSortField::Name,
            SortOrder::Asc,
        )
        .await
        .unwrap();
    assert_eq!(
        next.items[0].name, expected[1],
        "锚点被软删后仍应从它之后继续翻"
    );
}

/// 列表的四种排法(两个排序字段 × 两个方向)。
const SORTS: [(WidgetSortField, SortOrder); 4] = [
    (WidgetSortField::CreatedAt, SortOrder::Desc),
    (WidgetSortField::CreatedAt, SortOrder::Asc),
    (WidgetSortField::Name, SortOrder::Desc),
    (WidgetSortField::Name, SortOrder::Asc),
];

/// 参照答案:把活着的行放在内存里,按同样的口径过滤、排序。
fn expected_rows(
    alive: &[Widget],
    owner: Option<&str>,
    (sort_by, order): (WidgetSortField, SortOrder),
) -> Vec<Widget> {
    let mut rows: Vec<Widget> = alive
        .iter()
        .filter(|widget| owner.is_none_or(|owner| widget.created_by.as_deref() == Some(owner)))
        .cloned()
        .collect();
    rows.sort_by(|left, right| {
        let key = match sort_by {
            WidgetSortField::CreatedAt => left.created_at.cmp(&right.created_at),
            WidgetSortField::Name => left.name.cmp(&right.name),
        };
        let ascending = key.then_with(|| left.id.cmp(&right.id));
        match order {
            SortOrder::Asc => ascending,
            SortOrder::Desc => ascending.reverse(),
        }
    });
    rows
}

/// **每一页都和参照一致**:每种排序 × 两个方向 × 有没有创建人过滤 × 各种页大小(1 条、除不尽、差一条满、刚好一页、
/// 多一条、一页装下还有余),从第一页翻到越界两页 —— 行(逐字段)、顺序、总数、总页数都对。cursor 逐页走完也是同一个序列。
/// 怎么数总数、从哪头扫、分几步取,都不许看出差别。
async fn every_page_matches_the_reference(repo: &dyn WidgetRepo) {
    let tenant = fresh_tenant();
    repo.create(fresh_tenant(), "别的组织的行".into(), Some("u1".into()))
        .await
        .unwrap();
    // 名字的顺序和创建的顺序错开;大小写、中文、带重音的都有(按字节序排)。
    let names = [
        "m-07", "Banana", "m-03", "apple", "苹果", "m-11", "Äpfel", "m-01", "zebra", "m-05", "Zoo",
        "m-09", "香蕉", "m-02", "a", "m-10", "A", "m-04", "~", "m-08", "0", "m-06", "é",
    ];
    let mut alive = Vec::new();
    for (i, name) in names.into_iter().enumerate() {
        let owner = ["u1", "u1", "u2"][i % 3];
        let widget = repo
            .create(tenant, name.into(), Some(owner.into()))
            .await
            .unwrap();
        alive.push(widget);
    }
    // 三行软删(头、尾、中间各一):哪一页、哪个总数里都不该有。
    for i in [22, 9, 0] {
        let widget = alive.remove(i);
        repo.soft_delete(tenant, widget.id, None, None)
            .await
            .unwrap();
    }

    for owner in [None, Some("u1"), Some("u2"), Some("没建过的人")] {
        for sort in SORTS {
            let expected = expected_rows(&alive, owner, sort);
            let len = expected.len();
            let mut sizes = vec![1, 3, len.saturating_sub(1), len, len + 1, 100];
            sizes.retain(|size| *size > 0);
            sizes.dedup();
            for size in sizes {
                for page in 1..=len.div_ceil(size) + 2 {
                    for with_total in [true, false] {
                        let got = repo
                            .list(
                                tenant,
                                &PageParams::Offset {
                                    page: page as u64,
                                    size: size as u64,
                                    with_total,
                                },
                                owner,
                                sort.0,
                                sort.1,
                            )
                            .await
                            .unwrap();
                        let context = format!("{owner:?} {sort:?} page={page} size={size}");
                        let rows: Vec<Widget> = expected
                            .iter()
                            .skip((page - 1) * size)
                            .take(size)
                            .cloned()
                            .collect();
                        assert_eq!(got.items, rows, "{context}");
                        let info = PageInfo::Offset {
                            page: page as u64,
                            size: size as u64,
                            total: with_total.then_some(len as u64),
                            total_pages: with_total.then_some(len.div_ceil(size) as u64),
                        };
                        assert_eq!(got.page_info, info, "{context}");
                    }
                }
            }
            for limit in [1, 3, len.max(1), 100] {
                let walked = walk_cursor(repo, tenant, owner, sort, limit as u64).await;
                assert_eq!(walked, expected, "cursor {owner:?} {sort:?} limit={limit}");
            }
        }
    }
}

/// 用 cursor 从头翻到尾,拼成一串。翻不完(漏了严格不等)就 panic,不挂死。
async fn walk_cursor(
    repo: &dyn WidgetRepo,
    tenant: TenantId,
    owner: Option<&str>,
    (sort_by, order): (WidgetSortField, SortOrder),
    limit: u64,
) -> Vec<Widget> {
    let mut rows = Vec::new();
    let mut after = None;
    for _ in 0..100 {
        let page = repo
            .list(
                tenant,
                &PageParams::Cursor { after, limit },
                owner,
                sort_by,
                order,
            )
            .await
            .unwrap();
        rows.extend(page.items);
        match page.page_info {
            PageInfo::Cursor {
                next_after: Some(anchor),
                ..
            } => after = Some(anchor),
            PageInfo::Cursor { .. } => return rows,
            PageInfo::Offset { .. } => panic!("应是 cursor 模式"),
        }
    }
    panic!("cursor 翻不到头:{sort_by:?} {order:?} limit={limit}");
}

/// 列表给出的总数。每页 1 条:只要有行,这一页就是满的,总数不可能从这一页推出来。`count` 要给出同一个数。
async fn total_of(repo: &dyn WidgetRepo, tenant: TenantId, owner: Option<&str>) -> u64 {
    let page = repo
        .list(
            tenant,
            &PageParams::Offset {
                page: 1,
                size: 1,
                with_total: true,
            },
            owner,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    let PageInfo::Offset {
        total: Some(total), ..
    } = page.page_info
    else {
        panic!("要了总数却没有:{:?}", page.page_info);
    };
    assert_eq!(repo.count(tenant, owner).await.unwrap(), total, "count");
    total
}

/// **总数跟着每一次写走**:建、带标签建、删会动它;改名、撞名、整笔回滚、够不着的行、重复删都不动它。
async fn totals_follow_every_write(repo: &dyn WidgetRepo) {
    let (tenant, elsewhere) = (fresh_tenant(), fresh_tenant());
    let theirs = repo
        .create(elsewhere, "theirs".into(), Some("u1".into()))
        .await
        .unwrap();
    let totals = async || {
        assert_eq!(total_of(repo, elsewhere, None).await, 1, "别的组织不受影响");
        (
            total_of(repo, tenant, None).await,
            total_of(repo, tenant, Some("u1")).await,
        )
    };

    assert_eq!(totals().await, (0, 0), "从没写过的组织");
    let a = repo
        .create(tenant, "a".into(), Some("u1".into()))
        .await
        .unwrap();
    assert_eq!(totals().await, (1, 1));
    let b = repo.create(tenant, "b".into(), None).await.unwrap();
    assert_eq!(totals().await, (2, 1));
    let labels = || vec!["x".to_owned(), "y".to_owned()];
    repo.create_with_tags(tenant, "c".into(), labels(), Some("u1".into()))
        .await
        .unwrap();
    assert_eq!(totals().await, (3, 2));

    // 都不改变「有几行活着」。
    assert!(repo.create(tenant, "a".into(), None).await.is_err());
    let duplicated = vec!["x".to_owned(), "x".to_owned()];
    assert!(
        repo.create_with_tags(tenant, "d".into(), duplicated, None)
            .await
            .is_err()
    );
    repo.update(tenant, a.id, None, "a2".into(), None)
        .await
        .unwrap();
    assert!(
        repo.update(tenant, b.id, None, "a2".into(), None)
            .await
            .is_err()
    );
    assert!(
        repo.soft_delete(tenant, theirs.id, None, None)
            .await
            .is_err()
    );
    assert_eq!(totals().await, (3, 2));

    repo.soft_delete(tenant, a.id, None, None).await.unwrap();
    assert_eq!(totals().await, (2, 1));
    assert!(repo.soft_delete(tenant, a.id, None, None).await.is_err());
    assert_eq!(totals().await, (2, 1), "删过的再删不能再减一次");
    repo.create(tenant, "a2".into(), Some("u1".into()))
        .await
        .expect("删掉的名字可以再用");
    assert_eq!(totals().await, (3, 2));
}

/// **写侧数据所有权在写语句里判**:`owner = Some(id)` 只动得了 TA 创建的行。别人的、没有创建人的一律 NotFound —— 先于撞名,
/// 而且那一行一个字段都不变、总数不变。删除把被删的行带回来(删后读不到,事件要靠它知道是谁建的)。
async fn writes_respect_the_owner(repo: &dyn WidgetRepo) {
    let tenant = fresh_tenant();
    let create = async |name: &str, by: Option<&str>| {
        repo.create(tenant, name.into(), by.map(str::to_owned))
            .await
            .unwrap()
    };
    let mine = create("mine", Some("me")).await;
    let theirs = create("theirs", Some("them")).await;
    let nobodys = create("nobodys", None).await;

    for widget in [&theirs, &nobodys] {
        for name in ["free", "mine"] {
            let refused = repo
                .update(
                    tenant,
                    widget.id,
                    Some("me"),
                    name.into(),
                    Some("me".into()),
                )
                .await;
            assert!(matches!(refused, Err(AppError::NotFound)), "{refused:?}");
        }
        let refused = repo
            .soft_delete(tenant, widget.id, Some("me"), Some("me".into()))
            .await;
        assert!(matches!(refused, Err(AppError::NotFound)), "{refused:?}");
        assert_eq!(repo.get(tenant, widget.id).await.unwrap(), *widget);
    }
    assert_eq!(total_of(repo, tenant, None).await, 3);

    // 自己的:照常改、照常撞名、照常删。
    let taken = repo
        .update(tenant, mine.id, Some("me"), "theirs".into(), None)
        .await;
    assert!(matches!(taken, Err(AppError::Conflict(_))), "{taken:?}");
    let renamed = repo
        .update(
            tenant,
            mine.id,
            Some("me"),
            "mine2".into(),
            Some("me".into()),
        )
        .await
        .unwrap();
    assert_eq!(renamed.name, "mine2");
    let deleted = repo
        .soft_delete(tenant, mine.id, Some("me"), Some("me too".into()))
        .await
        .unwrap();
    assert_eq!((deleted.id, deleted.name.as_str()), (mine.id, "mine2"));
    assert_eq!(deleted.created_by.as_deref(), Some("me"));
    assert_eq!(deleted.updated_by.as_deref(), Some("me too"));
    let again = repo.soft_delete(tenant, mine.id, Some("me"), None).await;
    assert!(matches!(again, Err(AppError::NotFound)), "{again:?}");
    // `None` = 不限创建人(有 write:all 的角色)。
    repo.soft_delete(tenant, theirs.id, None, None)
        .await
        .unwrap();
    assert_eq!(total_of(repo, tenant, None).await, 1);
}

/// **并发写之后总数是准的**:同一个组织里 8 个写入者交错地建、改、删,不丢不重;同一行只删得掉一次。
async fn totals_are_exact_after_concurrent_writes(repo: &dyn WidgetRepo) {
    const WRITERS: usize = 8;
    const ROWS: usize = 12;
    let tenant = fresh_tenant();
    let contested = repo.create(tenant, "contested".into(), None).await.unwrap();
    let writers = (0..WRITERS).map(|writer| async move {
        let owner = format!("u{writer}");
        for i in 0..ROWS {
            let name = format!("{writer}-{i}");
            let widget = repo
                .create(tenant, name.clone(), Some(owner.clone()))
                .await
                .unwrap();
            if i % 4 == 0 {
                repo.update(tenant, widget.id, None, format!("{name}-renamed"), None)
                    .await
                    .unwrap();
            }
            if i % 3 == 0 {
                repo.soft_delete(tenant, widget.id, None, None)
                    .await
                    .unwrap();
            }
        }
        repo.soft_delete(tenant, contested.id, None, None)
            .await
            .is_ok()
    });
    let won = future::join_all(writers).await;
    assert_eq!(
        won.into_iter().filter(|won| *won).count(),
        1,
        "同一行只能删成一次"
    );

    let alive = (ROWS - ROWS.div_ceil(3)) as u64;
    assert_eq!(
        total_of(repo, tenant, None).await,
        alive * WRITERS as u64,
        "本组织的总数"
    );
    for writer in 0..WRITERS {
        let owner = format!("u{writer}");
        assert_eq!(total_of(repo, tenant, Some(&owner)).await, alive, "{owner}");
    }
}

// ── 入口 1:内存(零 DB,默认 cargo test 就编译+跑)──
#[tokio::test]
async fn memory_satisfies_widget_contract() {
    use baserust::features::widget::InMemoryWidgetRepo;
    widget_repo_contract(&InMemoryWidgetRepo::new(), fresh_tenant()).await;
}

#[tokio::test]
async fn memory_tenant_isolation() {
    use baserust::features::widget::InMemoryWidgetRepo;
    tenant_isolation(&InMemoryWidgetRepo::new()).await;
}

#[tokio::test]
async fn memory_every_page_matches_the_reference() {
    use baserust::features::widget::InMemoryWidgetRepo;
    every_page_matches_the_reference(&InMemoryWidgetRepo::new()).await;
}

#[tokio::test]
async fn memory_totals_follow_every_write() {
    use baserust::features::widget::InMemoryWidgetRepo;
    totals_follow_every_write(&InMemoryWidgetRepo::new()).await;
}

#[tokio::test]
async fn memory_writes_respect_the_owner() {
    use baserust::features::widget::InMemoryWidgetRepo;
    writes_respect_the_owner(&InMemoryWidgetRepo::new()).await;
}

#[tokio::test]
async fn memory_totals_are_exact_after_concurrent_writes() {
    use baserust::features::widget::InMemoryWidgetRepo;
    totals_are_exact_after_concurrent_writes(&InMemoryWidgetRepo::new()).await;
}

// ── 入口 2:PG(需 --features pg-conformance + DATABASE_URL 连 app_owner + 跑着的 pg;仓储走运行时账号)──
// support 由分组根 tests/conformance.rs 声明一次(tests/support/mod.rs),这里引进来给 mod pg 用。
#[cfg(feature = "pg-conformance")]
use crate::support;

#[cfg(feature = "pg-conformance")]
mod pg {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use baserust::features::widget::PgWidgetRepo;
    use baserust::infra::pg;
    use baserust::kernel::pagination::Page;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use sqlx::{AssertSqlSafe, PgPool};
    use tokio::time;

    /// 临时库建好 app schema,返回运行时账号的连接池(非 owner,RLS 真的生效)。
    async fn bootstrap(pool: &PgPool) -> PgPool {
        support::bootstrap_app_schema(pool)
            .await
            .expect("bootstrap app schema + 跑 migrations/app");
        support::runtime_pool(pool)
            .await
            .expect("运行时账号连临时库")
    }

    #[sqlx::test(migrations = false)]
    async fn pg_every_page_matches_the_reference(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        every_page_matches_the_reference(&PgWidgetRepo::new(runtime_pool.clone())).await;
        runtime_pool.close().await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_totals_follow_every_write(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        totals_follow_every_write(&PgWidgetRepo::new(runtime_pool.clone())).await;
        runtime_pool.close().await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_writes_respect_the_owner(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        writes_respect_the_owner(&PgWidgetRepo::new(runtime_pool.clone())).await;
        runtime_pool.close().await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_totals_are_exact_after_concurrent_writes(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        totals_are_exact_after_concurrent_writes(&PgWidgetRepo::new(runtime_pool.clone())).await;
        runtime_pool.close().await;
    }

    /// 一条语句给 `tenant` 导入 `rows` 行:u1 建 3/4、u2 建 1/4,每 13 行有 1 行是已删的。创建时刻成批相同,次序全靠 id 定。
    async fn import(pool: &PgPool, tenant: TenantId, rows: i32) {
        sqlx::query(
            "insert into widgets (tenant_id, id, name, created_by, created_at, deleted_at) \
             select $1, gen_random_uuid(), md5(n::text), case when n % 4 = 0 then 'u2' else 'u1' end, \
                    timestamptz '2026-01-01' + (n / 9) * interval '1 second', \
                    case when n % 13 = 0 then now() end \
               from generate_series(1, $2) n",
        )
        .bind(tenant.as_uuid())
        .bind(rows)
        .execute(pool)
        .await
        .unwrap();
    }

    /// 给 `tenant` 灌 2400 行活着的(u1 建 1800、u2 建 600)和 200 行已删的,另一个组织再来 300 行。
    async fn seed_many(pool: &PgPool, tenant: TenantId) {
        import(pool, tenant, 2_600).await;
        import(pool, fresh_tenant(), 300).await;
        // 可见性信息是新的,只查 id 的扫描才不用回表(生产上由 autovacuum 做)。
        support::vacuum(pool, "widgets").await;
    }

    /// 最朴素的一页:整个排好序再跳过。深翻页怎么省力都得和它逐行相同。
    async fn plain_page(
        pool: &PgPool,
        tenant: TenantId,
        owner: Option<&str>,
        (sort_by, order): (WidgetSortField, SortOrder),
        (size, offset): (u64, u64),
    ) -> Vec<Uuid> {
        let key = match sort_by {
            WidgetSortField::CreatedAt => "created_at",
            WidgetSortField::Name => r#"name collate "C""#,
        };
        let direction = match order {
            SortOrder::Asc => "asc",
            SortOrder::Desc => "desc",
        };
        sqlx::query_scalar(AssertSqlSafe(format!(
            "select id from widgets \
              where tenant_id = $1 and deleted_at is null and ($2::text is null or created_by = $2) \
              order by {key} {direction}, id {direction} limit $3 offset $4"
        )))
        .bind(tenant.as_uuid())
        .bind(owner)
        .bind(size as i64)
        .bind(offset as i64)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    /// **翻得深的页和朴素的 `LIMIT / OFFSET` 逐行相同**:两千多行,创建时刻成批相同(全靠 id 定序),夹着已删的、
    /// 别人的和别的组织的。前几页、正中间、最后几页、越界的页都比。
    #[sqlx::test(migrations = false)]
    async fn pg_deep_pages_match_plain_offset(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        let repo = PgWidgetRepo::new(runtime_pool.clone());
        let tenant = fresh_tenant();
        seed_many(&pool, tenant).await;

        for (owner, total) in [(None, 2_400_u64), (Some("u1"), 1_800), (Some("u2"), 600)] {
            for sort in SORTS {
                for size in [20, 100] {
                    let last = total.div_ceil(size);
                    let middle = last / 2;
                    let mut pages = vec![1, 2, 11, 49, 50, 51, 52, 53, middle - 1, middle];
                    pages.extend([middle + 1, middle + 2, last - 2, last - 1, last, last + 1]);
                    pages.extend([last + 2, last * 10]);
                    for page in pages {
                        let context = format!("{owner:?} {sort:?} page={page} size={size}");
                        let offset = (page - 1) * size;
                        let expected = plain_page(&pool, tenant, owner, sort, (size, offset)).await;
                        for with_total in [true, false] {
                            let got = repo
                                .list(
                                    tenant,
                                    &PageParams::Offset {
                                        page,
                                        size,
                                        with_total,
                                    },
                                    owner,
                                    sort.0,
                                    sort.1,
                                )
                                .await
                                .unwrap();
                            let ids: Vec<Uuid> = got.items.iter().map(|w| w.id).collect();
                            assert_eq!(ids, expected, "{context}");
                            let info = PageInfo::Offset {
                                page,
                                size,
                                total: with_total.then_some(total),
                                total_pages: with_total.then_some(last),
                            };
                            assert_eq!(got.page_info, info, "{context}");
                        }
                    }
                }
            }
        }
        runtime_pool.close().await;
    }

    /// widgets 被读了多少(`pg_stat_user_tables`)。
    #[derive(Clone, Copy, Debug, sqlx::FromRow)]
    struct TableReads {
        /// 整表扫描的次数。
        full_scans: i64,
        /// 从表里取过多少行(只在索引里走过的不算)。
        rows: i64,
    }

    /// 只有一条连接的池:读了多少行,要在读它们的那条连接上催着落账([`flush_reads`])。
    async fn single_connection(options: PgConnectOptions) -> PgPool {
        PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap()
    }

    /// 读写统计默认攒着、最多一秒才落一次账;催 `connection` 在这条语句结束时就落。
    async fn flush_reads(connection: &PgPool) {
        sqlx::query("select pg_stat_force_next_flush()")
            .execute(connection)
            .await
            .unwrap();
    }

    /// 到目前为止一共读了多少。
    async fn table_reads(pool: &PgPool) -> TableReads {
        sqlx::query_as(
            "select seq_scan as full_scans, seq_tup_read + idx_tup_fetch as rows \
               from pg_stat_user_tables where relname = 'widgets'",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// 用 `reader` 这条连接翻一页,连同这一页读了多少一起返回。
    async fn list_and_measure(
        pool: &PgPool,
        reader: &PgPool,
        tenant: TenantId,
        params: &PageParams,
        owner: Option<&str>,
        (sort_by, order): (WidgetSortField, SortOrder),
    ) -> (Page<Widget>, TableReads) {
        let before = table_reads(pool).await;
        let page = PgWidgetRepo::new(reader.clone())
            .list(tenant, params, owner, sort_by, order)
            .await
            .unwrap();
        flush_reads(reader).await;
        let after = table_reads(pool).await;
        let reads = TableReads {
            full_scans: after.full_scans - before.full_scans,
            rows: after.rows - before.rows,
        };
        (page, reads)
    }

    /// **翻一页只读这一页的行**:每种排序、两个方向、看全部 / 只看一个人的,第一页和最后一页都不整表扫描、不把本组织的行取出来排;
    /// 正中间的页跳过的那一千多行也不回表。少一条索引、排序和索引对不上,这里就会读到成百上千行。
    #[sqlx::test(migrations = false)]
    async fn pg_a_page_reads_only_its_own_rows(pool: PgPool) {
        let owner = single_connection(pool.connect_options().as_ref().clone()).await;
        let runtime_pool = bootstrap(&owner).await;
        // 随机读按固态盘估(线上也该这么配)。缺省值按机械盘估,而这张测试表只有几十页,规划器会觉得整表扫更便宜。
        sqlx::query(
            "do $$ begin execute format('alter database %I set random_page_cost = 1.1', current_database()); end $$",
        )
        .execute(&owner)
        .await
        .unwrap();
        let tenant = fresh_tenant();
        seed_many(&owner, tenant).await;
        flush_reads(&owner).await;
        let reader = single_connection(runtime_pool.connect_options().as_ref().clone()).await;

        let size = 20;
        for (created_by, pages) in [(None, vec![1, 60, 120]), (Some("u1"), vec![1, 90])] {
            for sort in SORTS {
                for page in &pages {
                    let context = format!("{created_by:?} {sort:?} page={page}");
                    let params = PageParams::Offset {
                        page: *page,
                        size,
                        with_total: true,
                    };
                    let (got, reads) =
                        list_and_measure(&owner, &reader, tenant, &params, created_by, sort).await;
                    assert_eq!(got.items.len() as u64, size, "{context}");
                    assert_eq!(reads.full_scans, 0, "{context}:整表扫描了");
                    assert!(
                        reads.rows <= size as i64,
                        "{context}:读了 {} 行",
                        reads.rows
                    );
                }
            }
        }
        for used in [reader, runtime_pool, owner] {
            used.close().await;
        }
    }

    /// **规划器估错了行数,深翻页也只读跳过的那些和这一页**。新导入的组织在统计信息里还不存在,规划器当它只有 1 行;语句跑多了换成
    /// 通用计划,「某个人的」也会估成 1 行。取整行的那层要是写成 `id in (子查询)`,这时每碰一行就把子查询重跑一遍,三千行的组织翻一页要读
    /// 几百万行 —— 结果照样对,只有读的行数看得出来。
    #[sqlx::test(migrations = false)]
    async fn pg_deep_pages_stay_cheap_when_estimates_are_wrong(pool: PgPool) {
        let owner = single_connection(pool.connect_options().as_ref().clone()).await;
        let runtime_pool = bootstrap(&owner).await;
        // 统计信息停在导入之前;新行也还没标成「整页可见」,只在索引里走的扫描每一条都要回表看一眼 —— 所以跳过的也算读了。
        sqlx::query("alter table widgets set (autovacuum_enabled = off)")
            .execute(&owner)
            .await
            .unwrap();
        for _ in 0..5 {
            import(&owner, fresh_tenant(), 400).await;
        }
        sqlx::query("analyze widgets")
            .execute(&owner)
            .await
            .unwrap();
        let tenant = fresh_tenant();
        import(&owner, tenant, 3_000).await;
        flush_reads(&owner).await;

        let size = 20;
        for plan in ["force_custom_plan", "force_generic_plan"] {
            let options = runtime_pool.connect_options().as_ref().clone();
            let reader = single_connection(options.options([("plan_cache_mode", plan)])).await;
            for created_by in [None, Some("u1")] {
                for sort in SORTS {
                    for page in [51, 90] {
                        let context = format!("{plan} {created_by:?} {sort:?} page={page}");
                        let params = PageParams::Offset {
                            page,
                            size,
                            with_total: false,
                        };
                        let (got, reads) =
                            list_and_measure(&owner, &reader, tenant, &params, created_by, sort)
                                .await;
                        assert_eq!(got.items.len() as u64, size, "{context}");
                        let expected = page * size + size;
                        assert!(
                            reads.rows <= expected as i64,
                            "{context}:读了 {} 行,应该不超过 {expected}",
                            reads.rows
                        );
                    }
                }
            }
            reader.close().await;
        }
        for used in [runtime_pool, owner] {
            used.close().await;
        }
    }

    /// **总数和这一页的行出自同一刻**:三个人不停地建、删,同时一页页地翻(深的页会按总数从末尾倒着取)。
    /// 新来的行永远排在一头(时间最新、名字最大),原有的 2400 行次序不变,所以拿到的总数一减就知道这一刻多了几行,
    /// 进而算得出这一页每个位置上该是哪一行 —— 总数和行要是各看各的,位置就会错开。
    #[sqlx::test(migrations = false)]
    async fn pg_total_and_rows_agree_while_others_write(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        let repo = PgWidgetRepo::new(runtime_pool.clone());
        let tenant = fresh_tenant();
        seed_many(&pool, tenant).await;
        // 没人写的时候,各种排法下原有的行依次是谁。
        let mut listings = Vec::new();
        for (owner, count) in [(None, 2_400), (Some("u1"), 1_800)] {
            for sort in SORTS {
                let fixed = plain_page(&pool, tenant, owner, sort, (count, 0)).await;
                assert_eq!(fixed.len() as u64, count);
                listings.push((owner, sort, fixed));
            }
        }

        let writing = AtomicUsize::new(3);
        let writers = (0..3).map(|writer| {
            let (repo, writing) = (&repo, &writing);
            async move {
                for i in 0..120 {
                    let name = format!("~{writer}-{i}");
                    let widget = repo.create(tenant, name, Some("u1".into())).await.unwrap();
                    if i % 3 > 0 {
                        repo.soft_delete(tenant, widget.id, None, None)
                            .await
                            .unwrap();
                    }
                }
                writing.fetch_sub(1, Ordering::Relaxed);
            }
        });
        let reading = async {
            let mut turn = 0;
            while writing.load(Ordering::Relaxed) > 0 {
                let (owner, sort, fixed) = &listings[turn % listings.len()];
                // 从倒数第五页翻到越界两页(以原有的行数算),另外在正中间也翻一页。
                let back = [5, 4, 3, 2, 1, 0, 60][turn / listings.len() % 7];
                let page = fixed.len() as u64 / 20 + 2 - back;
                turn += 1;
                let params = PageParams::Offset {
                    page,
                    size: 20,
                    with_total: true,
                };
                let got = repo
                    .list(tenant, &params, *owner, sort.0, sort.1)
                    .await
                    .unwrap();
                let PageInfo::Offset {
                    total: Some(total), ..
                } = got.page_info
                else {
                    panic!("应有总数:{:?}", got.page_info);
                };
                let context = format!("{owner:?} {sort:?} page={page} total={total}");
                let offset = (page - 1) * 20;
                let expected_len = total.saturating_sub(offset).min(20);
                assert_eq!(got.items.len() as u64, expected_len, "{context}");
                // 新行在升序的末尾、降序的开头。
                let newcomers = total as usize - fixed.len();
                for (i, widget) in got.items.iter().enumerate() {
                    let position = offset as usize + i;
                    let expected = match sort.1 {
                        SortOrder::Asc => fixed.get(position),
                        SortOrder::Desc => position.checked_sub(newcomers).map(|p| &fixed[p]),
                    };
                    match expected {
                        Some(id) => assert_eq!(widget.id, *id, "{context} 第 {position} 行"),
                        None => assert!(widget.name.starts_with('~'), "{context} 第 {position} 行"),
                    }
                }
            }
            assert!(turn > 50, "只翻了 {turn} 次,没测到什么");
        };
        future::join(future::join_all(writers), reading).await;
        runtime_pool.close().await;
    }

    /// 每个组织(和其中 u1 建的)的总数,都等于现数一遍的行数。
    async fn assert_totals_match(
        pool: &PgPool,
        repo: &PgWidgetRepo,
        tenants: &[TenantId],
        after: &str,
    ) {
        for tenant in tenants {
            let (all, by_u1): (i64, i64) = sqlx::query_as(
                "select count(*), count(*) filter (where created_by = 'u1') \
                   from widgets where tenant_id = $1 and deleted_at is null",
            )
            .bind(tenant.as_uuid())
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(total_of(repo, *tenant, None).await, all as u64, "{after}");
            assert_eq!(
                total_of(repo, *tenant, Some("u1")).await,
                by_u1 as u64,
                "{after}(u1 建的)"
            );
        }
    }

    /// **不经仓储、直接用 SQL 写,总数也对**:手工修数据、批量任务、以后新加的写法都算。一条语句动很多行、同时动几个组织、
    /// 部分回滚、一条语句里又删又插,一样不差。
    #[sqlx::test(migrations = false)]
    async fn pg_totals_match_after_any_sql_write(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        let repo = PgWidgetRepo::new(runtime_pool.clone());
        let tenants = [fresh_tenant(), fresh_tenant(), fresh_tenant()];
        let ids: Vec<Uuid> = tenants.iter().map(TenantId::as_uuid).collect();
        // $1 = 三个组织的 id。每条都一次动几个组织的许多行。
        let steps = [
            (
                "批量建(夹着一开始就是已删的)",
                "insert into widgets (tenant_id, id, name, created_by, deleted_at) \
                 select t, gen_random_uuid(), 'w-' || n, case when n % 3 = 0 then 'u1' end, \
                        case when n % 5 = 0 then now() end \
                   from unnest($1::uuid[]) t, generate_series(1, 40) n",
            ),
            (
                "批量软删",
                "update widgets set deleted_at = now() \
                  where tenant_id = any($1) and name like 'w-1%' and deleted_at is null",
            ),
            (
                "批量恢复",
                "update widgets set deleted_at = null \
                  where tenant_id = any($1) and name in ('w-5', 'w-10', 'w-11', 'w-12')",
            ),
            (
                "批量改名、改创建人(活着的行数不变)",
                "update widgets set name = name || '!', created_by = 'u1' where tenant_id = any($1)",
            ),
            (
                "只改一个组织",
                "update widgets set deleted_at = now() where tenant_id = ($1::uuid[])[1] and name like 'w-2%'",
            ),
            (
                "硬删(活着的和已删的都有)",
                "delete from widgets where tenant_id = any($1) and (name like 'w-3%' or name like 'w-1%')",
            ),
            (
                "没命中任何行的删改",
                "with gone as (delete from widgets where tenant_id = any($1) and name = '没有这行' returning 1) \
                 update widgets set deleted_at = now() where tenant_id = any($1) and name = '也没有这行'",
            ),
            (
                "整行搬到别的组织",
                "update widgets set tenant_id = ($1::uuid[])[2], name = 'moved-' || id \
                  where tenant_id = ($1::uuid[])[3] and name like 'w-2%'",
            ),
            (
                "插入撞主键转更新(新行照插、旧行改成已删)",
                "insert into widgets (tenant_id, id, name, created_by) \
                 select tenant_id, id, name, 'u1' from widgets where tenant_id = ($1::uuid[])[2] and deleted_at is null \
                 union all select t, gen_random_uuid(), 'fresh', 'u1' from unnest($1::uuid[]) t \
                 on conflict (id) do update set deleted_at = now()",
            ),
            (
                "一条语句里又删又插",
                "with gone as (delete from widgets where tenant_id = ($1::uuid[])[1] returning *) \
                 insert into widgets (tenant_id, id, name, created_by) \
                 select ($1::uuid[])[3], id, 'again-' || id, 'u1' from gone",
            ),
            (
                "merge:命中的删掉,没命中的建",
                "merge into widgets w \
                 using (select tenant_id, id from widgets where tenant_id = ($1::uuid[])[3] and name like 'again-%' \
                        union all select t, gen_random_uuid() from unnest($1::uuid[]) t) s on w.id = s.id \
                 when matched and w.name < 'again-8' then delete \
                 when matched then update set deleted_at = now() \
                 when not matched then insert (tenant_id, id, name, created_by) values (s.tenant_id, s.id, 'merged', 'u1')",
            ),
        ];
        assert_totals_match(&pool, &repo, &tenants, "还没写过").await;
        for (what, sql) in steps {
            sqlx::query(sql).bind(&ids).execute(&pool).await.unwrap();
            assert_totals_match(&pool, &repo, &tenants, what).await;
        }

        // 回滚的不算;保存点回滚只撤掉后半段。
        let insert = "insert into widgets (tenant_id, id, name, created_by) \
                      select t, gen_random_uuid(), $2 || n, 'u1' from unnest($1::uuid[]) t, generate_series(1, 5) n";
        let mut transaction = pool.begin().await.unwrap();
        for prefix in ["rolled-back-", "also-rolled-back-"] {
            sqlx::query(insert)
                .bind(&ids)
                .bind(prefix)
                .execute(&mut *transaction)
                .await
                .unwrap();
        }
        transaction.rollback().await.unwrap();
        assert_totals_match(&pool, &repo, &tenants, "整笔回滚").await;
        let mut transaction = pool.begin().await.unwrap();
        for statement in [
            insert,
            "savepoint half",
            insert,
            "rollback to savepoint half",
        ] {
            let query = sqlx::query(statement);
            let query = if statement == insert {
                query.bind(&ids).bind("half-")
            } else {
                query
            };
            // 第二次插入和第一次重名,撞唯一约束:正好验证出错的那半段被保存点撤掉。
            let _ = query.execute(&mut *transaction).await;
        }
        transaction.commit().await.unwrap();
        assert_totals_match(&pool, &repo, &tenants, "回滚到保存点").await;

        sqlx::query("truncate widgets cascade")
            .execute(&pool)
            .await
            .unwrap();
        assert_totals_match(&pool, &repo, &tenants, "清空整张表").await;
        sqlx::query(insert)
            .bind(&ids)
            .bind("after-truncate-")
            .execute(&pool)
            .await
            .unwrap();
        assert_totals_match(&pool, &repo, &tenants, "清空之后重新写").await;
        runtime_pool.close().await;
    }

    /// **别人没提交的写不挡我写**:同一个组织里开着三个没提交的写事务,仓储照样立刻建得成、删得掉;它们提交前总数里没有,
    /// 提交后才有。
    #[sqlx::test(migrations = false)]
    async fn pg_open_transactions_do_not_block_other_writers(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        let repo = PgWidgetRepo::new(runtime_pool.clone());
        let tenant = fresh_tenant();
        let mut open = Vec::new();
        for i in 0..3 {
            let mut transaction = pool.begin().await.unwrap();
            sqlx::query(
                "insert into widgets (tenant_id, id, name) values ($1, gen_random_uuid(), $2)",
            )
            .bind(tenant.as_uuid())
            .bind(format!("uncommitted-{i}"))
            .execute(&mut *transaction)
            .await
            .unwrap();
            open.push(transaction);
        }
        time::timeout(Duration::from_secs(5), async {
            for i in 0..40 {
                let widget = repo.create(tenant, format!("w-{i}"), None).await.unwrap();
                if i % 2 == 0 {
                    repo.soft_delete(tenant, widget.id, None, None)
                        .await
                        .unwrap();
                }
            }
        })
        .await
        .expect("别的事务没提交,不该挡住同组织的写");
        assert_eq!(total_of(&repo, tenant, None).await, 20, "没提交的不算");
        for transaction in open {
            transaction.commit().await.unwrap();
        }
        assert_eq!(total_of(&repo, tenant, None).await, 23, "提交了才算");
        runtime_pool.close().await;
    }

    /// 几条连接同时用 SQL 乱写同一个组织(建、批量软删、批量恢复、硬删),写完总数和现数一遍的一样。
    #[sqlx::test(migrations = false)]
    async fn pg_totals_are_exact_after_concurrent_sql(pool: PgPool) {
        let runtime_pool = bootstrap(&pool).await;
        let repo = PgWidgetRepo::new(runtime_pool.clone());
        let tenants = [fresh_tenant()];
        let tenant = tenants[0].as_uuid();
        let pool_ref = &pool;
        let writers = (0..4).map(|writer| async move {
            for round in 0..40 {
                // 每个写入者只动自己名字开头的行:测的是计数,不是行锁顺序。
                let mine = format!("{writer}-%");
                let sql = match round % 4 {
                    0 | 1 => {
                        "insert into widgets (tenant_id, id, name, created_by) \
                         select $1, gen_random_uuid(), replace($2, '%', '') || gen_random_uuid(), 'u1' \
                           from generate_series(1, 7)"
                    }
                    2 => {
                        "update widgets set deleted_at = case when deleted_at is null then now() end \
                          where tenant_id = $1 and name like $2 and id::text > '8'"
                    }
                    _ => "delete from widgets where tenant_id = $1 and name like $2 and id::text > 'c'",
                };
                sqlx::query(sql)
                    .bind(tenant)
                    .bind(&mine)
                    .execute(pool_ref)
                    .await
                    .unwrap();
            }
        });
        future::join_all(writers).await;
        assert_totals_match(&pool, &repo, &tenants, "并发乱写之后").await;
        assert!(total_of(&repo, tenants[0], None).await > 0, "得真有行剩下");
        runtime_pool.close().await;
    }

    #[sqlx::test(migrations = false)]
    async fn pg_satisfies_widget_contract(pool: PgPool) -> sqlx::Result<()> {
        support::bootstrap_app_schema(&pool)
            .await
            .expect("bootstrap app schema + 跑 migrations/app");
        // 仓储走运行时账号(非 owner):生产形状,RLS 对它生效。
        let runtime_pool = support::runtime_pool(&pool)
            .await
            .expect("运行时账号连临时库");
        let repo = PgWidgetRepo::new(runtime_pool.clone());
        widget_repo_contract(&repo, fresh_tenant()).await;
        runtime_pool.close().await;
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn pg_tenant_isolation(pool: PgPool) -> sqlx::Result<()> {
        support::bootstrap_app_schema(&pool)
            .await
            .expect("bootstrap app schema + 跑 migrations/app");
        let runtime_pool = support::runtime_pool(&pool)
            .await
            .expect("运行时账号连临时库");
        tenant_isolation(&PgWidgetRepo::new(runtime_pool.clone())).await;
        runtime_pool.close().await;
        Ok(())
    }

    /// RLS 兜底(不经仓储,直接 SQL 打运行时账号):不设 `app.tenant_id` → 读不到任何行、写不进任何行;
    /// 设了 A 也写不进 B 的行(WITH CHECK)、读不到 B 的行(USING)。仓储漏写条件时就靠这层。
    #[sqlx::test(migrations = false)]
    async fn pg_rls_without_tenant_sees_and_writes_nothing(pool: PgPool) -> sqlx::Result<()> {
        support::bootstrap_app_schema(&pool)
            .await
            .expect("bootstrap app schema + 跑 migrations/app");
        let runtime_pool = support::runtime_pool(&pool)
            .await
            .expect("运行时账号连临时库");
        let repo = PgWidgetRepo::new(runtime_pool.clone());
        let (tenant_a, tenant_b) = (fresh_tenant(), fresh_tenant());
        let widget_a = repo
            .create_with_tags(tenant_a, "a".into(), vec!["l".into()], None)
            .await
            .unwrap();
        repo.create(tenant_b, "b".into(), None).await.unwrap();

        // 1) 不设租户:两张表都 0 行(行确实在:owner 账号能看到)
        for table in ["widgets", "widget_tags"] {
            let row_count: i64 =
                sqlx::query_scalar(AssertSqlSafe(format!("select count(*) from {table}")))
                    .fetch_one(&runtime_pool)
                    .await?;
            assert_eq!(row_count, 0, "{table}:不设 app.tenant_id 应 0 行");
        }
        let owner_sees: i64 = sqlx::query_scalar("select count(*) from widgets")
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            owner_sees, 2,
            "owner 账号(BYPASSRLS)看得到全部,证明上面的 0 是 RLS 挡的"
        );

        // 2) 不设租户写:RLS 拒(42501)
        let error = sqlx::query("insert into widgets (tenant_id, id, name) values ($1, $2, 'x')")
            .bind(tenant_a.as_uuid())
            .bind(Uuid::now_v7())
            .execute(&runtime_pool)
            .await
            .expect_err("不设租户不该写得进");
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{error}"
        );

        // 3) 设了 A:看不到 B,写 B 的行被 WITH CHECK 拒;改 / 删 B 的行命中 0 行
        let mut transaction = pg::tenant_transaction(&runtime_pool, tenant_a).await?;
        let seen: Vec<Uuid> = sqlx::query_scalar("select id from widgets")
            .fetch_all(&mut *transaction)
            .await?;
        assert_eq!(seen, vec![widget_a.id]);
        let hit = sqlx::query("update widgets set name = 'pwned' where tenant_id = $1")
            .bind(tenant_b.as_uuid())
            .execute(&mut *transaction)
            .await?
            .rows_affected();
        assert_eq!(hit, 0, "A 的事务里改不到 B 的行");
        let error = sqlx::query("insert into widgets (tenant_id, id, name) values ($1, $2, 'x')")
            .bind(tenant_b.as_uuid())
            .bind(Uuid::now_v7())
            .execute(&mut *transaction)
            .await
            .expect_err("A 的事务里不该写得进 B 的行");
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{error}"
        );
        drop(transaction);

        // 4) nil 租户:CHECK 拒(owner 账号绕过 RLS 也拒)
        let error = sqlx::query("insert into widgets (tenant_id, id, name) values ($1, $2, 'nil')")
            .bind(Uuid::nil())
            .bind(Uuid::now_v7())
            .execute(&pool)
            .await
            .expect_err("nil 租户不该写得进");
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("23514"),
            "{error}"
        );
        runtime_pool.close().await;
        Ok(())
    }
}
