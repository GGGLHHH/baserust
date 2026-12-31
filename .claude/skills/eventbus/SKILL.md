---
name: eventbus
description: Use when a module needs to publish/subscribe domain events or push realtime updates to the browser (SSE / event stream / EventBus / NATS / LISTEN-NOTIFY), or when deciding where event infrastructure crosses the pluggable-port boundary.
---

# EventBus(领域事件 + SSE 实时推送,可拔插三后端)

非显然的**判断**,先钉住;机制:**照抄 widget**:核心 `crates/core/src/features/widget/{widget_event,ports,memory_event_bus}.rs`(事件 + `EventBus` 端口 + 进程内总线)+ 主 crate `src/features/widget/adapters/bus.rs`(跨实例总线 `BrokerEventBus`,后端 NATS / PG)+ `widget_events` handler——活样板(端口 + memory/PG/NATS 三种走法 + SSE 适配)。

## 端口归消费方,typed 事件 —— 不做通用总线

每个要事件的模块**自己声明** `XxxEvent` 枚举 + 自己的 `EventBus`/`EventSubscription` trait(事件 `<mod>_event.rs`、trait `ports.rs`、内存实现 `memory_event_bus.rs` 都在核心 crate(文件按主要条目命名) `crates/core/src/features/<mod>/`;PG/NATS 实现在主 crate `adapters/bus.rs`,线格式在 `adapters/http/dto.rs`),照抄改常量(channel `<mod>_events` / subject `<mod>.events`,**各模块必须不同**,撞名=串台)。

**禁止**:`EventBus<T>` 泛型进 `infra/`、跨模块 import 别人的 bus/事件。字面重复是**刻意的**——事件形状、降级策略、序列化演进以后必然分叉,横切抽象比重复贵。天花板:第 3 个模块也要事件时,再评估共享 NATS client(外面 connect 一次、各模块 `new(client.clone())`);在那之前每模块自连,2 条连接不值得抽。

## 选择链(IoC,组合根装配)

`NATS_URL` → NATS(多实例默认)→ 有 app pool → PG LISTEN/NOTIFY(不加组件的退路)→ 内存(单实例兜底)。装配照抄 `app_state.rs` 的 `widget_events` / `widget_event_receiver` 段;PG 分支发布**复用既有 pool**,监听另开一条专用连接(`LISTEN` 一直占着连接,不能从请求路径的池里拿)。

## 发布纪律(fire-and-forget)

publish 在 **service 层、repo 写成功之后**(`repo.xxx().await?` 的下一行),签名返回 `()` ——失败只 `tracing::warn!`,**绝不**让写操作失败/回滚。不进事务(PG NOTIFY 走独立连接 autocommit;一致性来自"写成功才发"的顺序纪律,见 `transactions` skill 的边界)。事件=已提交状态的 UI 提示,不是业务状态。

## 多租户:事件带租户,过滤在 handler

- 每个事件变体都带 `tenant_id: TenantId`(样板 `WidgetEvent::tenant_id()`),线格式 DTO 也带上,跨实例(PG NOTIFY / NATS)不丢。
- **外部频道 / subject 不按租户分,全实例广播**(租户是运行期数据,频道是部署期常量);**进了进程才按租户分发**:`subscribe(tenant)` 只收自己租户的事件,
  别的租户再忙也不唤醒它。没读的事件**每条订阅各攒各的**(最多 65536 条,空着不占内存),攒满了跳过最旧的、不断流;别换成一个频道大家共用一段缓冲,
  批量写一万行就是一万条事件,一直在读的人也会被挤掉。
- **分发是省事,不是授权**:SSE handler 取 `CurrentTenant`,照样逐帧 `if event.tenant_id() != tenant || !access.allows_created_by(..) { continue }`
  —— 跳帧,**不**结束流。
- 进 outbox 的可靠事件(NATS 投影):payload 写 `tenant_id`,`infra::outbox` 会把合法(非 nil)的抄到信封上;全局事件(如 profile)信封为 null。
  投影器 / 消费端跨租户写读模型 → 用 `*_system_pool`(BYPASSRLS),每行写对 `tenant_id`。
- API 集成测试加一条「别的租户的写不出现在我的流里」(样板 `sse_does_not_leak_other_tenant_events`)。

## 每个进程只订阅一份上游

跨实例的事件由**一个后台任务**(`BrokerEventBus::run`,经 `Supervisor` 起)收进来、解析一次,再分给各条 SSE 连接。**别让每条 SSE 连接自己去订阅 broker**:
N 条连接 = 每个事件传 N 遍、解析 N 遍,走 PG 时还各占一条数据库连接,十个人打开页面请求路径的池就空了。

**上游断了要认**:断开期间的事件补不回来,所以现有的流全部结束(浏览器重连后重新拉列表),任务隔一秒重试;这期间新订阅等 5 秒,等不到回 503。
只有一份订阅,它悄悄断了就是整个进程再也收不到事件,刷新页面也没用 —— 所以 `PgListener` 要 `eager_reconnect(false)`(默认自己重连,中间漏了没人
知道),闲 15 秒 ping 一次(连接被 NAT、负载均衡静默掐掉时没有任何动静)。NATS 客户端自己重连、自己探活,窗口里的事件丢了就丢了。

## 契约:best-effort、无回放

断线丢事件是契约不是 bug。前端必须**先 GET 全量再叠 SSE 增量**;要回放=事件表+游标(另一个范式,别混进来)。

## SSE 端点三轴 + 权限对齐

镜像 `widget_events` handler:`CurrentUser`(401)+ `require_scoped(<Mod>Read)`(403)。**权限对齐 list 端点,不发明订阅专属权限**(能看列表就能订变更)。`operation_permissions.rs` 加一条(漏了 fail-closed 测试拦红)。默认广播无行级过滤;要"只看自己的"→ handler 每帧 `data_access`/`allows_created_by` 判定,不过就 `continue` 跳帧(见 `authorization` skill),**别**下放到 bus 层(bus 只认租户,不认人)。

## 测试接线(最易漏)

1. service 单测:写成功后订阅方收到对应事件(照 `create_publishes_created_event`)。
2. 契约测试:镜像 `tests/event_bus_conformance.rs`(一份契约,memory 直跑,PG/NATS 各 feature 入口);跨实例的总线要在测试里把 `run` 也起起来,否则什么也收不到。上游断开、连不上这些用假 broker 单测(`bus.rs` 的 tests)。
3. **justfile:`test-pg` 与 `test-nats` 的 `--test` 清单必须加新契约文件**——不加,PG/NATS 口径的契约永不执行、静默漂移。
4. API 集成:开流→写→断言帧;无凭据 401;缺 read scope 降权令牌 403。

## Red flags

- `EventBus<T>` / `infra/eventbus.rs` / import 别的模块的事件 → 消费方自己声明,照抄样板
- publish 在 repo 里 / 事务里 / 返回 `Result` 上抛 → service 层写成功后,fire-and-forget
- 订阅走 service 转发一层皮 → handler 直接 `state.<mod>_events.subscribe()`
- channel/subject 抄样板忘改名 → 跨模块串台
- 新契约文件没进 justfile `--test` 清单 → PG/NATS 契约静默不跑
- 发明 `xxx:subscribe` 权限 → 对齐 list 的 read 权限
- 事件没带 `tenant_id` / SSE 不按当前租户跳帧 / 外部频道按租户开 → 照 widget:事件带租户、外部广播、进程内按租户分发、handler 逐帧过滤
- SSE handler / `subscribe()` 里直接连 NATS、开 `PgListener` → 走进程里那一份(`BrokerEventBus`)
- 新总线没把 `run` 挂进 `BackgroundTasks` → 没人收事件,`subscribe` 等 5 秒后一律 503
