# AGENTS.md — baserust

Go→Rust 后端**脚手架**:提供可复用的**范式**(不是业务逻辑)。新业务照范式加、别另起炉灶。

- 人看的运行/部署/端点/栈 → `README.md`
- **怎么干活 → 本文 + `.claude/skills/`**

## 在这干活的铁律

1. **做有 skill 的事,先读对应 skill**(`.claude/skills/`),别凭感觉:
   - 加新业务模块 → **`adding-a-feature`**(wiring checklist + gotchas + API 约定)
   - 列表/响应要带别模块的字段(跨模块 / 跨 schema 富化) → **`cross-module-enrichment`**(端口归消费方 / 组合根适配 / 禁 join / 批量防 N+1 / 降级)
   - 端点要 role/权限/scope 鉴权 → **`authorization`**(判断:perm-not-role / 403 vs 404 / read:all 是 mode 非闸 / doc 由 operation_permissions 注入不手敲 security)
   - 多步原子写(事务)→ **`transactions`**(原子单元=一个 trait 方法 / Tx 不进签名 / memory 先校验后改 / 跨 repo 不组合一个 tx)
   - 模块要发领域事件 / 实时推送(SSE / EventBus / NATS)→ **`eventbus`**(端口归消费方不做泛型总线 / service 写成功后 fire-and-forget / 行级过滤在 handler 逐帧 / justfile 契约接线最易漏)
   - 改后台「系统监控」页的数据、加 span / 日志字段,新 PG 仓储方法、后台任务要可观测 → **`observability`**(PG 方法必加 `pg.*` span / 统计键只许闭集 / 空轮询不建 span / 不引入外部监控套件)
   - `ToSchema` 字段只有有限已知取值(status/type/channel/outcome/reason code)→ **`closed-enums`**(闭集枚举而非裸 String,防前端类型漂移 / 无 catch-all 除非多写者版本偏斜 / 读模型强类型、写模型可留 String / 前端 import 生成 union,不手写平行 union)
   - 实体有生命周期状态(上架 / 下线、处理中 / 失败、订单状态)、加状态或流转 → **`state-machines`**(枚举 + 穷尽 `apply` 不用状态机库 / 写库是带起始状态的条件更新 / CHECK 兜底 / 独立维度拆开、可见性是推出来的纯函数 / 每个中间态有超时和人工出口 / 状态图由代码生成)
2. **照着 `widget` 改**:它是六边形分层的活样板(核心 `model` / `ports` / `widget_service` / `in_memory_widget_repo` + `adapters/{http,pg_widget_repo,bus}`),也是跨模块富化的样板。
3. **每个改动过 `just check && just test && just lint`**(clippy 是 `-D warnings`,零警告)。`just test` 含黑盒 HTTP 验收(`tests/http_*.rs`)、OpenAPI 快照、架构规则。
   - **加测试文件**:`tests/` 下的文件不再各自成一个测试二进制(`autotests = false`),要在分组根 `tests/api.rs` / `http.rs` /
     `conformance.rs` 里登记一行 `mod`(分法见 `tests/api.rs` 文件头);漏了不会被编译,`test_groups` 守卫会报红。
   - **加 / 改接口**:在对应 `tests/http_<模块>.rs` 写黑盒测试并在文件头 `//! covers: METHOD /path` 登记(`http_coverage` 守卫:规范里每个接口都得有);接口形状有意变了 → `just openapi-snapshot-accept` 更新快照,diff 随代码一起提交评审。
4. **提交需许可**:未经明确同意不要 commit。

## 固定架构(稳定骨架,改动要慎重)

- **六边形(端口与适配器),依赖只向内指**:
  - **核心** = 独立 crate **`baserust-core`(`crates/core`)**:`kernel/`(共享内核:`AppError` / 分页 `PageParams`·`Page` / `SortOrder` / 审计 `Actor`·`AuditContext` / 权限 `Permission`·`Policy`)+ `features/<m>/` 的 `model.rs`(领域模型 + garde 校验)、`ports.rs`(trait 端口)、`<m>_service.rs`(用例)、`<m>_event.rs`、`in_memory_<m>_repo.rs` 等(内存适配器:默认实现 + 核心单测的假适配器;文件按主要条目命名,见下文「代码风格」)。**依赖规则由编译器保证**:核心 crate 的 `Cargo.toml` 里没有 axum / tower / utoipa / sqlx / sea-query / NATS / Redis / S3 / JWT;`tests/architecture.rs` 再守依赖清单不许加回这些、核心模块之间不许直接互相 import(协作走端口)、主 crate 不许再长出核心代码。
  - **主 crate** 的 `src/features/<m>/mod.rs` 按名重新导出核心(`crate::features::<m>::model` 等路径不变,不用 glob),本模块只放 `adapters/`。
  - **适配器** = `features/<m>/adapters/`:`http/{dto,routes,mod}.rs`(线格式 DTO + `ToSchema` + handler,与领域模型互转)、`pg_<m>_repo.rs`(PG 仓储实现,PG 行结构 `FromRow` 只在这;内存实现在核心 crate,`adapters` 按名重新导出)、`bus.rs` / `projector.rs` 等。HTTP 侧都在 `src/infra/http/`:handler 返回 `Result<_, ApiError>`(包一层核心 `AppError`,service 的错误经 `?` 自动转;映射在 `HttpErrorExt`)、审计提取器 `Audit(ctx): Audit`、分页查询参数解析与 cursor 编码、核心闭集枚举的 schema(`closed_enum_to_schema!(XSchema => X, …)` 生成标记类型,DTO 字段 `#[schema(value_type = XSchema)]`)。这些包装都是孤儿规则所需:核心类型在别的 crate,不能直接给它们实现 axum / utoipa 的 trait。`SortOrder` → sea-query 在 `infra/pg.rs`。
  - **HTTP DTO 与领域模型分开**:DTO 保持原 Rust 类型名 → OpenAPI schema 名与生成的前端类型不变;领域模型可以自由演进。
  - **可拔插仓储**:service 持 `Arc<dyn Repo>` 端口;内存实现是默认(零 DB 跑测试、也是核心单测的假适配器),PG 实现按 `*_DB_HOST` 启动时二选一。
  - **核心业务 = 一次同步调用 + 一个本地事务**;事件只做请求外副作用(先进程内,需要可靠投递再 outbox + MQ,消费端幂等)。
- **composition root = `src/app/`**:唯一耦合所有模块处 —— `router.rs`(Mount 枚举 + 中间件栈)、`runtime.rs`(`run`)、`app_state.rs`(`AppState::try_new` 装配 + `connect_for_schema` + 库服务的类型别名 `AppAuthService` / `AppContentService`)、`adapters/`(跨模块适配器)。`AppState` 是 `AppComponents` 的共享句柄,字段加在 `AppComponents`;中间件合成一次 `.layer((外, …, 内))`,别一层调一次 —— 每多一层,axum 就让每个请求把里面剩下的整条链多克隆一遍。**业务模块彼此零 import**,胶水只在这。
- **多进程拓扑**:开发单体 `Both`(一个进程挂全);生产 app / idm 分进程 + nginx 按 `/api/v1/{public,frontend,admin}/auth/` 与 `/api/v1/admin/platform/`(平台组织管理)两类前缀分流到 idm,其余到 app(`nginx.conf` 与 stack 的 `deploy/nginx.conf` 由 stack 的 `scripts/check-nginx-drift.sh` 对齐)。`Mount` 枚举驱动挂哪些模块 + 连哪个库。
- **多租户(单机共享实例,组织 = 租户)**:账号全局一份(idm),组织 / 成员关系 / 租户角色也在 idm;token 的 `roles` = 平台角色、`tenant_id` = 当前组织(平台上下文缺省)、`tenant_roles` = 当前组织角色。没有「关闭多租户」开关,单租户项目就是只有默认组织 `DEFAULT_TENANT_ID`(`…0001`)。
  - **租户只从 token 来**:handler 用 `CurrentTenant` 提取器(缺 → 403 `tenant_required`,绝不落默认组织),不收请求里的 `tenant_id`;核心用 `kernel::tenant_id::TenantId`(nil 构造即报错)。跨组织的资源 id → **404**。
  - **每张业务表**带 `tenant_id` + `CHECK <> nil` + `ENABLE`/`FORCE ROW LEVEL SECURITY` + `tenant_isolation` 策略;PG 仓储每个方法用 `infra::pg::tenant_transaction`(事务级 `set_config('app.tenant_id', …, true)`,**禁会话级 SET**;只读的方法用 `tenant_read_transaction`,查完丢掉、不 commit)且 SQL 再写 `tenant_id = $1`。全局表(字典、账号目录、outbox、迁移台账…)登记在 `tests/rls_audit.rs` 的 `GLOBAL_TABLES`;`rls_audit`(`just test-pg`)守「每张表要么隔离、要么在白名单」+ 运行时账号非 owner、无 BYPASSRLS。
  - **PG 账号三分**(app / content / search):`<schema>_owner` 跑迁移、拥有表;`<schema>` 运行时只有 DML、受 RLS;`<schema>_system` BYPASSRLS,只给后台任务 / 投影器 / 平台级读的单独连接池(`AppState` 的 `*_system_pool`)。建库 `scripts/initdb/10-tenancy-roles.sh`(幂等,老库 `just db-ensure-roles` 在迁移**之前**跑)。idm、ops 不拆。
  - **权限有作用域**:`Permission::scope()` / `RoleName::scope()` 穷尽 match,平台级权限只由平台角色给、租户级只由当前组织角色给(细节 → `authorization` skill)。
  - **角色 5 级**(2026-11-26,2026-12-17 加系统所有者):平台角色 `owner`(系统所有者,最多一个,只由 seed 声明,任何接口都授不出 / 撤不掉 / 注销不了)、`superadmin`(超管,可多个,由所有者任免)、`platform_admin`(平台管理员);组织角色 `admin` / `user`。owner 独占 `ops:read`(监控)/ `platform:superadmins`(任免超管、管持超管 / 所有者角色的账号)(`OWNER_ONLY`);超管另有 `audit:read`(登录日志)/ `platform:roles`(任命平台管理员、管持平台管理员角色的账号)(`SUPERADMIN_ONLY`);平台管理员 = 其余平台级权限。**防接管(分级)**:对持平台角色的账号做账号管理写操作、在组织里改角色 / 移出,按目标最高的平台角色要 `platform:superadmins`(owner / superadmin)或 `platform:roles`(其余,闭集外名字也算)(`Policy::require_platform_role_authority` / `platform_authority_required`,目标角色用未过滤原始名)—— 所以超管之间不能互相管。
  - **系统所有者是隐藏账号**(`kernel::authorization::HIDDEN_PLATFORM_ROLES` / `is_hidden_account`,目前只有 owner):它和 owner 这个角色不出现在任何列表 / 搜索 / 选择器 / 登录日志 / 统计里(账号列表、两个成员列表、search 投影查询、角色目录、登录日志的列表 / 统计 / 实时流;total 跟着对),对任何调用者都一样(包括它自己);后台按 id 动它的接口(账号、资料 / 头像、成员、认证记录)→ **404**,在任何闸和写之前判(`UserAdminService::reject_hidden` / `TenantAdminService::reject_hidden` / `AppState::reject_hidden_account`);按用户名加成员找到它 → `account_not_found`。它照常登录、用 `/me` 类本人接口(`/me` 的 roles 照常带 owner)。新加会列账号 / 按账号出数据的接口也要排除它:search 投影查询传 `exclude_platform_roles`、idm 列表把隐藏角色放进 `roles_none`,其余进程 / 派生模块用 `AppState.hidden_accounts`(`kernel::hidden_accounts::HiddenAccounts`,只给 id;idm 进程直读,分进程的 app 经 `IDM_INTERNAL_URL` 问 idm 的 `/internal/hidden-accounts`,60 秒缓存、失败即关 503;都没有 → 空 + 启动 WARN,见 `app/hidden_accounts.rs`)。
  - **app 进程里按账号 id 写东西的后台接口**(如 `/admin/users/{id}/profile`、`/avatar`:写 app 库,所以不放 idm 的 `/admin/auth` 下)照样用 `AppState::guard_platform_account` / `reject_hidden_account`:目标的平台角色经 `AppState.account_platform_roles`(app 经 `IDM_INTERNAL_URL` 现问 idm 的 `/internal/account-platform-roles/{id}`,不缓存;问不到或没配 → 503,不放行)。别直接用 `state.user_admin` 查:app 进程里它是空的内存占位。
  - **领域事件带 `tenant_id`**,外部频道不分组织、全实例广播;每个进程只订阅一份(后台任务收进来、解析一次),进程内按组织分给各条 SSE 连接,SSE handler 照样逐帧判当前组织和可见范围;outbox 信封带 `tenant_id`(全局事件为 null)。content 的个人内容(头像)= `ContentScope::Personal`,不属于任何组织。
  - **列表的总数读计数表,不现数**:`visible_row_counts`(`migrations/app/0011`)由语句级触发器随写入维护「每个组织在每张表里看得见几行」,和 `count(*)` 一样准、和行数无关。新表在迁移里 `select track_visible_rows('<表>')` 接入,仓储用 `infra::pg::visible_row_count` 读;按别的条件过滤的数照常 `count`、走对应的索引。
  - 新模块的租户清单(TenantId 入参 / tenant_transaction / RLS 迁移 / 跨租户黑盒测试 / rls_audit)→ `adding-a-feature` skill。
- **跨 schema 隔离**:app / idm 各自 role 的 search_path 物理隔离。**禁跨 schema join**;跨模块只读走 `connect_for_schema(对方)` + 对方 repo;引用用标识(字符串)非 FK。
- **统一不泄露错误契约**:所有出错(含 panic / timeout)→ `ErrorBody` JSON `{code,error}`,原始细节只进日志。
- **config 零环境变量静默启动**:全字段有默认,不设任何 env 也能跑(内存模式)。
- **认证**:httponly cookie + Bearer 兜底;app 进程只 decode JWT(roles 在 claim 里),不查 idm 库。
  验过的令牌按摘要记在校验器自己的进程内缓存里(`features/auth/adapters/verified_token_cache.rs`),有效期内不重复验签,过期每次重判;
  以后要是能单独撤销 access token,撤销名单在命中之后查,别写进这份缓存(每个进程各有一份)。
  前台、后台**各一个会话**(`access_token` / `refresh_token` 与 `admin_access_token` / `admin_refresh_token`),同一个浏览器里两边各登各的账号、互不覆盖;
  一个请求用哪一对按 `x-auth-surface` 请求头 → `/api/v1/admin` 路径 → 来源页 Referer 认(`features/auth/adapters/http/auth_surface.rs`),
  读写 cookie 的 handler 收 `AuthSurface` 提取器,别再写死 cookie 名。测试里后台会话用 `TestServer::login_admin` / `admin_browser`(自动带头)。
  手机号 + 短信验证码登录(`/public/auth/phone/{code,login}` + `/frontend/auth/me/password/initial`)归 idm 进程:验证码发放 / 校验 / 限流在核心 `phone_login::PhoneCodeService`(状态走端口 `PhoneCodeStore`:Redis / 进程内存),
  短信通道是端口 `SmsSender`,按 `SMS_PROVIDER` 在组合根装配(闭集,缺省 `dev` = 不发短信、任意 6 位数字验证码都通过,prod 配它启动 WARN);idm 只认「已验证的」号码,所有权只由验证码证明。
- **Redis**(`REDIS_URL`;多实例共用的缓存、按 IP 限流的计数、短信验证码):不设 = 都在进程内存,**只能跑单实例**。只放丢了能重来的数据;钱、权限的最终判定只认数据库。
  - **挂了不拖垮业务**(`infra::redis_client`):启动连不上只 WARN;命令最多等 500 ms;出过连接问题后 1 秒内直接失败、到点只放一个去试。各处的降级:缓存 → 去源头取;限流 → 本机计数(`infra::request_limiter`);验证码 → 503,**绝不放行**。所以 `/readyz` 里 `redis` 是可选项(`probes::Necessity::Optional`),不通只报告、不下线。
  - **普通缓存**用 `AppState.cache`(`kernel::cache::Cache`):`get_or_load(&key, ttl, 取数的 future)`,写库成功后 `invalidate`。键用 `CacheKey::new_with_tenant` / `new_global`(带组织,防串租户);`kind` 带版本号,缓存的结构变了就升。**别缓存带签名的地址**(缓存原始 key,取出来再签)。每个请求都要用整份的大列表不适合放 Redis(每次都要传一遍再解析),留在进程内存。
  - **要自己用 Redis 数据结构**(计数、去重、待落库的数据)的适配器拿 `AppState.redis`:键一律经 `RedisClient::key`,多步操作写成 Lua 脚本;写明 Redis 不可用时怎么办;契约测试内存 / Redis 各跑一遍(`just test-redis`)。
  - 淘汰策略是 `volatile-lru`:**带有效期的键会被淘汰,没设有效期的不会** —— 还没写进数据库的数据不要设有效期,缓存必须设。不支持 Redis Cluster(脚本会同时动几个键)。
- **后台任务**:都在 `app/runtime.rs` 的 `spawn_background_tasks` 里经 `app::supervisor::Supervisor` 起,不直接 `tokio::spawn`:任务写成「循环到 shutdown 置位为止」(`run(self: Arc<Self>, shutdown)`),panic 或提前返回由看管者记 error、退避重启,不带走整个进程。关停分两步:先停收请求、排空最多 10 秒,再停后台任务、等收尾最多 5 秒(加起来要小于 compose 的 `stop_grace_period`)。
- **连接池按用途建**(`infra::pg::PoolUsage`):请求路径等连接 5 秒就放弃(→ 503 `unavailable`)、语句时限 35 秒;后台任务 / 运维工具不设语句时限。应用的连接一律关 JIT(几万行的聚合,编译比执行还久);search / ops 的池每次按参数值规划
  (`PlanCache::ByValue`),其余让 Postgres 自己决定。同一个请求**别在同一个池里并行占几条连接**,池满时会成倍地更早 503;不同的池可以并行。新的长任务用 system 池或 `connect_for_schema_as(.., PoolUsage::Background)`,别跑在请求路径的池上。
- **大表上的列表 / 搜索 / 统计**(账号目录、成员索引、登录日志、监控;百万行也是毫秒级):
  - **总数和统计读汇总表,不现数**:search 的 `account_index_tally` / `admin_user_index_tally` / `auth_event_hour` / `auth_event_ip_day`,ops 的 `route_day` / `db_op_day` /
    `log_record_hour`。时间范围两头不满一格的零头仍读原始行(`infra::rollup_range`),结果和直接数逐个相等。汇总由**语句级触发器**维护,哪条写入路径都不会漏;
    新加汇总照抄 `migrations/search/0010`:函数带 `set search_path from current`、处理 TRUNCATE,迁移里先 `lock table … in share row exclusive mode` 再回填、再挂触发器,
    收回运行时账号的写权限,再带一个重算的函数(`recount_…`:只导数据的恢复会让汇总翻倍,要靠它算回来)。**一个迁移文件只独占一张表**:一个事务先后锁两张,会和还在跑的旧版本互相等死。
  - **每种排序、两个方向都有同形状的部分索引**(可空列的 `NULLS LAST` 正反各一个);谓词写字面量,绑成参数就认不出索引。里层只在索引里取这一页的主键,外层再取整行。
  - **带搜索词、筛选条件的列表,取法交给 `infra::page_gathering::gather`**:随机抽几十个数据页估出占多少(索引用不用、总数怎么数由它定);再按列表顺序**试着取**,看的行数有上限,凑不满一页就先找全。
    别靠规划器猜,也别凭「常见」就顺着列表走到底:符合条件的可能全挤在另一头(搜「zhang」又按用户名升序排)。新列表实现 `FilteredList` 的三条语句就行。
  - **子串搜索**:`search_grams` 二字组 GIN 圈候选 + 原来的 ILIKE 复核(结果只由 ILIKE 定)。开了 RLS 的表用不上它(`@>` / ILIKE 不是 leakproof):把要搜的列 `include` 进列表索引,
    在索引里走一遍本组织。
  - **深翻页离哪头近从哪头扫**(`infra::offset_window`);「先读总数、再从末尾数」的两条语句必须在同一份快照里(`tenant_read_transaction` / `BEGIN_READ_SNAPSHOT`),否则并发写入时错行。
  - **守卫**:`tests/random_conformance.rs` 随机条件下内存 ↔ PG 逐行对拍;`tests/read_amplification.rs` 看翻一页读了多少行,写法退回去就红。大数据量复测 → `scripts/bench/README.md`。
- **中继和投影器有积压时成批处理,平时一条一条来**:
  - 中继一轮最多 1000 条,满 256 条走 NATS 原子批(一起进流、编号先后不变);服务器不支持、没连上就逐条发,每 128 条标记一次。投递仍是**至少一次**,崩溃或确认丢失时
    可能重复最多一轮的量,消费端必须幂等。
  - 投影器一批最多 128 条一个事务,提交后才逐条 ack;整批失败退回逐条,重试、跳过的规则只写在逐条那条路。批量写和逐条写**结果必须一样**(`tests/random_conformance.rs`
    随机对拍),新事件类型两边一起加;投影和 `rebuild_search` 用一把 advisory lock 轮流写。
  - 同一个 durable 只该有一个投影器在消费:多实例、滚动升级新旧重叠时,同一账号的前后事件可能分给两个进程,小编号的会被水位守卫丢掉 —— 重叠过就跑一次 `rebuild_search`。
- **只增不减的表要有保留期**:已发布的 outbox 7 天、失效会话 7 天(`infra::table_retention`,最新一行 outbox 永远留着当 `rebuild_search` 的水位;分批删,一批一个短事务)、登录日志 90 天、ops 各表见下。新加这类表时一起加清理。
- **密码哈希**经 `infra::bounded_hasher` 限并发(核数),而且只在 `spawn_blocking` 里调。
- **监控**:后台「系统监控」页(`/api/v1/admin/monitoring` 实时 + 结论、`/history`、`/gauges`、`/server`、`/dependencies`、`/logs`,需 `ops:read`,系统所有者独占)。实时数据在进程内存(`src/infra/monitor/`,15s 一个快照、留 1 小时);每分钟落盘到 **`ops` schema**(`OPS_DB_HOST`;分钟级 15 天 / 小时级 13 个月 / 明细 30 天),WARN 及以上日志 + 5xx + 慢请求经采集层进 `ops.log_record`(15 天、入库前脱敏);前端错误经 `POST /api/v1/public/client-errors`(`app/client_errors.rs`,免登录、进程内限流)直接写同一张表,service = `web`。不配 ops 库 = 内存里最近 24 小时。分进程时 app 经 `IDM_INTERNAL_URL` 汇总 idm 实时数据(`app/monitoring.rs`)。**服务器、备份**由主机上的脚本每分钟写文件、app 只读(`HOST_REPORT_DIR`,`infra/monitor/host_report.rs`;脚本在 baserust-stack 的 `scripts/prod/host-report.sh`,字段两边一起改),**数据库状况**由 ops 账号查系统视图(`database_report.rs`),都由 `app/monitoring_watch.rs` 每 15 秒取一遍;读数存 `gauge_minute` / `gauge_hour`(加一种 = `Gauge` 加变体)。**请求分前台后台**(`Audience`,算在发出请求的那个页面那边,同 `AuthSurface`):每分钟存三份,进程名 `app`(合计)、`app/frontend`、`app/admin`,错误率、响应时间、页面打开时间的结论也分开下;并发、连接池、数据库、服务器是共用的,不分。没等到结果就断开的请求也记(499,`track_requests.rs` 丢弃时补记):等了一秒以上的算慢、算「没等到结果」,一闪而过的只计数。慢 SQL 里监控自己的语句合成一行(`database_report.rs` 的 `MONITORING_RELATIONS`,ops 加了表要补进去)。**在线人数** = 最近 5 分钟有请求的登录用户,前台后台分开、不含隐藏账号:鉴权中间件记在内存,每分钟写 `ops.active_user`,在库里去重着数(`active_users.rs`)。**正不正常由后端判断**(`assessment.rs`,门槛都在那里,纯函数),页面只显示。埋点函数在 `src/infra/telemetry.rs`(同时写给外部抓取用的 `/metrics`);`/readyz` 逐项检查依赖(`app/probes.rs`)。不引入外部监控套件。`migrations/ops` 的 0003、0004 是拆走的「批量建站」留下的(运维已是单独的项目 ops-stack),表没人用;**文件别删别改**,跑过它们的库会对不上。新的 ops 迁移从 **0018** 开始,0005–0012 被运维项目用掉了。

## API 约定

RESTful。写操作用 **PUT 全量替换、禁 PATCH**(更新 DTO 别为"部分更新"把字段全 `Option`)。动词:`GET` / `POST`(→201) / `PUT`(全量更新) / `DELETE`(→204);path 用复数资源名,`/api/v1` 由 nest 加、别重复。细则见 `adding-a-feature` skill。

## 目录地图

| 路径 | 是什么 | 稳定度 |
|---|---|---|
| `src/app/` | composition root:装配 / 路由 / 启动 / 跨模块适配器 | 稳定 |
| `crates/core/` | **核心 crate `baserust-core`**:`kernel/`(app_error / pagination / sort_order / audit / authorization(目录模块:permission / role_name / policy / access)/ tenant_id / cache)+ `features/<m>/`(model / ports / `<m>_service` / 事件 / 内存适配器) | 稳定(kernel)/ 易变(features) |
| `src/infra/` | 适配器侧横切:config / **http**(错误→HTTP、提取器、分页查询、审计提取器、闭集 schema)/ authorization(TokenScope 提取器 + 登录中间件)/ openapi / operation_permissions / pg / redis_client / redis_cache_store / request_limiter / outbox / jet_stream_publisher / s3_object_store | 稳定 |
| `src/features/<name>/` | 业务模块的适配器:`mod.rs`(重新导出核心)+ `adapters/`(http / `pg_<m>_repo` / bus / projector …;auth、content 只有 HTTP 边界,核心在 idm / content 领域库) | **易变,细节看代码** |
| `src/bin/` | `idm`(分进程入口)、`seed` | 稳定 |
| `migrations/{app,idm,content,search,ops}/` · `tests/` | 各 schema 独立 role;`http_*` 黑盒 HTTP 验收(真实端口 + reqwest,不认识 web 框架,换底座只改 `http_support::serve`)+ `*_api`(axum oneshot)+ `*_conformance` 内存↔PG 对拍 + `openapi_snapshot` + `architecture` | — |

> 业务模块(`src/features/*`)变化快,本文**不记其细节** —— 要看就读代码 / 测试。文档只钉上面这些稳定骨架。

## 命令

全集见 `justfile`。常用:`just dev`(单进程起) · `just test`(全量,`--workspace`) · `just test-http`(只跑黑盒) · `just test-pg`(PG conformance) · `just test-redis`(Redis 契约) · `just test-s3`(minio 冒烟,动了 aws-sdk 的 feature 之后跑) · `just lint` · `just fmt` · `just deny`(依赖的漏洞 / 许可证检查,动了依赖之后跑) · `just openapi-snapshot-accept` · `just seed`。

`just lint` / `just fmt` 除了稳定版工具链还要 nightly 的 rustfmt(只用它的格式化,不用 nightly 编译):
`rustup toolchain install nightly --profile minimal --component rustfmt`。

**Rust 版本有两个,别混**(两个 crate 都是 edition 2024):
- 开发 / CI / 镜像用的版本 = `rust-toolchain.toml` 的 `channel`(现为 1.100);`Dockerfile` 里两处 `FROM rust:<版本>-bookworm` 跟它一致,
  升版本时三处一起改。镜像里的 sqlx-cli 写死版本(`Dockerfile` 里 `--version =0.9.1 --locked`),和 `Cargo.lock` 里的 sqlx 同一版,升 sqlx 时一起改。
- 最低支持版本(MSRV)= 两个 `Cargo.toml` 的 `rust-version`(现为 1.94,由 sqlx 0.9 声明的 `rust-version` 决定,再低 cargo 直接拒绝解析)。
  CI 的 `msrv` job 读工作区根 `Cargo.toml` 的这一行,跑 `cargo +<rust-version> check --workspace --all-features --locked`;
  升依赖抬高了下限,就同步改两个 `rust-version`。本机验证:`cargo +1.94 check --workspace --all-features --locked`。
- CI(`.github/workflows/ci.yml`)另有 `deny` job 每次跑 cargo-deny(本机 `just deny`)。

## 代码风格

遵循 [Google Rust 风格指南](https://google.github.io/styleguide/rustguide.html)。

**工具守的**(过了 `just lint` 就算数):

- 格式:`rustfmt.toml`(`max_width = 100`)+ nightly rustfmt 的三项 `imports_granularity=Module,hex_literal_case=Lower,format_macro_matchers=true`(取值在 justfile 的 `google_fmt`,CI 里同一串);
- lint:`Cargo.toml` 的 `[workspace.lints]`(每条上面写了守的是什么:不 `unwrap`、不 glob 导入、两个以上 bool 参数改枚举、`match` 不用通配代替唯一剩下的变体、压 lint 用 `#[expect(.., reason = "…")]` …)+ `clippy.toml` 的阈值和禁用的方法(路径最多两段、测试里允许 unwrap / expect、不许读中毒锁里的数据);
  edition 2024 里 `std::env::set_var` / `remove_var` 是 unsafe,所以测试也不许改进程环境变量 —— 要换配置就直接给 `Config` 字段赋值(如 `tests/search_projection_p3.rs`);

**要人守的**(评审时看):

- 命名不缩写(`accumulator` 不是 `acc`,`severity` 不是 `sev`);
- `.parse()` / `.into()` / 复杂迭代链的结果在变量声明上标类型,不用 turbofish;
- 公开 API 用 enum 不用 bool 参数,只有一个 bool 的也一样(如 `monitoring::MetricsEndpoint`、`monitor::ProjectorOutcome`;两个以上 clippy 会拦);
- 依赖库(idm / content)里 `#[non_exhaustive]` 的类型:结构体用库给的构造函数建(`AuthUser::new(..).in_tenant(..)`、`UploadContentInput::new(..)` 后再改可选字段),不写结构体字面量;`match` 它们的枚举时已知变体逐个列出,通配分支只兜库以后新加的变体,并在注释里写明依据(「Don't omit patterns on `non_exhaustive` enums when matching」);
- 构造函数按「Naming initialization functions」命名:不会失败的叫 `new()`,有多个时叫 `new_with_xxx()`(如 `AuditContext::new_with_user`、`Page::new_with_offset`、`ProfileView::new_with_profile`);返回 `Result` 的叫 `try_new` / `try_new_with_xxx`;值到值的转换叫 `from_xxx()` 并配同语义的 `From` 实现(如 `infra::http::pagination::Page::from_core` + `From<CorePage<U>>`)。可失败的值转换实现 `TryFrom` / `FromStr`,不另写 `parse` 之类的自定义方法;
- 公开签名收借用的数据用 `&T` / `&[T]` / `&str` / `Option<&T>`,不收 `&Arc<T>` / `&Vec<T>` / `&String` / `&Option<T>`;多字段返回值、多个同类型位置参数用具名结构体(`TimeRange`、`PermissionCheck`、`OffsetPosition`、`AccountCreated`、`OutboundEvent`、`LogOrigin`、`Watermarks`、`DurableConsumer` 等;idm 的 `MemberKey` / `NewUser` / `NewRole` / `NewTenant` / `RoleGrant` 同理);
- 文件 / 叶子模块按主要条目命名(`WidgetService` → `widget_service.rs`),一个文件一个主要条目;非叶子模块(`mod.rs`)只放声明和按名重新导出
  (如 `kernel/authorization/mod.rs`、`infra/monitor/mod.rs`),对外路径不变。单元测试比产品代码还长时,把 `#[cfg(test)] mod tests` 挪到同目录的
  `<模块名>_tests.rs`,在原文件里用 `#[cfg(test)] #[path = "<模块名>_tests.rs"] mod tests;` 挂进来(不建 `<模块>/` 目录,原文件仍是叶子模块;
  如 `seed_tests.rs`、`tenant_admin_service_tests.rs`、`user_admin_service_tests.rs`);
- 锁中毒绝不读里面的数据(clippy 禁了 `PoisonError` 的取值方法):状态可以丢的用 `infra::monitor::lock_or_reset`,丢不得的返回错误(如 `infra::bounded_hasher`)或 `expect`。

**符合指南条款的例外情形**(每条都落在指南的明文例外 / 适用范围里,依据附原文;别「顺手修掉」):

- **`Arc<dyn Port>` 注入端口** —— 两条条款都不构成违反:
  - 「Generics versus `dyn Trait`」原文 *"In libraries, prefer accepting generics … over `dyn Trait`"* 只约束库;按「Apply API design rules in context」,
    baserust(含 `baserust-core`)是 *"Application code — Intended for use in a single application"*,不是库。另外仓储 / 总线要在启动时按配置(`*_DB_HOST` / `NATS_URL` / `REDIS_URL`)
    二选一,运行期多态本来就要 `dyn`。
  - 「Avoid `Rc` and `Arc`」的例外 *"Use `Rc` and `Arc` when the alternative ownership and borrowing structure would be unreasonably complex to write,
    understand, or maintain."* 成立:axum 的 `State<AppState>` 要求 `Clone + 'static`,每个请求 / SSE 流 / `tokio::spawn` 的后台任务都要拿到 `'static` 的端口;同一个实例被
    多个用例和后台任务共享(如资料仓储同时给 `ProfileService` 与 `InProcessProfileDirectory`、widget 事件总线同时给用例和 SSE handler)。改成借用就得给 `AppState`
    带生命周期,与 axum / tokio 的 `'static` 要求冲突。依据也写在 `AppState` 的文档注释上。idm / content 的服务是泛型的(`AuthService<U, S, R, M>` /
    `ContentService<C, O, S>`),这里统一填 `Arc<dyn …>` 起别名 `AppAuthService` / `AppContentService`;`AuthService` 不 `Clone`,`AppState.auth` 持 `Arc<AppAuthService>`。
- **按层命名的叶子模块** —— 「Name source files and leaf modules after the primary user-defined item」:有主要条目的文件都已按条目命名(`widget_service.rs`、
  `in_memory_widget_repo.rs`、`pg_widget_repo.rs`、`app_state.rs` …,一个文件一个主要条目)。剩下的按层 / 按用途命名的文件都是多个同级条目、没有单一主要条目,
  落在原文 *"Leaf modules that are not primarily about any particular abstraction can be named as desired."*:`model.rs` / `ports.rs`(多个类型 / 端口)、
  `http/{dto,routes}.rs`(多个 DTO / handler)、`bus.rs`(PG / NATS 两个总线 + 共用线格式)、`token.rs`(签发 + 验签 + 共用 claim)、`emit.rs`、`rebuild.rs`、
  `store.rs` / `report.rs` / `logs.rs`(监控的多个类型)、`seed.rs` / `router.rs` / `runtime.rs` / `monitoring.rs` 等。以函数为主的模块同理(条款说的是 abstraction)。
- **`features/*/mod.rs` 按名重新导出核心** —— 不再用 glob:「Don't use glob imports」只允许 *"`pub use submodule::*` for non-leaf modules"*,被导出的是另一个
  crate(`baserust-core`)的模块,不是本模块的子模块,不在例外里。现在是 `pub use baserust_core::features::<m>::{model, ports, …, XxxService, …};`,
  `crate::features::<m>::model` 等路径不变;核心新加公开条目要在这里补一行。
- **不加 `#[non_exhaustive]`** —— 条款不适用:「Apply `#[non_exhaustive]` to publicly-exposed enums / public structs with public fields」的适用条件是
  *"If an enum is part of a public API used by other teams"* / *"Structs with public fields that are part of a public API used by other teams"*;baserust 是单一应用,
  没有跨团队的下游调用方。穷尽 match 反而让新增变体在编译期暴露所有该改的地方。
- **`CatchPanicLayer`** —— 「Don't call `panic::catch_unwind`」禁的是自己的代码调用它;指南 2026-12-03 那一版删掉了「纵深防御」的例外,所以它现在是**本项目有意的取舍**,
  不再能引条款。留着的理由:① 指南的理由是代码可能跑在 `panic=abort` 的环境,本项目是只跑在自己镜像里的服务,用默认的 `panic=unwind`;② 不依赖它保证任何性质 ——
  没有它,panic 的请求只是断连,同样不泄露细节,事务原子性、鉴权、租户隔离都不经过它;它只把断连变成统一错误体的 500。自己的代码仍然不许调 `catch_unwind`。依据也写在
  `app/router.rs` 挂它的地方。
- **保留的缩写**(「Avoid abbreviations」的例外 *"Common abbreviations found in Wikipedia"* / *"Abbreviations that are unlikely to be confusing to people outside of your
  project"*):HTTP、API、DB、PG / `Pg`(PostgreSQL)、SSE、JWT、PEM、IdM(`idm`)、DTO、KPI、IP、TTL、S3、NATS、CPU、RSS、URL、UUID、CORS、ACK、p50 / p95 / p99、
  `ms`(毫秒的 SI 符号)、`min` / `max`、`len`(标准库惯例)、repo、config、stats、info、docs;`Ext` 后缀是指南「Naming extension traits」自己规定的;`ops` 是
  数据库 schema 名(`OPS_DB_HOST`);`sslmode` 是 libpq 的参数名。其余公开项一律全称(`Permission`、`Histogram`、`OperationAuthorization`、`timestamp`、`query`、
  `*_seconds`、`*_sequence` …)。
- **保留的单字母名**(同属「Avoid abbreviations」的例外 *"Abbreviations that are unlikely to be confusing to people outside of your project"*):局部变量 / 参数 / 模式绑定一律全称
  (`server`、`client`、`response`、`event`、`error` …),只留这几类:单行的极短闭包参数(`.map(|row| …)` 也行,但 `.filter(|p| p.scope() == …)`、`.map_err(|e| …)` 这种一眼
  看懂的不强改;闭包体跨多行就用全称)、整数下标 `i` / `j`、`fmt(&self, f: &mut Formatter)` 的 `f`(标准库惯例)、宏元变量、泛型参数 `T` / `U` 与生命周期 `'a`。
  channel 两端的私有字段 `tx` / `rx` 与 `ctx`、`env` 按维基百科常见缩写保留。日志字段名(`tracing` 的 key)与线上名同理不随变量改名。
- **线上名字不随 Rust 改名**:JSON 字段 / 查询参数 / 环境变量用 `#[serde(rename = "…")]` 保持原名(`q`、`t`、`ts`、`*_secs`、`open_fds`、`bind_addr`、`app_env` …),
  闭集 schema 名用 `closed_enum_to_schema!(Marker => Enum as "旧名", …)`(`Permission` 的 schema 仍叫 `Perm`);handler / DTO 的文档注释会进 OpenAPI 描述
  和前端生成的类型注释,改它要走 `just openapi-snapshot-accept` 评审,并在 basereact 重新生成 `src/generated/api-types.d.ts`。
- **handler 返回的元组**(`(StatusCode, CookieJar, Json<…>)` 等 axum 响应组合)——「Prefer named fields over tuples」的例外 *"In very local contexts where there is
  unlikely to be any confusion"*:它们只交给 `IntoResponse` 消费,从不按 `.0` / `.1` 取值;测试文件里的私有辅助函数同理。公开 API 的多字段返回值都已是具名结构体。
