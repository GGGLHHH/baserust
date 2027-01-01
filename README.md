# baserust (Rust 后端脚手架)

Go → Rust 迁移的基础脚手架:只含**生产级地基 + 代码范式**,无业务逻辑。
crate 名 `baserust`;示例域 `features/widget/` 是范式样板,加真实业务照抄它。

## 拿脚手架

新项目照这份起,不要 git history:

```bash
npx degit GGGLHHH/baserust my-app    # 只拉当前快照,无 .git;进去再 git init
```

## 开发环境

- Rust 工具链版本由仓库根的 `rust-toolchain.toml` 决定(现为 1.100,`rustup` 会自动装;`Dockerfile` 的构建镜像用同一个版本);命令用 [just](https://github.com/casey/just)。
  两个 crate 都是 edition 2024。最低支持的 Rust 版本(MSRV)是 `Cargo.toml` 的 `rust-version`(现为 1.94,由 sqlx 0.9 决定),CI 的 MSRV job 守着。
- `just lint` / `just fmt` 另外要 nightly 的 rustfmt(Google Rust 风格指南要求的三项格式化配置只有 nightly 支持):
  `rustup toolchain install nightly --profile minimal --component rustfmt`。

## 跑起来

```bash
cp .env.example .env    # 可选;不配也能跑(走内存)
just run                # 或 cargo run
```

默认监听 `.env` 的 `BIND_ADDR`(缺省 `0.0.0.0:8080`),widget 仓储走**内存**、无需数据库。
设 `APP_DB_HOST`(连本地 compose pg)即切 Postgres —— **触发开关是 `APP_DB_HOST`,不是单一 DATABASE_URL**(连接按 role 分字段 `APP_DB_*`,见 `.env.example`)。

接 Postgres 的完整本地流程:

```bash
docker compose up -d pg     # 起库(role/schema 由 initdb 建好)
just migrate-app            # 跑迁移(显式,不在 app 启动时跑)
just dev                    # .env 默认 APP_DB_HOST=localhost → 连 pg
```

## 端点

`/api/v1` 下分三组——`/public` 免登录、`/frontend` 需登录、`/admin` 需后台准入(当前租户的 `admin:login` 或任一平台级权限;组级闸 + 端点内细粒度双层)。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 存活探针 |
| POST | `/api/v1/public/auth/register` | 注册(token 写 httponly cookie) |
| POST | `/api/v1/public/auth/login` | 登录(401 同码同文案防枚举) |
| POST | `/api/v1/public/auth/refresh` | 刷新会话(读 refresh cookie) |
| POST | `/api/v1/public/auth/logout` | 登出,清 cookie(幂等) |
| POST | `/api/v1/public/auth/phone/code` | 发短信验证码(`{phone}`,E.164,格式错 422)→ 204;超限 429 `rate_limited`(见下方「手机号登录」) |
| POST | `/api/v1/public/auth/phone/login` | 手机号 + 验证码登录(`{phone, code}`):号码没有账号就自动注册;200 + `UserResponse` + `created`;验证码错 401 `invalid_credentials` |
| GET | `/api/v1/frontend/widgets/stats` | 当前租户计数(仅登录样板) |
| GET | `/api/v1/frontend/widgets` | 列表,**双模式分页**(offset `?page=&size=` / cursor `?cursor=&size=`) |
| POST | `/api/v1/frontend/widgets` | 创建 |
| GET/PUT/DELETE | `/api/v1/frontend/widgets/{id}` | 取 / 改名 / 软删除 |
| GET | `/api/v1/frontend/widgets/my-count` | 我创建的 widget 数(仅登录样板) |
| GET | `/api/v1/frontend/widgets/purge-preview` | 删除预检(多权限 **AND** 样板:`widgets:read`+`widgets:delete`) |
| GET | `/api/v1/frontend/widgets/overview` | 概览(多权限 **OR** 样板:`widgets:read` 或 `members:admin`,两支都是租户级) |
| GET | `/api/v1/frontend/widgets/events` | SSE 变更事件流(created/updated/deleted;需登录 + `widgets:read`) |
| POST | `/api/v1/frontend/contents/upload` | 一次性上传(multipart/form-data):建 content + object 行、推字节、同步元数据 |
| GET | `/api/v1/frontend/contents` | 列当前用户的内容(单租户) |
| POST | `/api/v1/frontend/contents` | 建内容(仅 content 行,status=created) |
| GET | `/api/v1/frontend/contents/{id}` | 取内容 |
| PUT | `/api/v1/frontend/contents/{id}` | 全量更新内容可编辑字段 |
| DELETE | `/api/v1/frontend/contents/{id}` | 软删内容 |
| GET | `/api/v1/frontend/contents/{id}/preview` | inline 预览;presign 后端 307 跳签名 URL,内存后端代理字节 |
| GET | `/api/v1/frontend/contents/{id}/download` | 下载内容主对象字节(presign 后端 307 跳转) |
| POST | `/api/v1/frontend/contents/upload-url` | 两步上传①:建账+签直传凭证(`upload_url=null` 回退一步上传) |
| POST | `/api/v1/frontend/contents/{id}/confirm-upload` | 两步上传③:核对落桶→销账(幂等;未传 409) |
| GET | `/api/v1/frontend/contents/{id}/objects` | 列某内容的对象 |
| GET | `/api/v1/frontend/contents/{id}/metadata` | 取内容元数据 |
| PUT | `/api/v1/frontend/contents/{id}/metadata` | 全量替换内容元数据(PUT,upsert) |
| GET | `/api/v1/frontend/permissions/me` | 当前令牌的角色 + 有效权限(role ∩ scope,排序;仅登录) |
| GET | `/api/v1/frontend/profiles/me` | 请求者自己的资料(仅登录零 perm;未建 → 200 空资料) |
| PUT | `/api/v1/frontend/profiles/me` | 全量替换 upsert 自己的资料(仅登录零 perm,不要当前租户;201 建/200 替) |
| POST | `/api/v1/frontend/profiles/me/avatar` | 传自己的头像(multipart,栅格图):存成个人内容(不属于任何租户)并绑定 |
| GET | `/api/v1/frontend/profiles/{user_id}` | 按 id 读任意用户资料(`profiles:read`,平台级;资料全局一份) |
| PUT | `/api/v1/frontend/profiles/{user_id}` | 按 id 全量替换资料(`profiles:write`,平台级);`profiles:write:all` 可改任何人 |
| GET | `/api/v1/frontend/profiles/{user_id}/avatar` | 某用户的头像(仅登录;个人内容,跨租户可见) |
| GET/PUT/DELETE | `/api/v1/frontend/auth/me` | 当前用户:查 / 改资料 / 注销(注销需密码) |
| POST | `/api/v1/frontend/auth/me/password` | 改密(撤销所有会话) |
| POST | `/api/v1/frontend/auth/me/password/initial` | 给还没有密码的账号(手机号注册的)设第一份密码(长度规则同注册)→ 204;已有密码 409 |
| POST | `/api/v1/frontend/auth/logout-all` | 撤销所有会话 |
| POST | `/api/v1/admin/auth/login` | 后台登录:验密后进最近用过的、有 `admin:login` 的租户;都没有而有平台级权限 → 平台上下文;否则 403 不发 token(一个租户都没加入 → `tenant_required`,否则 `forbidden`) |
| GET | `/api/v1/admin/auth/me` | 当前管理员(组闸:后台准入) |
| GET | `/api/v1/admin/widgets` | 后台 widget 列表(当前租户;租户级 `widgets:read`,有 `read:all` 看本租户全部、否则只看自己的) |
| GET | `/docs` | Scalar API 文档 UI |
| GET | `/api-docs/openapi.{json,yaml}` | OpenAPI 规范 |

### 手机号登录

验证码 6 位数字、5 分钟有效、最多错 5 次(错满作废,要重新发);同一号码 60 秒只能发一次、24 小时最多 10 次,同一 IP(IPv6 按 /64)每小时最多 30 次,超限 429 `rate_limited`。
验证码和限流计数都在 **idm 进程的内存**里(单实例;重启清空)。验证码对了才调 idm 的 `login_with_verified_phone`(找不到账号再 `register_with_verified_phone`,用户名自动生成、没有密码,
之后可经 `/frontend/auth/me/password/initial` 设密码再用用户名 + 密码登录)。`UserResponse` 带 `phone`(没有为 null)。

短信通道由 `SMS_PROVIDER` 选(闭集,缺省 `dev`,目前也只有它):`dev` **不发短信**,验证码只写进 idm 进程的 info 日志(号码打码),而且**任意 6 位数字验证码都能通过**,
发码照常限流。只给开发 / 联调用:`APP_ENV=prod` 配 `dev` 时 idm 进程启动打 WARN —— 那等于拿到号码就能登录任意手机号账号。

## 加一个业务模块

有项目级 skill **`adding-a-feature`**(加业务时会自动 invoke)。手动概要:核心放 `crates/core/src/features/<name>/`、适配器放 `src/features/<name>/adapters/`,照抄 `widget` 的结构

```
crates/core/src/features/<name>/          核心(独立 crate,依赖里没有任何 web / 数据库 / 消息框架)
  model.rs · ports.rs                     领域模型 / 端口 trait
  <name>_service.rs                       用例(<Name>Service;文件按主要条目命名)
  in_memory_<name>_repo.rs                内存适配器(默认实现 + 核心单测的假适配器)
src/features/<name>/
  mod.rs                                  按名重新导出核心
  adapters/http/{dto,routes,mod}.rs       HTTP 适配器:线格式 DTO ↔ 领域模型、handler、router
  adapters/pg_<name>_repo.rs              仓储实现 Pg<Name>Repo(PG 行结构只在这)
```

然后 **4 处装配**:`features/mod.rs`(`pub mod`)、`app/app_state.rs`(`AppComponents` 加字段 + 装配)、`app/router.rs`(路由 merge 进 `/api/v1`)、`infra/openapi.rs`(tags)。基础设施(分页 / 审计 / 软删除 / 错误契约 / 提取器)全部复用,只写业务特有部分。

## 架构

```
src/
  main.rs · lib.rs        入口(瘦) / 库根(解锁 tests/)
  app/                    装配层:app_state(AppState) · router(build_router)
  infra/                  适配器侧横切:config · http(错误→HTTP / 提取器 / 分页查询)· openapi · pg · outbox …
  health.rs               探针
  features/widget/        业务模块的适配器(adapters/);核心在 crates/core
crates/core/              核心 crate baserust-core:kernel(app_error · pagination · sort_order · audit · authorization · tenant_id)+ 各模块 model / ports / <name>_service / in_memory_*
```

范式要点:

- **六边形(端口与适配器)**:核心是独立 crate `crates/core`,依赖里没有任何 web / 数据库 / 消息框架,由编译器保证依赖只向内;适配器在主 crate 的 `adapters/` 与 `infra/`;`tests/architecture.rs` 守核心依赖清单与模块边界
- **可拔插实现**:`Arc<dyn Repo>` 端口,启动按 `APP_DB_HOST` 注入内存或 Postgres 实现
- **统一不泄露错误契约**:核心 `AppError` → HTTP 适配器 `IntoResponse`,原始细节只进日志、响应只给 `{code,error}`
- **role/schema 隔离**:每个 schema 一个 pg role(role 的 search_path 指向同名 schema),代码/迁移零 schema 前缀
- **多租户账号拆分**:app / content / search 各三个账号 —— `<schema>_owner` 跑迁移、拥有表;`<schema>` 运行时只有 DML、非 owner、受 RLS 约束(`infra::pg::tenant_transaction` 设事务级 `app.tenant_id`);`<schema>_system` BYPASSRLS,给后台任务的单独连接池。建库脚本 `scripts/initdb/10-tenancy-roles.sh`(幂等,老库 `just db-ensure-roles` 升级);`tests/rls_audit.rs` 守「每张表要么租户隔离、要么在全局表白名单」
- **search 读模型(多租户)**:`account_index` 账号目录(全局)+ `admin_user_index` 租户成员索引(主键 `(tenant_id, user_id)`,RLS),投影器与保留期任务用 `search_system` 池写(账号目录运行时账号只读);后台「用户」列表 = 平台账号列表(全部账号,读账号目录,运行时池),租户成员列表读成员索引(运行时池 + 租户事务)。**从多租户之前的版本升级**:search 迁移 0003 建出的成员索引是空的,迁移后跑一次 `rebuild_search`(本地 `cargo run --bin rebuild_search`;生产用 `docker-compose.prod.yml` 的 `rebuild-search` 服务:`docker compose … run --rm --no-deps -T rebuild-search`,它单独拿 idm / app / search 三个库的账号,常驻的 app 容器不拿 idm、search 的;baserust-stack 的 deploy.sh 认出是多租户升级时会自动跑)
- **从多租户之前的版本升级(本机)**:`just db-ensure-roles`(拆账号,**在迁移之前**)→ `just migrate` → `cargo run --bin rebuild_search`。旧数据全部归默认组织;app 启动(和 `seed`)时会把资料引用的旧头像转成个人内容,用 content 的 system 账号改表(UPDATE 权限由 `10-tenancy-roles.sh` 授)。生产步骤见 baserust-stack 的 `scripts/prod/README.md`「从多租户之前的版本升级」
- **search 迁移 0005(账号更新时间 / 成员加入时间)**:`account_index.account_updated_at`、`admin_user_index.added_at` 两列的源头在 idm 库,迁移回填不了,存量行先是空的(列表显示空、排序排最后);升级后跑一次 `rebuild_search`(同上)补齐,之后投影器按事件维护
- **系统所有者是隐藏账号**:持平台角色 `owner` 的账号(全系统最多一个、只由 seed 声明)和 owner 这个角色,不出现在任何列表 / 搜索 / 选择器 / 登录日志 / 统计里(对任何人,包括它自己);后台按 id 访问它 → 404。它照常登录、用 `/me` 管自己。日常管理用 seed 模板(`seed.prod.toml.example`)默认建的超管 `superadmin`。派生模块要排除它用 `AppState.hidden_accounts`(分进程时 app 经 `IDM_INTERNAL_URL` 问 idm 的 `/internal/hidden-accounts`)
- **基础实体**:审计字段(created_by/at · updated_by/at)+ 软删除(`deleted_at`,`base_select` 收口);`updated_at` 由 DB 触发器维护
- **审计上下文**:`AuditContext`(未认证 → Anonymous → created_by NULL;已认证 → 取鉴权中间件 `auth::authenticate` 塞的 `idm::AuthUser` 作 created_by)
- **认证**:httponly cookie + Bearer 兜底;JWT 用 Ed25519 非对称:idm 私钥签发、app 公钥验签(`keys/` dev 对仅开发,prod `just gen-keys`)
- **分页**:offset(跳页+total)/ cursor(keyset on uuid v7)双模式

## 监控

后台「系统监控」页(前端 `/admin/monitoring`,需 `ops:read`,系统所有者独占),六个标签页:

- **总览**:现在正不正常、有哪几件事要处理(后端按 `src/infra/monitor/assessment.rs` 的规则判断),加上请求量、错误率、响应时间、最紧张的资源和各部分的状态。
- **应用**:两个进程各自的请求量 / 错误率 / 延迟(按接口)、数据库操作耗时、内存与 CPU。
- **数据库和依赖**:连接数、谁在等锁、最花时间的 SQL、最大的表、连接池,以及 Redis、NATS、MinIO。用 ops 账号查系统视图,要 `pg_read_all_stats`(建库脚本会授,老卷跑一次 `just db-ensure-roles`)和 `pg_stat_statements`(compose 里的 pg 都带)。
- **服务器**:CPU、内存、磁盘(还有几天写满、被什么占了)、网络、各容器。数据由主机上的脚本每分钟写到 `HOST_REPORT_DIR`(baserust-stack 的 `scripts/prod/host-report.sh`,部署时自动装);本地开发没有,页面上会说明。
- **后台任务**:每天的备份成没成、各后台任务在不在跑。
- 曲线可切 1 小时 / 24 小时 / 7 天 / 30 天 / 90 天 / 1 年,带上一段时间的对比和发版、重启的标记;点曲线上的点跳到那段时间的日志。
- **日志**:WARN 及以上的日志 + 失败请求(5xx)+ 慢请求(≥1 秒)+ 前端错误,按时间段 / 级别 / 服务(app / idm / 前端)/ 关键字 / 请求 ID 筛选。敏感字段(密码、token、cookie…)入库前脱敏。
- **前端错误**:浏览器里的未捕获异常、Promise 拒绝、页面渲染出错由前端(生产构建)经 `POST /api/v1/public/client-errors` 上报(免登录;每 IP 每分钟 30 条、全站每分钟 600 条,超出静默丢弃;页面地址去掉 query),见 `src/app/client_errors.rs`。

历史与日志存在 `ops` schema(`OPS_DB_HOST`,compose 已配),分层保留:分钟级 15 天、小时级 13 个月、接口与数据库明细 30 天、日志 15 天,过期由进程内的任务每小时清理。不配 ops 库也能用:只留内存里最近 24 小时、重启清空。老的 pg 卷先 `just db-ensure-roles` 补建 role,再 `just migrate-ops`。接口:`GET /api/v1/admin/monitoring`(实时 + 结论)、`/history`、`/gauges`、`/server`、`/dependencies`、`/logs`;分进程部署时 app 经 `IDM_INTERNAL_URL` 汇总 idm 的实时数据(同一个地址也用来问隐藏账号名单),历史和日志两个进程都写同一个 ops 库。外部抓取另有 `/metrics`(`METRICS_ENABLED=true`)。

## 部署

生产是单机 docker compose。一键部署(前端 + 后端 + nginx 打成离线部署包,服务器上执行一条命令)在总仓库 **baserust-stack** 的 `scripts/prod/`;本仓库提供它复用的生产 compose、环境变量模板和建库脚本,见 [scripts/prod/README.md](scripts/prod/README.md)。

## 测试

```bash
just test          # 默认:零 DB,单测 + API 集成 + 黑盒 HTTP 验收 + OpenAPI 快照 + 内存侧仓储 conformance
just test-http     # 只跑黑盒 HTTP 验收(tests/http_*.rs:真实端口 + reqwest,换 web 框架时原样当验收标准)
just pg-test-grant # 一次性:给 app_owner(sqlx::test 建库 / 迁移的账号)授 CREATEDB + CREATE ON DATABASE
just test-pg       # repo conformance 打真 PG(sqlx::test 临时库以 app_owner 迁移、仓储走运行时账号 app;再加 RLS 审计)
just test-nats     # 事件总线契约 + JetStream 冒烟打真 NATS
just test-redis    # 短信验证码契约、缓存存储、按 IP 限流、断线恢复打真 Redis
just test-s3       # S3ObjectStore 打真 minio(上传 / 读回 / presign 的 URL 真能用;动了 aws-sdk 的 feature 之后跑)
just test-all      # 内存 + PG + NATS + Redis + minio
just deny          # 依赖的漏洞公告 / 许可证 / 来源(cargo-deny,配置在 deny.toml;动了依赖之后跑,CI 每次都跑)
```

集成测试按「进程级全局状态能否共存」归成三个二进制:`api`(进程内接口与规则测试)、`http`(黑盒 HTTP 验收)、
`conformance`(仓储 / 总线契约),另有三个必须独占进程的单测(见 `Cargo.toml` 的 `[[test]]`)。文件仍然平铺在 `tests/` 下,
由分组根 `tests/{api,http,conformance}.rs` 用 `mod` 引入 —— **新加的测试文件要在对应的根里登记一行 `mod`**,漏了
`test_groups` 守卫会报红。单跑一个文件的测试:`cargo test --test http http_users::`。

这么分是因为每个测试二进制都要链接整个应用:原先 `tests/` 下每个文件一个二进制(四十多个),改一行库代码要全部重链,
默认并发下还会把内存提交量打爆(Windows 上报「页面文件太小」)。合并之后,再加上 dev profile 里依赖不带调试信息
(`[profile.dev.package."*"] debug = false`),重编时间和 `target/` 的体积都降到原来的几分之一。

要量「改了某处有没有变快」:`examples/loadgen.rs` 是一个只依赖 reqwest + tokio 的压测小工具(并发请求、吞吐、延迟分位数),
用法见它的文件头。列表 / 搜索 / 统计这些只有数据多了才看得出快慢的,用 `just bench-seed` 往专用的空库里灌百万级数据、
再 `just bench` 逐个接口量,见 `scripts/bench/README.md`。

防漂移:`widget_repo_contract` 一份契约,内存实现和 PG 实现各跑一遍,任一方在软删过滤/分页/幂等/审计上偏离立刻被抓。

## 命令

```
just run / dev / watch / check / test / test-pg / test-all
just migrate-app / migrate-idm / migrate-add <schema> <name>
just lint / fmt / fix / clean
```

## 栈

axum 0.8 · sea-query 1.0 + sqlx 0.9 · utoipa 6(+ Scalar) · async-nats(事件总线) · redis(共享缓存 / 限流 / 验证码) · figment · tracing · garde · thiserror/anyhow · tokio · time · base64。版本见 `Cargo.toml`。
