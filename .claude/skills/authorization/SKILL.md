---
name: authorization
description: Use when adding or changing an endpoint that needs auth, deciding who can call what, reasoning about why an endpoint returns 403 vs 404, how permissions appear in the OpenAPI docs, or whether to gate on a role.
---

# Authorization (app-owned)

The non-obvious **judgment** — stated so you get the critical calls right *even before* digging through the code. Mechanics (how to wire a gate) = **copy `widget`**: it has a sample of every shape (public / authenticated / perm-gated / ownership / multi-perm AND·OR / tenant-level endpoint inside the admin group); platform-level = copy `users` (gate platform `users:admin`) / `monitoring` (gate owner-only `ops:read`).

## perm is the only currency — never gate on a role

No `if role == "owner"` / `roles.contains(...)` in a handler. Effective auth = `role perms ∩ token scope`, so a raw role-string check **ignores `TokenScope`** → a deliberately down-scoped token (PAT / 3rd-party) sails through your most dangerous endpoint. "Only role X" = gate a `Permission` only X is granted in `seed.toml`. Note `Permission::UsersAdmin` is **platform-level** (platform_admin + superadmin + owner) — gating on it locks tenant *admins* out; for an admin-able action, grant a perm to admin too (or add a dedicated `Permission`). Owner-only = `ops:read` / `platform:superadmins` (`OWNER_ONLY`); superadmin and up = `audit:read` / `platform:roles` (`SUPERADMIN_ONLY`).

## access vs ownership — different categories

| | **access** (capability) | **ownership** (data visibility) |
|---|---|---|
| asks | can you call this? | which rows do you see? |
| where | edge: `require_scoped(perm)` | query/row: `data_access` → `owner_filter` / `allows_created_by` |
| denial | **403** | filtered list / single-row **404** |
| in OpenAPI | oauth2 scope on the op | **nothing** (prose + the 404 only) |

Writes take the same filter: the handler passes `owner_filter()` down (`write_owner` in widget) and the repo puts it in the `WHERE` of the `UPDATE`, so "not yours" is simply 0 rows → 404. Don't read the row first just to compare owners — that is an extra transaction and a gap between check and write. Error order stays 404 before 422 before 409: invalid input never reaches the statement, so `WidgetService::update` reads the row once in that case only.

Non-owner hitting a row that exists → **404, not 403** (404 hides existence; 403 leaks it). A *new* endpoint that wrongly 403s is caught by **no** test — your copied test asserts whatever you wrote. Judgment, not test-enforced.

## read:all *switches ownership mode*, it isn't a gate

`widgets:read:all` is a grantable scope but **no endpoint requires it** — having it → `Access::All`, lacking it → `Access::Own`. Correct, not a missing gate.

## OpenAPI carries access, not ownership

oauth2 scopes = "which perm gates this op". Ownership is runtime/data-dependent → **not expressible**; document it in the response description + the 404. Don't invent an `x-` field.

## where each truth lives

| truth | file |
|---|---|
| which perms exist | `Permission` enum — `crates/core/src/kernel/authorization/permission.rs`(OpenAPI schema 标记类型 `PermissionSchema` 在 `src/infra/authorization.rs`) |
| endpoint → perm (**docs**) | `infra/operation_permissions.rs` — add one row |
| endpoint → perm (**enforce**) | the handler's `require_scoped` |
| role → perms | `RoleName::default_permissions` → `role_permissions` 表(运行期可改) |
| perm 作用域 / 角色作用域 | `Permission::scope()` / `RoleName::scope()`(穷尽 match) |
| user → 租户 + 租户角色 | idm 成员关系 → JWT `tenant_id` / `tenant_roles`(`seed.toml` 的 `tenants = [...]`) |

Doc `security` is **injected from `operation_permissions`** after `split_for_parts` — **never hand-write `security(("oauth2"=...))` in `#[utoipa::path]`**; `every_operation_classified` fail-closes on an unclassified op.

条件闸(只在**请求本身**满足某条件时另要的权限,如 `put_profile` 改别人另要 `profiles:write:all` + `platform:superadmins`)security 表达不了:登记在 `operation_permissions.rs` 的 `CONDITIONAL_PERMISSIONS`(条件是闭集 `Condition`),文档进 operation 的 `x-conditional-scopes` + description 一句,403 描述也要写明这些 scope;`openapi_authz_test::conditional_scopes_documented_and_enforced` 行为钉死。看**目标数据**的条件闸(防接管)仍只写在 403 描述里。

## Red flags
- `if role == ...` / `roles.contains(...)` → gate a perm
- 403 for "not yours" → should be 404
- hand-written `security(("oauth2"=...))` in a path macro → add an `operation_permissions` row
- ownership rule going into OpenAPI `security` → it can't live there

## 多租户:作用域与当前租户(spec §4.3)

- 每个 `Permission` 有作用域:**平台级**(`users:admin` 账号管理、`tenants:admin` 租户管理、`ops:read` 监控、`audit:read` 认证审计、`platform:roles` 平台角色管理、`platform:superadmins` 任免超管、`profiles:*`)只由**平台角色**(token `roles`)授予;**租户级**(其余)只由**当前租户角色**(`tenant_roles`)授予。平台角色**不**自动拿到任何租户的租户级权限。加 `Permission` = 在 `scope()` 的穷尽 match 里判断它属于哪类。
- token 没有当前租户(平台上下文)时要租户级权限 → `require_scoped` 直接 403 `tenant_required`。
- 租户级接口取租户**只用** `CurrentTenant` 提取器(`infra::http::audit`):租户只从 token 来,不收请求体 / 查询参数里的 `tenant_id`,缺了 403 `tenant_required`,**绝不落默认租户**。跨租户的资源 id → 404(同 ownership 口径)。
- 后台准入(`/admin` 组闸 + 后台登录)= 当前租户里的 `admin:login` **或**任一平台级权限(`Policy::require_admin_entry`;文档按 `admin_entry_permissions()` 同源注入成 OR)。
- 后台登录**挑进哪里**(`Policy::admin_login_entry` + idm `login_with`):有效成员关系按 last_used 倒序挑第一个租户角色给了 `admin:login` 的租户;都没有 → 有平台级权限进平台上下文;否则 403(一个成员关系都没有 → `tenant_required`,有 → `forbidden`)。前台登录仍进最近用过的租户。
- **后台组里的租户级接口(读写租户数据)闸用租户级权限**(如 `admin_list_widgets` = `widgets:read`),不用平台级 `users:admin` —— 否则租户管理员进了后台也看不到菜单(前端 access-policies 由 OpenAPI 生成)。平台级权限只闸平台能力(账号、租户、监控、认证审计)。
- 闭集内角色的跨作用域 `role_permissions` 行启动载入时 WARN 并忽略(存量行已由迁移 `app/0007` 清掉,WARN 只为以后新出现的漂移)。
- 新模块的租户落地(核心收 `TenantId`、PG 走 `tenant_transaction`、RLS 迁移、跨租户黑盒测试、`rls_audit`)→ `adding-a-feature` skill 的 Multi-tenancy 一节;本节只管「谁能调」。
- 账号是全局的:建号 / 改密 / 删号 = `users:admin`(平台级);授平台角色、动持平台角色的账号另要分级的 `platform:roles` / `platform:superadmins`(见下一节)。租户管理员管的是**成员关系**(`members:read` / `members:admin`,租户级,`/admin/auth/members*`):按完整用户名把已有账号加进当前租户、设租户角色、移出 —— 成员 id 不在当前租户 → 404。平台管理员管任意租户走 `/admin/platform/tenants/{id}/members*`(`tenants:admin`)。

## 平台角色:系统所有者 + 超管 + 平台管理员(2026-11-26,2026-12-17 加 owner)

- **角色**:平台角色 `owner`(系统所有者,最多一个)/ `superadmin`(超管,可多个)/ `platform_admin`;组织角色 `admin` / `user`。默认权限一层套一层:owner = 全部平台级(随闭集自动增长);superadmin = owner − `OWNER_ONLY`(`platform:superadmins` / `ops:read`);platform_admin = superadmin − `SUPERADMIN_ONLY`(`audit:read` / `platform:roles`)。加平台级 `Permission` 时想清楚哪一层该有:只给所有者 → `OWNER_ONLY`;超管也有、平台管理员没有 → `SUPERADMIN_ONLY`。
- **owner 只由 seed 声明**:任何接口授出 / 去掉它 → 403(账号接口,`assert_owner_untouched`;持 `platform:superadmins` 也不行);注销自己 → 403;组织成员接口里它不是组织角色 → 422。角色目录(`GET /admin/auth/roles`)永不列它;seed 声明给多个账号、或库里已有别的账号持有 → 启动 / seed 报错(`seed::ensure_single_owner`)。没有 owner 也能启动(只 WARN,`seed::warn_if_no_owner`)。
- **superadmin 由 owner 任免**:授出 / 撤销它要 `platform:superadmins`;目录只对持它的调用者列 superadmin。seed 也能声明(可多个),但**只在全新部署时**(库里既没有 owner 也没有 superadmin,`apply` 开头判一次 `bootstrap_superadmins`)授出;之后已有账号不补授(`without_superadmin_regrant`)、库里不存在的超管账号也不新建 —— 撤掉 / 删掉 / 注销的超管不会在重启时被 seed 加回来。库里不存在的账号即使同时声明了 owner 也整条跳过(防按超管改名前的旧用户名新建所有者账号);新建所有者账号写只有 `owner` 的一条。mock 不许声明 owner / superadmin。
- **防接管(分级,最重要)**:对**目标账号持有平台角色**的写操作 —— 账号接口(改信息 / 改资料 / 改角色 / 重置密码 / 删除)、平台成员接口(改角色 / 移出)、组织内成员接口(改角色 / 移出)—— 按目标**最高**的平台角色要权限:owner / superadmin → `platform:superadmins`(只有所有者;所以超管之间不能互相管,超管经后台也动不了自己的账号,自助走 `/me`),其余平台角色(含闭集外名字)→ `platform:roles`。判定在 `platform_authority_required` + `Policy::require_platform_role_authority(actor, scope, target_raw_roles)`;不在 users 模块的 handler 经组合根 `AppState::guard_platform_account`。
  - 目标角色用 **`user_roles` 原始名**(`raw_role_names`),**闭集外的名字算平台角色**(`holds_platform_role`,fail-closed);别用 `AdminUserView.roles`(lossy 读模型,脏数据会让闸失明)。
  - 组织内接口**先确认是本租户成员再判**(别的租户的人仍 404,不借 403 泄露他持平台角色);组织内「按用户名加成员」也判(加进来就移不走);平台 PUT 成员只在「已是成员 = 改角色」时判,平台管理员把人加进新组织不算动他。
  - 成员视图带 `manage_permission`(管他额外要的权限,同一个函数算;平台角色经端口 `MemberPlatformRoles` 按本页的账号批量现读,不逐个查)和兼容字段 `holds_platform_role`,前端据此隐藏按钮。
  - app 进程的 `PUT /profiles/{id}` 查不到目标角色,改别人一律要最高一级 `platform:superadmins`(登记在 `CONDITIONAL_PERMISSIONS`);平台管理员 / 超管改别人的资料走后台接口(那里按目标分级)。
  - 这道闸看目标数据,是 handler 里的条件闸,**不进 `operation_permissions` / OpenAPI security**(文档只在 403 描述里写)。前端按 `/permissions/me` 的权限点判断(账号看 `roles` 分级,成员看 `manage_permission`),后端兜底 403。
- **系统所有者是隐藏账号**(`HIDDEN_PLATFORM_ROLES`):不是权限问题,是可见性 —— 任何列表 / 搜索 / 选择器 / 登录日志 / 统计都不含它(对任何调用者,包括它自己),后台按 id 动它 → **404**(先于防接管闸与任何写,不是 403)。新接口照做:search 投影查询传 `exclude_platform_roles`、idm 列表把隐藏角色加进 `roles_none`、按 id 先 `reject_hidden`;别的进程 / 派生模块用 `AppState.hidden_accounts`。`raw_role_names` / 防接管闸看的原始角色名**不**隐藏它(闸要靠它认出 owner)。
- 平台权限**不穿透**组织数据:平台管理员要看某组织的业务数据,仍得先成为该组织成员(作用域规则不变)。

## 多权限(AND / OR)

- enforcement:`policy.require_all(&user.0, PermissionCheck { scope: &scope.0, required: &[A, B] })`(缺一 403)/ `require_any(...)`(同一个 `PermissionCheck`,任一过,全败 403)——都经 `require_scoped`,role ∩ scope 与 implies 语义不变;两组权限按字段名区分(`scope` = 令牌收窄,`required` = 要检查的),不靠参数位置
- 文档:`OPERATION_PERMISSIONS` 用 `PermissionRequirement::All(&[A, B])`(单 requirement 多 scope = OpenAPI AND)/ `PermissionRequirement::Any(&[A, B])`(多 requirement 各一 scope = OR);单权限 = `All` 单元素特例
- 探针免写:openapi_authz 自动钉 AND(去任一成员必 403)与 OR(每支单独必过)——加多权限端点只需表条目 + handler 同步
- 何时用:AND = 复合能力操作(样板 `purge_preview`:读+删的删除预检);OR = 多来路(样板 `widget_overview`:普通读权 `widgets:read` 或本组织成员管理员 `members:admin` —— 两支都是租户级,租户数据接口不混平台级权限)
- admin 组注意:组注入把后台准入(`admin:login` 或任一平台级权限,OR)与每个 requirement 做积,再去掉被蕴含的支 —— 本身要平台级权限的 op 就只剩它自己