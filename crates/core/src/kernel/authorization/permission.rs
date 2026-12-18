//! 权限词表 [`Permission`]:封闭枚举;以及权限的作用域 [`PermissionScope`]。模块总览见上一级 [`crate::kernel::authorization`]。

use idm::RoleScope;
use serde::{Deserialize, Serialize};

/// 权限的**作用域**(spec §4.3)。有效权限 = 平台角色给的**平台级**权限 ∪ 当前租户角色给的**租户级**权限;
/// 平台角色不自动获得任何租户的租户级权限,租户角色也拿不到平台级权限。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum PermissionScope {
    /// 平台级:跨租户的管理能力(账号管理、系统监控、租户管理、按 id 读写全局资料)。只由平台角色(token `roles`)授予。
    Platform,
    /// 租户级:租户内的业务能力(widget、content、后台准入…)。只由当前租户角色(`tenant_roles`)授予,
    /// 且 token 必须带当前租户,否则 403 `tenant_required`。
    Tenant,
}

impl From<RoleScope> for PermissionScope {
    fn from(scope: RoleScope) -> Self {
        match scope {
            RoleScope::Platform => PermissionScope::Platform,
            RoleScope::Tenant => PermissionScope::Tenant,
        }
    }
}

/// 权限词表的**唯一真相**(封闭集)。handler 用变体 `Permission::WidgetWrite`,拼错=编译错。
/// wire 串(TOML / JWT scope)经 `rename` 映射;未知串 → 反序列化失败 → 启动期挡住(fail-fast)。
/// 加权限 = 加一个变体 + `rename`,别处不动。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum Permission {
    #[serde(rename = "widgets:read")]
    WidgetRead,
    /// 越权读:看**所有人**的 widget(否则只看自己创建的)。这是 ownership 的 mode 开关。
    #[serde(rename = "widgets:read:all")]
    WidgetReadAll,
    #[serde(rename = "widgets:write")]
    WidgetWrite,
    /// 越权写:改/删**任何人**的 widget(否则只动自己创建的)。write 侧 ownership mode 开关,
    /// 与 `contents:write:all` / `profiles:write:all` 同范式 —— widget 是被照抄的样板模块,
    /// 读侧有 `widgets:read:all` 而写侧没有,copy 出去的模块就会继承"读自己的、写所有人的"。
    #[serde(rename = "widgets:write:all")]
    WidgetWriteAll,
    #[serde(rename = "widgets:delete")]
    WidgetDelete,
    #[serde(rename = "contents:read")]
    ContentRead,
    /// 越权读:看**所有人**的 content(否则只看自己 owner 的)。ownership 的 mode 开关,仿 widgets:read:all。
    #[serde(rename = "contents:read:all")]
    ContentReadAll,
    #[serde(rename = "contents:write")]
    ContentWrite,
    /// 越权写:改/删**任何人**的 content。write 侧 ownership mode 开关,仿 profiles:write:all。
    #[serde(rename = "contents:write:all")]
    ContentWriteAll,
    #[serde(rename = "contents:delete")]
    ContentDelete,
    /// 账号管理(平台级):建号 / 改账号信息 / 重置密码 / 删号 / 授平台角色、后台改任意人的资料。
    /// 平台管理员与 superadmin 都持;对**持有平台角色的账号**动手另要 [`Permission::PlatformRoles`](superadmin)或
    /// [`Permission::PlatformSuperadmins`](目标持 superadmin / owner,只有系统所有者),见 `platform_authority_required`。
    #[serde(rename = "users:admin")]
    UsersAdmin,
    /// 租户管理(平台级):建 / 改名 / 停用租户、管理任意租户的成员。平台管理员与 superadmin 都持。
    #[serde(rename = "tenants:admin")]
    TenantsAdmin,
    /// 运维(平台级,系统所有者独占):后台「系统监控」(实时 / 历史指标 / 日志查询)。
    #[serde(rename = "ops:read")]
    OpsRead,
    /// 运维(平台级,系统所有者独占):1Panel 面板连接设置、批量建站。能拿到那台服务器的面板控制权,所以只给最高一级。
    #[serde(rename = "ops:manage")]
    OpsManage,
    /// 认证审计(平台级,超管与系统所有者才有):登录日志查询 / 统计 / 实时流、某账号的认证事件。
    #[serde(rename = "audit:read")]
    AuditRead,
    /// 平台角色管理(平台级,superadmin 与系统所有者持有,平台管理员没有):授予 / 撤销平台管理员,
    /// 以及对**持平台管理员角色的账号**做账号管理写操作、在组织里改角色 / 移出(防接管)。
    /// 超管与系统所有者不归它管(要 [`Permission::PlatformSuperadmins`])。
    #[serde(rename = "platform:roles")]
    PlatformRoles,
    /// 任免超级管理员(平台级,系统所有者独占):授予 / 撤销 superadmin,以及对**持 superadmin 或 owner 的账号**做账号管理
    /// 写操作、在组织里改角色 / 移出、按 id 改资料(防接管)。owner 角色本身不经任何接口授予 / 撤销(只由 seed 声明)。
    #[serde(rename = "platform:superadmins")]
    PlatformSuperadmins,
    /// 本租户成员列表(租户级):租户管理员看「成员」页。
    #[serde(rename = "members:read")]
    MembersRead,
    /// 本租户成员管理(租户级):按用户名把已有账号加进本租户、设租户角色、移出。**不能**建账号 / 改密 / 删号
    /// (账号是全局的,那是平台级 `users:admin`)。
    #[serde(rename = "members:admin")]
    MembersAdmin,
    /// 后台准入(backend gate,租户级)。`/api/v1/admin` 组闸 + admin_login 自查用它。
    /// 与平台级权限**拆开**:租户 admin 持它进后台;平台角色(平台管理员 / superadmin)凭任一平台级权限进后台。
    /// 故名为 admin 的租户管理员能登后台,但够不到账号管理 / 监控等平台能力。
    #[serde(rename = "admin:login")]
    AdminLogin,
    #[serde(rename = "profiles:read")]
    ProfileRead,
    #[serde(rename = "profiles:write")]
    ProfileWrite,
    /// 越权写:改**任何人**的 profile(否则只能改自己)。write 侧的 ownership mode 开关,
    /// 镜像 `widgets:read:all` 的 qualifier+implies 范式。
    #[serde(rename = "profiles:write:all")]
    ProfileWriteAll,
}

impl Permission {
    /// 全部变体(catalog / round-trip 测试用)。
    ///
    /// **加变体必须补这里,但没有任何东西会替你发现漏了** —— 说清楚免得误信:`ALL` 是数组字面量,
    /// 加变体不会让它编译失败;round-trip 测试遍历的正是 `ALL`,漏掉的变体只是从不被测。
    /// 真正会拦你的是 `resource()`/`action()`/`qualifier()`/`description()` 那几个**穷尽 match**
    /// (编译不过)—— 它们逼你回来改这个 impl,但补 `ALL` 仍靠自觉。
    /// 而 `ALL` 是**运行期**载荷:superadmin 全权(`default_permissions`)、OpenAPI scope 目录、
    /// seed 权限词表都从它派生 —— 漏一个变体 = superadmin 静默缺权 + 该 scope 不进文档 + 不入库,
    /// 且两个看似能拦住的测试都拦不住(它们两边都从 `ALL` 派生,自洽通过)。
    /// 要根治:用声明宏单源展开 enum + `ALL` + 各投影,让"漏项"不可表达。
    pub const ALL: [Permission; 23] = [
        Permission::WidgetRead,
        Permission::WidgetReadAll,
        Permission::WidgetWrite,
        Permission::WidgetWriteAll,
        Permission::WidgetDelete,
        Permission::ContentRead,
        Permission::ContentReadAll,
        Permission::ContentWrite,
        Permission::ContentWriteAll,
        Permission::ContentDelete,
        Permission::UsersAdmin,
        Permission::TenantsAdmin,
        Permission::OpsRead,
        Permission::OpsManage,
        Permission::AuditRead,
        Permission::PlatformRoles,
        Permission::PlatformSuperadmins,
        Permission::MembersRead,
        Permission::MembersAdmin,
        Permission::AdminLogin,
        Permission::ProfileRead,
        Permission::ProfileWrite,
        Permission::ProfileWriteAll,
    ];

    /// 三段约定 `domain:verb[:qualifier]` 的**第一段**(资源)。从变体投影,**绝不运行期 split wire 串**。
    /// 这些投影是 permission 一等概念的"字段",按需派生、零存储;wire 串与内部比较都不靠它们。
    #[must_use]
    pub fn resource(&self) -> &'static str {
        match self {
            Permission::WidgetRead
            | Permission::WidgetReadAll
            | Permission::WidgetWrite
            | Permission::WidgetWriteAll
            | Permission::WidgetDelete => "widgets",
            Permission::ContentRead
            | Permission::ContentReadAll
            | Permission::ContentWrite
            | Permission::ContentWriteAll
            | Permission::ContentDelete => "contents",
            Permission::UsersAdmin => "users",
            Permission::TenantsAdmin => "tenants",
            Permission::OpsRead | Permission::OpsManage => "ops",
            Permission::AuditRead => "audit",
            Permission::PlatformRoles | Permission::PlatformSuperadmins => "platform",
            Permission::MembersRead | Permission::MembersAdmin => "members",
            Permission::AdminLogin => "admin",
            Permission::ProfileRead | Permission::ProfileWrite | Permission::ProfileWriteAll => {
                "profiles"
            }
        }
    }

    /// **第二段**(动作)。
    #[must_use]
    pub fn action(&self) -> &'static str {
        match self {
            Permission::WidgetRead | Permission::WidgetReadAll => "read",
            Permission::WidgetWrite | Permission::WidgetWriteAll => "write",
            Permission::WidgetDelete => "delete",
            Permission::ContentRead | Permission::ContentReadAll => "read",
            Permission::ContentWrite | Permission::ContentWriteAll => "write",
            Permission::ContentDelete => "delete",
            Permission::UsersAdmin | Permission::TenantsAdmin | Permission::MembersAdmin => "admin",
            Permission::OpsManage => "manage",
            Permission::MembersRead | Permission::OpsRead | Permission::AuditRead => "read",
            // 「平台角色」:动作即管理平台角色(`platform:roles`,用户 2026-11-26 定名,不硬凑动词)
            Permission::PlatformRoles => "roles",
            Permission::PlatformSuperadmins => "superadmins",
            Permission::AdminLogin => "login",
            Permission::ProfileRead => "read",
            Permission::ProfileWrite | Permission::ProfileWriteAll => "write",
        }
    }

    /// **第三段**(限定词,可选)。`read:all` 的 `all`;只读投影,**不是**存储字段、**不是** `read` 上的开关。
    /// 注意这里是 `_ => None` 兜底,**不穷尽** —— 加 `*All` 变体忘了列进来不会编译失败,
    /// 只会让 `wire()` 少掉 `:all` 段、与 serde rename 对不上(`perm_wire_matches_projection` 会红)。
    #[must_use]
    pub fn qualifier(&self) -> Option<&'static str> {
        match self {
            Permission::WidgetReadAll
            | Permission::WidgetWriteAll
            | Permission::ContentReadAll
            | Permission::ContentWriteAll
            | Permission::ProfileWriteAll => Some("all"),
            _ => None,
        }
    }

    /// wire 串 `resource:action[:qualifier]`(从投影合成)。与 serde rename 同源 ——
    /// `perm_wire_matches_projection` 测试钉死两者不漂移。
    #[must_use]
    pub fn wire(&self) -> String {
        match self.qualifier() {
            Some(qualifier) => format!("{}:{}:{qualifier}", self.resource(), self.action()),
            None => format!("{}:{}", self.resource(), self.action()),
        }
    }

    /// **蕴含**:持有本权限即隐含持有这些。`read:all ⇒ read`(能看全部必然能看)。
    /// [`Policy::new`](super::Policy::new) 载入期与 [`Policy::require_scoped`](super::Policy::require_scoped) scope 判定都按它展开 →
    /// 从根消除"只给 `read:all` 漏 `read` → 顶层 `require_scoped(read)` 先 403"的配置坑。
    /// 目前**单层**(被蕴含项自身无再蕴含);将来出现链式 A⇒B⇒C,需在展开处做传递闭包。
    #[must_use]
    pub fn implies(&self) -> &'static [Permission] {
        match self {
            Permission::WidgetReadAll => &[Permission::WidgetRead],
            Permission::WidgetWriteAll => &[Permission::WidgetWrite],
            Permission::ContentReadAll => &[Permission::ContentRead],
            Permission::ContentWriteAll => &[Permission::ContentWrite],
            Permission::ProfileWriteAll => &[Permission::ProfileWrite],
            _ => &[],
        }
    }

    /// 作用域(**穷尽 match**:加变体编译不过,逼你判断它是平台级还是租户级)。
    ///
    /// `admin:login`(后台准入)是**租户级**:租户管理员靠它进后台。平台管理员不靠它 —— 持有任一平台级
    /// 权限即可进后台(见 [`Policy::require_admin_entry`](super::Policy::require_admin_entry))。
    #[must_use]
    pub fn scope(&self) -> PermissionScope {
        match self {
            // 资料全局一份(spec §6.2):按 id 读 / 改任何人的资料是平台级能力,租户管理员没有;
            // 本人读 / 改自己的资料走 `/profiles/me`(仅登录,不需要权限)。
            Permission::UsersAdmin
            | Permission::TenantsAdmin
            | Permission::OpsRead
            | Permission::OpsManage
            | Permission::AuditRead
            | Permission::PlatformRoles
            | Permission::PlatformSuperadmins
            | Permission::ProfileRead
            | Permission::ProfileWrite
            | Permission::ProfileWriteAll => PermissionScope::Platform,
            Permission::WidgetRead
            | Permission::WidgetReadAll
            | Permission::WidgetWrite
            | Permission::WidgetWriteAll
            | Permission::WidgetDelete
            | Permission::ContentRead
            | Permission::ContentReadAll
            | Permission::ContentWrite
            | Permission::ContentWriteAll
            | Permission::ContentDelete
            | Permission::MembersRead
            | Permission::MembersAdmin
            | Permission::AdminLogin => PermissionScope::Tenant,
        }
    }

    /// 人读说明(落 `permissions` 表 / 权限清单)。曾在 `seed.toml` `[[permissions]]`,
    /// 现收进代码 —— **enum 是唯一真相**,词表不再另存镜像。
    #[must_use]
    pub fn description(&self) -> &'static str {
        match self {
            Permission::WidgetRead => "查看自己创建的 widget",
            Permission::WidgetReadAll => "查看所有人的 widget(而非仅自己)",
            Permission::WidgetWrite => "创建 / 修改自己创建的 widget",
            Permission::WidgetWriteAll => "修改 / 删除任何人的 widget(而非仅自己创建的)",
            Permission::WidgetDelete => "删除 widget",
            Permission::ContentRead => "查看内容 / 下载 / 列对象与元数据",
            Permission::ContentReadAll => "查看所有人的内容(而非仅自己)",
            Permission::ContentWrite => "创建 / 上传 / 修改内容与元数据",
            Permission::ContentWriteAll => "修改 / 删除任何人的内容(而非仅自己)",
            Permission::ContentDelete => "删除内容",
            Permission::UsersAdmin => {
                "账号管理:建号 / 改账号信息 / 重置密码 / 删号、后台改资料(平台级;平台管理员 + superadmin)"
            }
            Permission::TenantsAdmin => {
                "租户管理:建 / 改名 / 停用租户、管理任意租户的成员(平台级;平台管理员 + superadmin)"
            }
            Permission::OpsRead => "运维:系统监控、历史指标、日志查询(系统所有者独占)",
            Permission::OpsManage => "运维:1Panel 面板设置与批量建站(系统所有者独占)",
            Permission::AuditRead => {
                "认证审计:登录日志查询 / 统计 / 实时流(superadmin 与系统所有者)"
            }
            Permission::PlatformRoles => {
                "平台角色管理:任命 / 撤销平台管理员,管理持平台管理员角色的账号(superadmin 与系统所有者)"
            }
            Permission::PlatformSuperadmins => {
                "任免超级管理员:任命 / 撤销超管,管理持超管或系统所有者角色的账号(系统所有者独占)"
            }
            Permission::MembersRead => "查看本租户的成员列表(租户级)",
            Permission::MembersAdmin => {
                "管理本租户的成员:按用户名加入已有账号、设租户角色、移出(租户级;不能建账号 / 改密 / 删号)"
            }
            Permission::AdminLogin => {
                "后台准入:登进 /admin 组(admin + superadmin 皆持;与 users:admin 拆开)"
            }
            Permission::ProfileRead => "按 id 查看任意用户资料(平台级;本人读自己走 /profiles/me)",
            Permission::ProfileWrite => "按 id 修改资料(平台级;本人改自己走 /profiles/me)",
            Permission::ProfileWriteAll => "按 id 修改任何人的资料(平台级,而非仅自己)",
        }
    }
}
