//! 角色名 [`RoleName`]:封闭枚举;以及 owner 独占 / superadmin 才有的权限 [`OWNER_ONLY`] / [`SUPERADMIN_ONLY`]、
//! 平台角色判定 [`holds_platform_role`] 与防接管分级 [`platform_authority_required`]、
//! 隐藏角色 [`HIDDEN_PLATFORM_ROLES`] 与隐藏账号判定 [`is_hidden_account`]。
//! 模块总览见上一级 [`crate::kernel::authorization`]。

use std::collections::HashSet;
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};

use idm::RoleScope;
use serde::{Deserialize, Serialize};

use super::permission::{Permission, PermissionScope};

/// 角色名的**唯一真相**(封闭集)。角色本身不做动态 CRUD(角色**有哪些权限**才可运行时改,
/// 见 `role_permissions` 表);故角色集编进代码。wire 串经 `rename`,与 idm.roles.name / JWT
/// claim / `role_permissions.role_name` 同源。加角色 = 加变体 + 补 `ALL`/`display_name`/`scope`/`default_permissions`。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum RoleName {
    /// 系统所有者(平台角色,**最多一个**,只由 seed 声明,不经任何接口授予 / 撤销)。独占任免超级管理员。
    #[serde(rename = "owner")]
    Owner,
    /// 超级管理员(平台角色,可以有多个:seed 声明或由系统所有者在后台任免)。
    #[serde(rename = "superadmin")]
    Superadmin,
    /// 平台管理员(平台角色):超管才有的(认证审计 / 平台角色管理)和所有者独占的(运维 / 任免超管)以外的平台能力。
    #[serde(rename = "platform_admin")]
    PlatformAdmin,
    #[serde(rename = "admin")]
    Admin,
    #[serde(rename = "user")]
    User,
}

impl RoleName {
    /// 全部变体(seed / 目录 / round-trip 测试用)。
    /// 加变体必补这里 —— 同 `Permission::ALL`,**漏了没有任何东西会发现**(数组字面量,不编译失败;
    /// round-trip 测试遍历的就是它)。`as_str()` 的穷尽 match 会逼你回到本 impl,但补 `ALL` 靠自觉。
    pub const ALL: [RoleName; 5] = [
        RoleName::Owner,
        RoleName::Superadmin,
        RoleName::PlatformAdmin,
        RoleName::Admin,
        RoleName::User,
    ];

    /// wire 串(== serde `rename`;单一来源,`role_name_wire_matches` 测试钉死不漂移)。
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            RoleName::Owner => "owner",
            RoleName::Superadmin => "superadmin",
            RoleName::PlatformAdmin => "platform_admin",
            RoleName::Admin => "admin",
            RoleName::User => "user",
        }
    }

    /// 角色作用域(seed 写 idm `roles.scope`):owner / superadmin / platform_admin 是**平台角色**(经 `user_roles`、进 JWT `roles`);
    /// admin / user 是**租户角色**(经 `member_roles` 按租户授予)。同一角色名只属于一类(spec §4.1)。
    #[must_use]
    pub fn scope(&self) -> RoleScope {
        match self {
            RoleName::Owner | RoleName::Superadmin | RoleName::PlatformAdmin => RoleScope::Platform,
            RoleName::Admin | RoleName::User => RoleScope::Tenant,
        }
    }

    /// 人读显示名(seed idm.roles.display_name)。
    #[must_use]
    pub fn display_name(&self) -> &'static str {
        match self {
            RoleName::Owner => "系统所有者",
            RoleName::Superadmin => "超级管理员",
            RoleName::PlatformAdmin => "平台管理员",
            RoleName::Admin => "管理员",
            RoleName::User => "普通用户",
        }
    }

    /// **bootstrap 默认**权限(seed 写进 `role_permissions`,`ON CONFLICT DO NOTHING` 不覆盖运行期改动)。
    /// 每个角色只配**与自己作用域相同**的权限(跨作用域的行载入时会被忽略,见 [`Policy::new`](super::Policy::new))。
    /// owner = 全部**平台级**权限(随闭集自动增长,消除"加平台权限忘补"漂移);superadmin = 全部平台级权限**减去**
    /// owner 独占的 [`OWNER_ONLY`](任免超管、运维);platform_admin 再减去 superadmin 才有的 [`SUPERADMIN_ONLY`]
    /// (认证审计 / 平台角色管理)。平台角色的租户级能力来自在租户里兼任的租户角色(默认租户的 admin)。
    /// 运行期真值以库为准。
    #[must_use]
    pub fn default_permissions(&self) -> Vec<Permission> {
        let platform = Permission::ALL
            .into_iter()
            .filter(|p| p.scope() == PermissionScope::Platform);
        match self {
            RoleName::Owner => platform.collect(),
            RoleName::Superadmin => platform.filter(|p| !OWNER_ONLY.contains(p)).collect(),
            RoleName::PlatformAdmin => platform
                .filter(|p| !OWNER_ONLY.contains(p) && !SUPERADMIN_ONLY.contains(p))
                .collect(),
            RoleName::Admin => vec![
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
                Permission::MembersRead,
                Permission::MembersAdmin,
                Permission::AdminLogin,
            ],
            RoleName::User => vec![
                Permission::WidgetRead,
                Permission::ContentRead,
                Permission::ContentWrite,
            ],
        }
    }
}

/// 系统所有者独占的平台级权限:superadmin 与平台管理员默认都不给 —— 任免超管、管理持超管 / 所有者角色的账号,
/// 以及运维(系统监控:实时 / 历史指标、日志查询;1Panel 面板设置与批量建站)。
pub const OWNER_ONLY: [Permission; 3] = [
    Permission::PlatformSuperadmins,
    Permission::OpsRead,
    Permission::OpsManage,
];

/// superadmin(及 owner)才有的平台级权限:平台管理员默认不给(认证审计、平台角色管理)。
pub const SUPERADMIN_ONLY: [Permission; 2] = [Permission::AuditRead, Permission::PlatformRoles];

/// **隐藏的平台角色**:持有它的账号(**隐藏账号**)和这个角色本身,不出现在任何列表 / 搜索 / 选择器 / 登录日志 / 统计里,
/// 对任何调用者都一样(包括隐藏账号自己);后台按 id 访问隐藏账号 → 404(和不存在一样)。隐藏账号照常登录、
/// 用 `/me` 类的本人接口(前端靠 `/me` 的 roles 判断能否进后台)。目前只有系统所有者:全系统最多一个、只由 seed 声明,
/// 不该被任何人在后台看到、选中或动到。
pub const HIDDEN_PLATFORM_ROLES: [RoleName; 1] = [RoleName::Owner];

/// 这组**原始**角色名(`user_roles` 原样,未经闭集过滤)里有没有 [`HIDDEN_PLATFORM_ROLES`] —— 有就是隐藏账号。
/// 按 wire 串精确比较(角色名是机器码,不做大小写折叠)。
#[must_use]
pub fn is_hidden_account(raw_role_names: &[String]) -> bool {
    raw_role_names.iter().any(|name| {
        HIDDEN_PLATFORM_ROLES
            .iter()
            .any(|hidden| hidden.as_str() == name)
    })
}

/// [`HIDDEN_PLATFORM_ROLES`] 的 wire 串(喂给按角色**名**过滤的 idm 列表 / search 投影查询:`roles_none`、
/// `roles_any`、`exclude_platform_roles`)。
#[must_use]
pub fn hidden_role_names() -> Vec<String> {
    HIDDEN_PLATFORM_ROLES
        .iter()
        .map(|role| role.as_str().to_owned())
        .collect()
}

/// 这组**原始**平台角色名(`user_roles` 原样,未经闭集过滤)里有没有平台角色 —— 防接管闸用它判断目标账号。
/// 闭集内按 [`RoleName::scope`];**闭集外的名字一律算平台角色**(fail-closed:`user_roles` 里本就只该有平台角色,
/// 运维手工塞的未知角色可能持有真权限,宁可让 superadmin 来管,也不让闸因脏数据失明)。闭集内的租户角色
/// (多租户之前遗留在 `user_roles` 的 admin / user 行,不生效)不算。
#[must_use]
pub fn holds_platform_role(raw_role_names: &[String]) -> bool {
    raw_role_names
        .iter()
        .any(|n| RoleName::from_str(n).map_or(true, |r| r.scope() == RoleScope::Platform))
}

/// 防接管分级:对持有这组**原始**平台角色名(`user_roles` 原样)的账号动手、或把这些角色授出去,操作者**额外**要什么权限。
/// 取最高一级:有 owner / superadmin → [`Permission::PlatformSuperadmins`](只有系统所有者;所有者最多一个,所以动所有者
/// 账号 = 只有它本人,超管之间也不能互相管);有其他平台角色(含闭集外名字,口径同 [`holds_platform_role`],fail-closed)
/// → [`Permission::PlatformRoles`];没有平台角色 → `None`(普通账号由各端点自己的闸管)。
#[must_use]
pub fn platform_authority_required(raw_role_names: &[String]) -> Option<Permission> {
    let top_tier = raw_role_names.iter().any(|n| {
        matches!(
            RoleName::from_str(n),
            Ok(RoleName::Owner | RoleName::Superadmin)
        )
    });
    if top_tier {
        Some(Permission::PlatformSuperadmins)
    } else if holds_platform_role(raw_role_names) {
        Some(Permission::PlatformRoles)
    } else {
        None
    }
}

impl RoleName {
    /// wire 串集合 → 闭集,**lossy**:不在闭集的(存量部署遗留 / 手工 INSERT 的旧角色名)
    /// 跳过 + warn,绝不 panic —— 一行脏数据不该打挂整个读路径(login/me/用户列表/权限清单)。
    /// closed-enums skill 的「数据异常就炸」只背书单写者不变量;角色行存在版本偏斜面(旧 seed、运维手改)。
    #[must_use]
    pub fn parse_lossy<I: IntoIterator<Item = String>>(roles: I) -> Vec<RoleName> {
        roles
            .into_iter()
            .filter_map(|name| match name.parse() {
                Ok(role) => Some(role),
                Err(_) => {
                    Self::warn_unknown(&name);
                    None
                }
            })
            .collect()
    }

    /// 闭集外角色名的统一告警口径:每进程每名 **一次**(该路径在热读位置 —— list 每行 /
    /// me 每请求,一条存量脏数据不该刷屏)。parse_lossy 与角色目录过滤共用。
    ///
    /// # Panics
    ///
    /// 记录「已告警名字」的进程级锁中毒(别的线程持锁时 panic)时 panic —— 不去取中毒锁里的数据。
    pub fn warn_unknown(role: &str) {
        static WARNED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
        let warned = WARNED.get_or_init(Default::default);
        let first_time = warned
            .lock()
            .expect("告警去重锁未中毒(持锁区只做一次 HashSet::insert)")
            .insert(role.to_owned());
        if first_time {
            tracing::warn!(role = %role, "角色名不在 RoleName 闭集内,读模型跳过(存量脏数据?)");
        }
    }
}

/// wire 串(JWT claim / idm.roles.name)→ 枚举,给读模型强类型化用(镜像 `AuthEventType::FromStr`)。
impl FromStr for RoleName {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // 经 ALL × as_str 查表:不再手写第三份 wire 映射(serde rename / as_str 之外),加变体零改动。
        RoleName::ALL
            .into_iter()
            .find(|r| r.as_str() == value)
            .ok_or_else(|| format!("未知角色名: {value}"))
    }
}
