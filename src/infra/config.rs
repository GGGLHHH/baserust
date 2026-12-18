use std::fs;
use std::net::SocketAddr;

use anyhow::Context;
use figment::Figment;
use figment::providers::Env;
use serde::Deserialize;

use crate::infra::percent;

/// 内嵌开发密钥对(keys/,**明文入库是刻意的**:零配置启动铁律)。prod 启动校验拒用(见 AppState::try_new)。
pub const DEVELOPMENT_JWT_PRIVATE_KEY_PEM: &str = include_str!("../../keys/dev-ed25519.pem");
/// 与 [`DEVELOPMENT_JWT_PRIVATE_KEY_PEM`] 配对的内嵌开发公钥(同样只许非 prod 用)。
pub const DEVELOPMENT_JWT_PUBLIC_KEY_PEM: &str = include_str!("../../keys/dev-ed25519.pub.pem");

/// 运行环境。影响:日志格式(prod 走 JSON / 非 prod 走彩色)、是否暴露 /docs、CORS 策略。
/// 环境变量 `APP_ENV`(dev/staging/prod),缺省 dev。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    #[serde(rename = "dev")]
    Development,
    Staging,
    #[serde(rename = "prod")]
    Production,
}

impl Profile {
    #[must_use]
    pub fn is_production(self) -> bool {
        matches!(self, Profile::Production)
    }

    /// 文档端点(/docs、/api-docs/*)只在**非 prod** 暴露 —— prod 收起以减少攻击面。
    #[must_use]
    pub fn expose_docs(self) -> bool {
        !self.is_production()
    }
}

/// 短信通道,环境变量 `SMS_PROVIDER`(闭集),缺省 `dev`。决定手机号登录的验证码怎么发、怎么验。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
pub enum SmsProvider {
    /// `dev`:不发短信,验证码只写进 idm 进程的 info 日志,而且**任意 6 位数字验证码都能通过**(拿到号码就能登录)。
    /// 只给开发 / 联调用;prod 配它启动时打 WARN。
    #[default]
    #[serde(rename = "dev")]
    Development,
}

/// 应用配置。范式:
/// - 字段缺省值用 serde `#[serde(default = ...)]`(替代 Go cleanenv 的 `env-default`)。
/// - 环境变量覆盖经 figment(变量名转小写匹配字段:`BIND_ADDR` -> `bind_addr`)。
/// - 加配置项 = 加字段 + 给默认值(并在 `Default` impl 里同步)。
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// 监听地址,环境变量 `BIND_ADDR`,默认 `0.0.0.0:8080`。
    #[serde(default = "default_bind_addr")]
    #[serde(rename = "bind_addr")]
    pub bind_address: SocketAddr,

    /// 运行环境,`APP_ENV`(dev/staging/prod),默认 dev。决定日志格式 / 是否挂 /docs / CORS 策略。
    #[serde(default)]
    #[serde(rename = "app_env")]
    pub app_environment: Profile,

    /// CORS 允许的源,`CORS_ALLOWED_ORIGINS`(逗号分隔)。**仅 prod 生效**:
    /// prod 用此白名单;dev/staging 走宽松策略(permissive),不读此项。
    #[serde(default)]
    pub cors_allowed_origins: String,

    /// 限流(按 IP)。**opt-in**:`RATE_LIMIT_ENABLED=true` 才启用(零配置静默启动默认关)。
    #[serde(default)]
    pub rate_limit_enabled: bool,
    /// 每 IP 每秒补充令牌数,`RATE_LIMIT_PER_SEC`,默认 10。
    #[serde(default = "default_rate_limit_per_sec")]
    #[serde(rename = "rate_limit_per_sec")]
    pub rate_limit_per_second: u32,
    /// 每 IP 突发上限,`RATE_LIMIT_BURST`,默认 20。
    #[serde(default = "default_rate_limit_burst")]
    pub rate_limit_burst: u32,

    /// 短信通道(手机号登录的验证码),`SMS_PROVIDER`,默认 `dev`(见 [`SmsProvider`])。
    #[serde(default)]
    pub sms_provider: SmsProvider,

    /// Prometheus metrics + `/metrics` 端点。**opt-in**:`METRICS_ENABLED=true` 才启用。
    #[serde(default)]
    pub metrics_enabled: bool,

    /// stdout 日志格式,`LOG_FORMAT`:`json`(机器解析)/ `pretty`(彩色易读)。
    /// 不设 → prod 为 json、其余为 pretty。
    #[serde(default)]
    pub log_format: Option<String>,
    /// idm 进程的内网地址,`IDM_INTERNAL_URL`(如 `http://idm:8080`)。**只在分进程拓扑的 app 进程用**:
    /// 后台监控页由 app 汇总,app 经它拉 idm 的 `/internal/monitoring`;隐藏账号(系统所有者)名单经它问 idm 的
    /// `/internal/hidden-accounts`(`AppState.hidden_accounts`)。不设 = 监控页只显示本进程、隐藏账号名单为空(启动时 WARN)。
    #[serde(default)]
    pub idm_internal_url: Option<String>,

    /// 信任的反向代理层数(nginx 等),`TRUSTED_PROXY_HOPS`,默认 1。
    /// `ClientContext` 解析真实客户端 IP 时,按此值从 X-Forwarded-For 右数第 (N+1) 跳取值(防伪造最左)。
    /// **直连暴露(前面没有反代)必须设 0**:否则客户端自造的单条 XFF 恰是"右数第 1 跳"而被当可信
    /// —— 审计 IP 与限流键(TrustedIpKeyExtractor)都会吃到伪造值。
    #[serde(default = "default_trusted_proxy_hops")]
    pub trusted_proxy_hops: usize,

    /// app 进程是否内嵌 idm,`IDM_EMBEDDED`,默认 true(开发单体 `Both`)。
    /// 生产设 `IDM_EMBEDDED=false` → 只挂 app,idm 走独立 `idm` bin(nginx 按前缀分流)。
    #[serde(default = "default_idm_embedded")]
    pub idm_embedded: bool,

    /// 日志过滤指令,`RUST_LOG`(tracing EnvFilter 语法)。未设 → 按环境缺省(prod=info、非 prod=debug),
    /// 见 [`Config::log_filter`]。
    #[serde(default)]
    pub rust_log: Option<String>,
    /// 文件日志路径,`LOG_FILE`。设了才写文件(dev 观察用,每次启动 truncate);
    /// 容器/生产不设 → 只 stdout,由 docker/k8s 收集。
    #[serde(default)]
    pub log_file: Option<String>,

    /// seed 数据文件路径,`SEED_FILE`。未设 → 编译期嵌入的 `seed.toml`。
    #[serde(default)]
    pub seed_file: Option<String>,
    /// mock 样本数据文件路径,`MOCK_FILE`。未设 → 编译期嵌入的 `mock.toml`。
    #[serde(default)]
    pub mock_file: Option<String>,

    /// 运行时账号连接池(请求路径)的连接数上限,`DB_POOL_MAX`,默认 10。**每个 schema 一个池**:一个进程最多连
    /// app / idm / content / search / ops 五个,再加三个 system 池([`Config::db_system_pool_max`])。
    /// 调大之前先算 Postgres 的 `max_connections`(默认 100)够不够所有进程、所有池分。配 0 按 1 处理。
    #[serde(default = "default_db_pool_max")]
    pub db_pool_max: u32,
    /// system 账号连接池(后台任务 / 平台级读)的连接数上限,`DB_SYSTEM_POOL_MAX`,默认 4。配 0 按 1 处理。
    #[serde(default = "default_db_system_pool_max")]
    pub db_system_pool_max: u32,

    /// app schema 的数据库连接,按 role 分字段(镜像 Go 的 `AppDBConfig`)。
    /// 用 app role 连接,靠 role 的 search_path 落到 app schema,代码/SQL 都不写 schema 前缀。
    /// `APP_DB_HOST` 的存在 = 启用 pg;不设 → widget 仓储走内存(脚手架默认,无需数据库)。
    #[serde(default)]
    pub app_db_host: Option<String>,
    #[serde(default = "default_db_port")]
    pub app_db_port: u16,
    #[serde(default = "default_db_database")]
    pub app_db_database: String,
    #[serde(default = "default_app_db_user")]
    pub app_db_user: String,
    #[serde(default = "default_db_password")]
    pub app_db_password: String,
    #[serde(default = "default_db_sslmode")]
    pub app_db_sslmode: String,

    /// app schema 的 **system 账号**(BYPASSRLS,spec §4.4):后台任务、跨租户的平台级读写,单独连接池。
    /// `APP_DB_SYSTEM_USER`,缺省 = `<APP_DB_USER>_system`(和建库脚本同一套缺省);
    /// host / port / 库 / sslmode 跟运行时账号相同。没设 `APP_DB_HOST` → 没有 system 池(内存模式)。
    #[serde(default)]
    pub app_db_system_user: Option<String>,
    #[serde(default = "default_db_password")]
    pub app_db_system_password: String,

    /// access token 有效秒数,`IDM_ACCESS_TTL_SECS`,默认 900(15min)。
    #[serde(default = "default_access_ttl_secs")]
    #[serde(rename = "idm_access_ttl_secs")]
    pub idm_access_ttl_seconds: i64,
    /// refresh token 有效秒数,`IDM_REFRESH_TTL_SECS`,默认 604800(7天)。
    #[serde(default = "default_refresh_ttl_secs")]
    #[serde(rename = "idm_refresh_ttl_secs")]
    pub idm_refresh_ttl_seconds: i64,

    /// JWT 签发私钥 PEM(Ed25519)。默认内嵌 dev 私钥;生产 idm 进程经 JWT_PRIVATE_KEY_FILE 覆盖。
    #[serde(default = "default_jwt_private_key_pem")]
    pub jwt_private_key_pem: String,
    /// JWT 验签公钥 PEM。默认内嵌 dev 公钥;生产两进程都经 JWT_PUBLIC_KEY_FILE 覆盖。
    #[serde(default = "default_jwt_public_key_pem")]
    pub jwt_public_key_pem: String,
    /// 设了则读该文件覆盖 jwt_private_key_pem(镜像 SEED_FILE 范式;env 里放路径不放多行 PEM)。
    #[serde(default)]
    pub jwt_private_key_file: Option<String>,
    #[serde(default)]
    pub jwt_public_key_file: Option<String>,

    /// 进程内 seed:idm-mounting 进程启动时**幂等**写默认 role/账号(memory 与 PG 都适用)。
    /// `IDM_SEED_ON_START`(true/false)。**未设时默认 = 非 prod 才 seed**(dev 便利;prod 不自动建
    /// superadmin/pwd,要 seed 走显式 `seed` bin)。见 [`Config::seed_on_start`]。
    #[serde(default)]
    pub idm_seed_on_start: Option<bool>,

    /// idm schema 的数据库连接,按 role 分字段(role=idm,镜像 app_db_*)。
    /// `IDM_DB_HOST` 的存在 = idm 走 PG(读 seed 的 superadmin 等);不设 → idm 仓储走内存。
    #[serde(default)]
    pub idm_db_host: Option<String>,
    #[serde(default = "default_db_port")]
    pub idm_db_port: u16,
    #[serde(default = "default_db_database")]
    pub idm_db_database: String,
    #[serde(default = "default_idm_db_user")]
    pub idm_db_user: String,
    #[serde(default = "default_db_password")]
    pub idm_db_password: String,
    #[serde(default = "default_db_sslmode")]
    pub idm_db_sslmode: String,

    /// content schema 的数据库连接,按 role 分字段(role=content,镜像 app_db_*/idm_db_*)。
    /// `CONTENT_DB_HOST` 的存在 = content 仓储走 PG;不设 → content 走内存(脚手架默认,字节走内存 backend)。
    #[serde(default)]
    pub content_db_host: Option<String>,
    #[serde(default = "default_db_port")]
    pub content_db_port: u16,
    #[serde(default = "default_db_database")]
    pub content_db_database: String,
    #[serde(default = "default_content_db_user")]
    pub content_db_user: String,
    #[serde(default = "default_db_password")]
    pub content_db_password: String,
    #[serde(default = "default_db_sslmode")]
    pub content_db_sslmode: String,

    /// content schema 的 **system 账号**(BYPASSRLS,spec §4.4):后台任务、跨租户的平台级读写,单独连接池。
    /// `CONTENT_DB_SYSTEM_USER`,缺省 = `<CONTENT_DB_USER>_system`(和建库脚本同一套缺省);
    /// host / port / 库 / sslmode 跟运行时账号相同。没设 `CONTENT_DB_HOST` → 没有 system 池(内存模式)。
    #[serde(default)]
    pub content_db_system_user: Option<String>,
    #[serde(default = "default_db_password")]
    pub content_db_system_password: String,

    /// search schema 的数据库连接,按 role 分字段(role=search,镜像 content_db_*)。
    /// `SEARCH_DB_HOST` 的存在 = 启用投影读模型(projector 写 + P4 list 读);不设 → 无投影(P4 list 回退)。
    #[serde(default)]
    pub search_db_host: Option<String>,
    #[serde(default = "default_db_port")]
    pub search_db_port: u16,
    #[serde(default = "default_db_database")]
    pub search_db_database: String,
    #[serde(default = "default_search_db_user")]
    pub search_db_user: String,
    #[serde(default = "default_db_password")]
    pub search_db_password: String,
    #[serde(default = "default_db_sslmode")]
    pub search_db_sslmode: String,

    /// search schema 的 **system 账号**(BYPASSRLS,spec §4.4):后台任务、跨租户的平台级读写,单独连接池。
    /// `SEARCH_DB_SYSTEM_USER`,缺省 = `<SEARCH_DB_USER>_system`(和建库脚本同一套缺省);
    /// host / port / 库 / sslmode 跟运行时账号相同。没设 `SEARCH_DB_HOST` → 没有 system 池(内存模式)。
    #[serde(default)]
    pub search_db_system_user: Option<String>,
    #[serde(default = "default_db_password")]
    pub search_db_system_password: String,

    /// ops schema 的数据库连接(role=ops):后台监控的历史指标与日志。app / idm 进程都写。
    /// `OPS_DB_HOST` 的存在 = 启用持久化;不设 → 监控历史只留进程内最近 24 小时、日志只留内存里最近一批,重启清空。
    #[serde(default)]
    pub ops_db_host: Option<String>,
    #[serde(default = "default_db_port")]
    pub ops_db_port: u16,
    #[serde(default = "default_db_database")]
    pub ops_db_database: String,
    #[serde(default = "default_ops_db_user")]
    pub ops_db_user: String,
    #[serde(default = "default_db_password")]
    pub ops_db_password: String,
    #[serde(default = "default_db_sslmode")]
    pub ops_db_sslmode: String,

    /// 运维(1Panel 批量建站)的主密钥 `OPS_SECRET_KEY`:32 字节,标准 base64(`openssl rand -base64 32`)。
    /// 面板 API 密钥用它加密后存库。不设 → 照样启动,只是存不了 / 用不了面板密钥(设置页提示「未启用」);
    /// 填了但格式不对 → 启动失败。换了它就要到设置页重新填一次面板密钥。
    #[serde(default)]
    pub ops_secret_key: Option<String>,

    /// NATS 地址,`NATS_URL`(如 `nats://localhost:2224`,本地 compose 主机端口)—— widget 事件总线选择链的**最高优先**:
    /// 设了 → NatsEventBus(多实例默认);没设但有 app pool → PgEventBus(LISTEN/NOTIFY 退路);
    /// 都没有 → 内存(单实例,最终 fallback)。装配在组合根 `AppState::try_new`。
    #[serde(default)]
    pub nats_url: Option<String>,

    /// Redis 地址,`REDIS_URL`(如 `redis://:密码@redis:6379/0`)—— 多个实例共用的缓存、按 IP 限流的计数、短信验证码。
    /// 不设 → 都在进程内存(**只能跑单实例**:验证码在哪个实例发的就只能到哪个实例验,限额按实例数放大)。
    /// 设了但连不上 → 照常启动,各处按降级处理(见 `infra::redis_client`);地址格式不对 → 启动失败。
    #[serde(default)]
    pub redis_url: Option<String>,
    /// Redis 里所有键的前缀,`REDIS_KEY_PREFIX`,默认 `baserust`。几个项目 / 环境共用一个 Redis 时各设各的。
    #[serde(default = "default_redis_key_prefix")]
    pub redis_key_prefix: String,

    /// S3/minio 对象存储 —— content 模块的字节后端(元数据进 PG,字节进 S3)。
    /// **presence = use S3**:设了 `S3_ENDPOINT` → content 用 minio/S3 backend;不设 → 内存 backend
    /// (脚手架默认,零外部依赖)。其余字段镜像 db 的「全有默认」约定。
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    /// 桶名,`S3_BUCKET`,默认 `content`(compose 的 minio-init 建同名桶)。
    #[serde(default = "default_s3_bucket")]
    pub s3_bucket: String,
    /// 静态访问密钥,`S3_ACCESS_KEY`(minio 默认 minio)。
    #[serde(default = "default_s3_access_key")]
    pub s3_access_key: String,
    /// 静态密钥,`S3_SECRET_KEY`(minio 默认 minio12345)。
    #[serde(default = "default_s3_secret_key")]
    pub s3_secret_key: String,
    /// 区域,`S3_REGION`,默认 `us-east-1`(minio 不校验,但 SDK 需一个值)。
    #[serde(default = "default_s3_region")]
    pub s3_region: String,
    /// presign URL 形态,`S3_PRESIGN_RELATIVE`,默认 false。
    /// false = 绝对 URL(host 来自 `S3_ENDPOINT`,浏览器直连 minio;dev/单域名)。
    /// true = 相对 URL(仅 path+query,浏览器经反代 nginx→minio;prod 边缘 TLS 拓扑,只开 80、零域名配置)。
    /// true 时 `S3_ENDPOINT` 应指内网(如 `http://minio:9000`),nginx 把 `/<bucket>/` 的 Host 固定回它。
    #[serde(default)]
    pub s3_presign_relative: bool,
}

fn default_bind_addr() -> SocketAddr {
    "0.0.0.0:8080".parse().expect("默认监听地址应合法")
}
fn default_redis_key_prefix() -> String {
    "baserust".into()
}
fn default_db_port() -> u16 {
    5432
}
fn default_db_pool_max() -> u32 {
    10
}
fn default_db_system_pool_max() -> u32 {
    4
}
fn default_db_database() -> String {
    "baserust".into()
}
fn default_app_db_user() -> String {
    "app".into()
}
fn default_db_password() -> String {
    "pwd".into()
}
fn default_db_sslmode() -> String {
    "disable".into()
}
fn default_rate_limit_per_sec() -> u32 {
    10
}
fn default_idm_embedded() -> bool {
    true
}
fn default_trusted_proxy_hops() -> usize {
    1
}
fn default_rate_limit_burst() -> u32 {
    20
}
fn default_access_ttl_secs() -> i64 {
    900
}
fn default_refresh_ttl_secs() -> i64 {
    604_800
}
fn default_jwt_private_key_pem() -> String {
    DEVELOPMENT_JWT_PRIVATE_KEY_PEM.into()
}
fn default_jwt_public_key_pem() -> String {
    DEVELOPMENT_JWT_PUBLIC_KEY_PEM.into()
}
fn default_idm_db_user() -> String {
    "idm".into()
}
fn default_content_db_user() -> String {
    "content".into()
}
fn default_ops_db_user() -> String {
    "ops".to_owned()
}

fn default_search_db_user() -> String {
    "search".into()
}
fn default_s3_bucket() -> String {
    "content".into()
}
fn default_s3_access_key() -> String {
    "minio".into()
}
fn default_s3_secret_key() -> String {
    "minio12345".into()
}
fn default_s3_region() -> String {
    "us-east-1".into()
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bind_address: default_bind_addr(),
            app_environment: Profile::default(),
            cors_allowed_origins: String::new(),
            rate_limit_enabled: false,
            rate_limit_per_second: default_rate_limit_per_sec(),
            rate_limit_burst: default_rate_limit_burst(),
            sms_provider: SmsProvider::default(),
            metrics_enabled: false,
            log_format: None,
            idm_internal_url: None,
            trusted_proxy_hops: default_trusted_proxy_hops(),
            idm_embedded: default_idm_embedded(),
            rust_log: None,
            log_file: None,
            seed_file: None,
            mock_file: None,
            db_pool_max: default_db_pool_max(),
            db_system_pool_max: default_db_system_pool_max(),
            app_db_host: None,
            app_db_port: default_db_port(),
            app_db_database: default_db_database(),
            app_db_user: default_app_db_user(),
            app_db_password: default_db_password(),
            app_db_sslmode: default_db_sslmode(),
            app_db_system_user: None,
            app_db_system_password: default_db_password(),
            idm_access_ttl_seconds: default_access_ttl_secs(),
            idm_refresh_ttl_seconds: default_refresh_ttl_secs(),
            jwt_private_key_pem: default_jwt_private_key_pem(),
            jwt_public_key_pem: default_jwt_public_key_pem(),
            jwt_private_key_file: None,
            jwt_public_key_file: None,
            idm_seed_on_start: None,
            idm_db_host: None,
            idm_db_port: default_db_port(),
            idm_db_database: default_db_database(),
            idm_db_user: default_idm_db_user(),
            idm_db_password: default_db_password(),
            idm_db_sslmode: default_db_sslmode(),
            content_db_host: None,
            content_db_port: default_db_port(),
            content_db_database: default_db_database(),
            content_db_user: default_content_db_user(),
            content_db_password: default_db_password(),
            content_db_sslmode: default_db_sslmode(),
            content_db_system_user: None,
            content_db_system_password: default_db_password(),
            search_db_host: None,
            search_db_port: default_db_port(),
            search_db_database: default_db_database(),
            search_db_user: default_search_db_user(),
            search_db_password: default_db_password(),
            search_db_sslmode: default_db_sslmode(),
            search_db_system_user: None,
            search_db_system_password: default_db_password(),
            ops_db_host: None,
            ops_db_port: default_db_port(),
            ops_db_database: default_db_database(),
            ops_db_user: default_ops_db_user(),
            ops_db_password: default_db_password(),
            ops_db_sslmode: default_db_sslmode(),
            ops_secret_key: None,
            nats_url: None,
            redis_url: None,
            redis_key_prefix: default_redis_key_prefix(),
            s3_endpoint: None,
            s3_bucket: default_s3_bucket(),
            s3_access_key: default_s3_access_key(),
            s3_secret_key: default_s3_secret_key(),
            s3_region: default_s3_region(),
            s3_presign_relative: false,
        }
    }
}

/// 拼 Postgres 连接串,user / password / database 百分号编码。
///
/// 生成的密码(如 `openssl rand -base64`)常含
/// `/ + @ ? #` 等 URL 保留字符,直接插值进 `postgres://user:pass@host/db` 会破坏 authority 解析
/// (`/` 提前结束 authority),或让形如 `%XX` 的子串被 sqlx 误 percent-decode 成别的密码 —— 都表现为
/// opaque 的启动期连接失败。编码后 sqlx 连接时 percent-decode 还原。host 不编码(避免破坏 IPv6
/// `[::1]` 的方括号/冒号)。机制收口在 [`crate::infra::percent`](super::percent)。
fn pg_url(
    user: &str,
    password: &str,
    host: &str,
    port: u16,
    database: &str,
    sslmode: &str,
) -> String {
    format!(
        "postgres://{}:{}@{host}:{port}/{}?sslmode={sslmode}",
        percent::encode(user),
        percent::encode(password),
        percent::encode(database),
    )
}

/// system 账号名:显式设了(非空)用它,否则 `<运行时账号>_system`(和建库脚本 10-tenancy-roles.sh 同一套缺省)。
fn system_user(explicit: Option<&str>, runtime: &str) -> String {
    match explicit.filter(|s| !s.is_empty()) {
        Some(name) => name.to_owned(),
        None => format!("{runtime}_system"),
    }
}

/// 把 figment 的解析错误**脱敏**成只含键路径的错误。
///
/// **绝不能把出错的值带进消息**:figment 的 Display 会原样打出来(`invalid type: found unsigned
/// int 755, expected a string for key "APP_DB_PASSWORD"`)—— 那个值就是密钥本身。而 `Config::try_new()`
/// 跑在 `init_tracing` **之前**(见 `app::runtime::run`),anyhow 链直接落**裸 stderr**,
/// 等于把密钥打进控制台/容器日志 —— "原始细节只进日志"这条在这里是最粗暴的破法。
///
/// 顺带给个能诊断的提示:figment 会把纯数字 / true / false **预解析**成数字/布尔,落到 String
/// 字段就是类型错 —— 全数字的密码(如 minio 默认 `12345678`、`20240101` 这种)会让进程直接起不来,
/// 而原始报错只说"期望字符串",完全没提这回事,排查时极易卡住。
fn redact_config_error(error: figment::Error) -> anyhow::Error {
    let key = if error.path.is_empty() {
        "(未知键)".to_owned()
    } else {
        error.path.join(".")
    };
    anyhow::anyhow!(
        "解析环境变量配置失败:`{key}` 的值类型不符。\
         注意纯数字 / true / false 会被预解析成数字/布尔,落到字符串字段即报此错 —— \
         若它是全数字的密码/密钥,请改用含非数字字符的值。(值本身不打印:它可能是密钥)"
    )
}

impl Config {
    /// 从环境变量加载(调用方先 load 过 .env)。**全部环境变量的读取/默认值收口在本文件**:
    /// 加变量 = 加字段(figment 变量名转小写匹配),别在别处 `std::env::var`。
    pub fn try_new() -> anyhow::Result<Self> {
        let mut config: Config = Figment::new()
            .merge(Env::raw())
            .extract()
            .map_err(redact_config_error)?;
        apply_jwt_key_file_overrides(&mut config)?;
        Ok(config)
    }

    /// app schema 的连接串(运行时账号 app)。`None` = 没设 `APP_DB_HOST` → widget 走内存。
    #[must_use]
    pub fn app_database_url(&self) -> Option<String> {
        self.app_db_host.as_ref().map(|host| {
            pg_url(
                &self.app_db_user,
                &self.app_db_password,
                host,
                self.app_db_port,
                &self.app_db_database,
                &self.app_db_sslmode,
            )
        })
    }

    /// app schema 的 system 账号连接串(BYPASSRLS)。`None` = 没设 `APP_DB_HOST`。
    #[must_use]
    pub fn app_system_database_url(&self) -> Option<String> {
        self.app_db_host.as_ref().map(|host| {
            pg_url(
                &system_user(self.app_db_system_user.as_deref(), &self.app_db_user),
                &self.app_db_system_password,
                host,
                self.app_db_port,
                &self.app_db_database,
                &self.app_db_sslmode,
            )
        })
    }

    /// idm schema 的连接串(role=idm)。`None` = 没设 `IDM_DB_HOST` → idm 走内存。
    #[must_use]
    pub fn idm_database_url(&self) -> Option<String> {
        self.idm_db_host.as_ref().map(|host| {
            pg_url(
                &self.idm_db_user,
                &self.idm_db_password,
                host,
                self.idm_db_port,
                &self.idm_db_database,
                &self.idm_db_sslmode,
            )
        })
    }

    /// content schema 的连接串(运行时账号 content)。`None` = 没设 `CONTENT_DB_HOST` → content 走内存。
    #[must_use]
    pub fn content_database_url(&self) -> Option<String> {
        self.content_db_host.as_ref().map(|host| {
            pg_url(
                &self.content_db_user,
                &self.content_db_password,
                host,
                self.content_db_port,
                &self.content_db_database,
                &self.content_db_sslmode,
            )
        })
    }

    /// content schema 的 system 账号连接串(BYPASSRLS)。`None` = 没设 `CONTENT_DB_HOST`。
    #[must_use]
    pub fn content_system_database_url(&self) -> Option<String> {
        self.content_db_host.as_ref().map(|host| {
            pg_url(
                &system_user(
                    self.content_db_system_user.as_deref(),
                    &self.content_db_user,
                ),
                &self.content_db_system_password,
                host,
                self.content_db_port,
                &self.content_db_database,
                &self.content_db_sslmode,
            )
        })
    }

    /// ops schema 的连接串(role=ops)。`None` = 没设 `OPS_DB_HOST` → 监控数据只在进程内存。
    #[must_use]
    pub fn ops_database_url(&self) -> Option<String> {
        self.ops_db_host.as_ref().map(|host| {
            pg_url(
                &self.ops_db_user,
                &self.ops_db_password,
                host,
                self.ops_db_port,
                &self.ops_db_database,
                &self.ops_db_sslmode,
            )
        })
    }

    /// search schema 的连接串(运行时账号 search)。`None` = 没设 `SEARCH_DB_HOST` → 无投影 backend。
    #[must_use]
    pub fn search_database_url(&self) -> Option<String> {
        self.search_db_host.as_ref().map(|host| {
            pg_url(
                &self.search_db_user,
                &self.search_db_password,
                host,
                self.search_db_port,
                &self.search_db_database,
                &self.search_db_sslmode,
            )
        })
    }

    /// search schema 的 system 账号连接串(BYPASSRLS)。`None` = 没设 `SEARCH_DB_HOST`。
    #[must_use]
    pub fn search_system_database_url(&self) -> Option<String> {
        self.search_db_host.as_ref().map(|host| {
            pg_url(
                &system_user(self.search_db_system_user.as_deref(), &self.search_db_user),
                &self.search_db_system_password,
                host,
                self.search_db_port,
                &self.search_db_database,
                &self.search_db_sslmode,
            )
        })
    }

    /// 是否在进程内 seed idm 默认账号(+ demo 数据)。未显式设 `IDM_SEED_ON_START` 时:
    /// - **非 prod** → true(dev/staging 用嵌入的默认账号便利);
    /// - **prod** → 仅当提供了 `SEED_FILE`(= 运维显式给了真账号/密码文件)才 true。
    ///
    /// 容器/prod 无 `just`/`cargo`,只有二进制 —— seed 必须在启动时跑;prod 挂 `SEED_FILE`
    /// (真密码,非仓库里的 `pwd` 弱默认)即在 idm 进程启动幂等建号。没给 SEED_FILE → 不 seed,
    /// 绝不用嵌入默认在 prod 建 superadmin/pwd(这才是原「避免启动期意外写库」真正针对的)。
    /// 幂等:账号已存在则跳过(`seed::apply`),重启不冲掉运维轮换过的密码。
    #[must_use]
    pub fn seed_on_start(&self) -> bool {
        self.idm_seed_on_start
            .unwrap_or(!self.app_environment.is_production() || self.seed_file.is_some())
    }

    /// 日志过滤指令:`RUST_LOG` 优先;未设按环境缺省(prod=info、非 prod=debug)。
    #[must_use]
    pub fn log_filter(&self) -> &str {
        // sqlx::query=warn:压掉 sqlx 每条 SQL 的 info/debug 刷屏,只留慢查询 WARN + 错误。
        // 要看 SQL 调试:显式设 RUST_LOG(如 `RUST_LOG=debug,sqlx::query=debug`)覆盖本默认。
        self.rust_log
            .as_deref()
            .unwrap_or(if self.app_environment.is_production() {
                "info,sqlx::query=warn"
            } else {
                "debug,sqlx::query=warn"
            })
    }

    /// prod CORS 白名单(解析逗号分隔、去空白、去空项)。
    #[must_use]
    pub fn cors_origins(&self) -> Vec<String> {
        self.cors_allowed_origins
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    }
}

/// `JWT_*_KEY_FILE` 覆盖:设了则读文件内容覆盖对应 PEM 字段(镜像 SEED_FILE 范式)。抽成独立函数以便单测,
/// 不依赖 figment/环境变量。
fn apply_jwt_key_file_overrides(config: &mut Config) -> anyhow::Result<()> {
    if let Some(path) = &config.jwt_private_key_file {
        config.jwt_private_key_pem = fs::read_to_string(path)
            .with_context(|| format!("读 JWT_PRIVATE_KEY_FILE {path} 失败"))?;
    }
    if let Some(path) = &config.jwt_public_key_file {
        config.jwt_public_key_pem = fs::read_to_string(path)
            .with_context(|| format!("读 JWT_PUBLIC_KEY_FILE {path} 失败"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::env;

    use figment::providers::Serialized;
    use serde::de::{self, Deserializer, Visitor, value};
    use sqlx::postgres::PgConnectOptions;

    use super::*;

    /// **启动期报错绝不能带上出错的值** —— 它可能就是密钥,而 `Config::try_new()` 跑在
    /// `init_tracing` 之前,错误直接落裸 stderr。figment 的原始 Display 会原样打出该值,
    /// 故必须脱敏成只留键路径。(用字面 provider 造错,不碰进程 env:那是全局状态、并行测试会打架。)
    #[test]
    fn config_parse_error_never_echoes_the_offending_value() {
        // 全数字密码:figment 预解析成数字 → 落到 String 字段即类型错(正是 minio `12345678` 那类)
        let secret = "12345678";
        let secret_as_number: u64 = secret.parse().unwrap();
        let error = Figment::new()
            .merge(Serialized::default("app_db_password", secret_as_number))
            .extract::<Config>()
            .map_err(redact_config_error)
            .expect_err("全数字密码落 String 字段应报错");
        let message = format!("{error:#}");
        assert!(
            !message.contains(secret),
            "报错里不能出现密钥本身: {message}"
        );
        assert!(
            message.contains("app_db_password"),
            "但要指明是哪个键,否则没法排查: {message}"
        );
    }

    /// Rust 字段改成全称后,环境变量名(figment 转小写后的键)保持不变:`BIND_ADDR` / `APP_ENV` /
    /// `RATE_LIMIT_PER_SEC` / `IDM_ACCESS_TTL_SECS` / `IDM_REFRESH_TTL_SECS` 照旧生效,枚举值照旧是 dev / prod。
    #[test]
    fn renamed_fields_keep_their_environment_variable_names() {
        let config: Config = Figment::new()
            .merge(Serialized::default("bind_addr", "127.0.0.1:9999"))
            .merge(Serialized::default("app_env", "prod"))
            .merge(Serialized::default("rate_limit_per_sec", 42))
            .merge(Serialized::default("idm_access_ttl_secs", 61))
            .merge(Serialized::default("idm_refresh_ttl_secs", 62))
            .extract()
            .expect("旧键名应能解析");
        assert_eq!(config.bind_address.to_string(), "127.0.0.1:9999");
        assert_eq!(config.app_environment, Profile::Production);
        assert_eq!(config.rate_limit_per_second, 42);
        assert_eq!(config.idm_access_ttl_seconds, 61);
        assert_eq!(config.idm_refresh_ttl_seconds, 62);
        let development: Config = Figment::new()
            .merge(Serialized::default("app_env", "dev"))
            .extract()
            .expect("dev 应能解析");
        assert_eq!(development.app_environment, Profile::Development);
    }

    /// 连接池上限:不配就是 10 / 4(原先写死在代码里的值),`DB_POOL_MAX` / `DB_SYSTEM_POOL_MAX` 可调。
    #[test]
    fn pool_limits_default_to_previous_constants_and_are_configurable() {
        let defaults: Config = Figment::new().extract().expect("全缺省应能解析");
        assert_eq!(defaults.db_pool_max, 10);
        assert_eq!(defaults.db_system_pool_max, 4);
        assert_eq!(Config::default().db_pool_max, 10);
        assert_eq!(Config::default().db_system_pool_max, 4);

        let config: Config = Figment::new()
            .merge(Serialized::default("db_pool_max", 25))
            .merge(Serialized::default("db_system_pool_max", 2))
            .extract()
            .expect("连接池上限应能解析");
        assert_eq!(config.db_pool_max, 25);
        assert_eq!(config.db_system_pool_max, 2);
    }

    fn config_with_host(host: Option<&str>) -> Config {
        Config {
            app_db_host: host.map(Into::into),
            app_db_port: 6000,
            app_db_database: "db".into(),
            app_db_user: "app".into(),
            app_db_password: "pw".into(),
            app_db_sslmode: "require".into(),
            ..Config::default()
        }
    }

    #[test]
    fn no_host_means_memory() {
        assert!(config_with_host(None).app_database_url().is_none());
    }

    #[test]
    fn url_built_from_role_fields() {
        assert_eq!(
            config_with_host(Some("h")).app_database_url().unwrap(),
            "postgres://app:pw@h:6000/db?sslmode=require"
        );
    }

    #[test]
    fn url_percent_encodes_reserved_userinfo() {
        // 生成的密码常含 URL 保留字符;原样插值会在 '/' 处截断 authority → 连接失败。
        // 编码后 sqlx 的 URL 解析器应能正确解析(且 password 里不再有裸 '/')。
        let mut config = config_with_host(Some("h"));
        config.app_db_password = "p/w@x?y#z ".into();
        let url = config.app_database_url().unwrap();
        assert!(!url.contains("p/w"), "保留字符必须被编码: {url}");
        let _options: PgConnectOptions = url.parse().expect("编码后的连接串必须可解析");
    }

    /// system 账号(BYPASSRLS 的单独连接池):跟运行时账号同 host/port/库,账号缺省 `<运行时>_system`,
    /// 可显式覆盖;没设 host → None(零配置内存模式没有 system 池)。
    #[test]
    fn system_urls_follow_runtime_host_and_default_to_suffixed_role() {
        assert!(config_with_host(None).app_system_database_url().is_none());
        assert!(Config::default().content_system_database_url().is_none());
        assert!(Config::default().search_system_database_url().is_none());

        let mut config = config_with_host(Some("h"));
        assert_eq!(
            config.app_system_database_url().unwrap(),
            "postgres://app_system:pwd@h:6000/db?sslmode=require"
        );
        config.app_db_system_user = Some("ops_bot".into());
        config.app_db_system_password = "s/p".into();
        let url = config.app_system_database_url().unwrap();
        assert!(
            url.starts_with("postgres://ops_bot:s%2Fp@h:6000/db"),
            "{url}"
        );
        // 空串当没设(compose 里 `${X:-}` 会传空串进来)
        config.app_db_system_user = Some(String::new());
        assert!(
            config
                .app_system_database_url()
                .unwrap()
                .starts_with("postgres://app_system:")
        );

        let config = Config {
            content_db_host: Some("pg".into()),
            content_db_user: "media".into(),
            search_db_host: Some("pg".into()),
            ..Config::default()
        };
        assert_eq!(
            config.content_system_database_url().unwrap(),
            "postgres://media_system:pwd@pg:5432/baserust?sslmode=disable"
        );
        assert_eq!(
            config.search_system_database_url().unwrap(),
            "postgres://search_system:pwd@pg:5432/baserust?sslmode=disable"
        );
    }

    /// 只为拿到 [`Config`] 的全部字段名(serde 改名之后的):反序列化走到结构体这一步就把名单带出来,不真的解析。
    struct FieldNames<'names>(&'names mut Vec<&'static str>);

    impl<'de> Deserializer<'de> for FieldNames<'_> {
        type Error = value::Error;

        fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
            Err(de::Error::custom("Config 应是普通结构体"))
        }

        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _name: &'static str,
            fields: &'static [&'static str],
            _visitor: V,
        ) -> Result<V::Value, Self::Error> {
            self.0.extend_from_slice(fields);
            Err(de::Error::custom("名单已取到"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
            option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
            ignored_any
        }
    }

    /// 每个配置项都要写进 `.env.example`(可以是注释掉的可选项):不写,照着它抄 `.env` 的人就不知道有这一项。
    #[test]
    fn every_config_field_is_documented_in_env_example() {
        // 直接塞 PEM 内容:只给测试和内嵌默认值用,部署一律用 JWT_*_KEY_FILE。
        const UNDOCUMENTED: [&str; 2] = ["jwt_private_key_pem", "jwt_public_key_pem"];

        let mut fields = Vec::new();
        let _ = Config::deserialize(FieldNames(&mut fields));
        assert!(fields.contains(&"bind_addr"), "没取到字段名单: {fields:?}");

        let example = include_str!("../../.env.example");
        let documented: HashSet<String> = example
            .lines()
            .filter_map(|line| line.trim_start_matches(['#', ' ']).split_once('='))
            .map(|(key, _)| key.to_lowercase())
            .collect();
        let missing: Vec<&str> = fields
            .into_iter()
            .filter(|field| !UNDOCUMENTED.contains(field) && !documented.contains(*field))
            .collect();
        assert!(missing.is_empty(), ".env.example 里没有: {missing:?}");
    }

    #[test]
    fn log_filter_prefers_rust_log_then_env_default() {
        let mut config = Config::default();
        assert_eq!(config.log_filter(), "debug,sqlx::query=warn");
        config.app_environment = Profile::Production;
        assert_eq!(config.log_filter(), "info,sqlx::query=warn");
        config.rust_log = Some("warn".into());
        assert_eq!(config.log_filter(), "warn");
    }

    /// `SMS_PROVIDER` 闭集:不设 = dev(零环境变量能启动),`dev` 能解析,不认识的值启动报错(不悄悄退回 dev)。
    #[test]
    fn sms_provider_defaults_to_dev_and_rejects_unknown_values() {
        assert_eq!(Config::default().sms_provider, SmsProvider::Development);
        let empty: Config = Figment::new().extract().expect("零配置应能解析");
        assert_eq!(empty.sms_provider, SmsProvider::Development);
        let development: Config = Figment::new()
            .merge(Serialized::default("sms_provider", "dev"))
            .extract()
            .expect("dev 应能解析");
        assert_eq!(development.sms_provider, SmsProvider::Development);
        assert!(
            Figment::new()
                .merge(Serialized::default("sms_provider", "twilio"))
                .extract::<Config>()
                .is_err(),
            "不认识的短信通道要报错"
        );
    }

    #[test]
    fn prod_only_hides_docs() {
        assert!(Profile::Development.expose_docs());
        assert!(Profile::Staging.expose_docs());
        assert!(!Profile::Production.expose_docs());
    }

    /// JWT_*_KEY_FILE 覆盖:设了文件则读内容覆盖 PEM 字段;未设保持内嵌默认。
    #[test]
    fn jwt_key_file_overrides_pem_fields() {
        let directory = env::temp_dir().join("jwt-key-override-test");
        fs::create_dir_all(&directory).unwrap();
        let key_path = directory.join("k.pub.pem");
        fs::write(
            &key_path,
            "-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n",
        )
        .unwrap();
        let mut config = Config::default();
        assert_eq!(
            config.jwt_public_key_pem, DEVELOPMENT_JWT_PUBLIC_KEY_PEM,
            "默认应是内嵌 dev"
        );
        config.jwt_public_key_file = Some(key_path.to_string_lossy().into_owned());
        apply_jwt_key_file_overrides(&mut config).unwrap();
        assert!(
            config.jwt_public_key_pem.contains("fake"),
            "应被文件内容覆盖"
        );
        // 指向不存在的文件 → 报错带路径
        config.jwt_private_key_file = Some("/no/such/key.pem".to_owned());
        assert!(apply_jwt_key_file_overrides(&mut config).is_err());
    }

    #[test]
    fn seed_on_start_prod_needs_seed_file() {
        let seeds = |profile: Profile, seed_file: Option<&str>, explicit: Option<bool>| {
            Config {
                app_environment: profile,
                seed_file: seed_file.map(Into::into),
                idm_seed_on_start: explicit,
                ..Config::default()
            }
            .seed_on_start()
        };
        // 非 prod:恒开(嵌入默认账号便利)。
        assert!(seeds(Profile::Development, None, None));
        // prod 无 SEED_FILE:关(绝不用嵌入的 pwd 弱默认建超管)。
        assert!(!seeds(Profile::Production, None, None));
        // prod + SEED_FILE(运维给了真账号/密码):开(启动幂等建号,容器无外部命令)。
        assert!(seeds(Profile::Production, Some("seed.prod.toml"), None));
        // 显式 IDM_SEED_ON_START 永远优先(prod 无 SEED_FILE 也能强开,反之强关)。
        assert!(seeds(Profile::Production, None, Some(true)));
        assert!(!seeds(
            Profile::Production,
            Some("seed.prod.toml"),
            Some(false)
        ));
    }
}
