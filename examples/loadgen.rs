//! 压测小工具:对一个跑着的 baserust 发并发请求,报吞吐和延迟分位数 —— 给「改了 X 有没有变快」一个能复现的数字。
//!
//! 只用测试已经在用的 reqwest + tokio(dev-dependencies),不进任何发布产物。用法:
//!
//! ```text
//! # 先起服务(内存模式零依赖;要量数据库路径就配上 *_DB_HOST)。要用 release 构建,debug 的数字没有意义。
//! BIND_ADDR=127.0.0.1:18137 cargo run --release
//! # 另一个终端
//! cargo run --release --example loadgen -- --base http://127.0.0.1:18137 --scenario widgets --concurrency 32 --seconds 10
//! ```
//!
//! 场景(`--scenario`):
//! - `health`:`GET /health`,不过鉴权、不碰仓储 —— 框架和中间件栈的底噪;
//! - `widgets`:登录后 `GET /api/v1/frontend/widgets`,过鉴权 + 一次仓储读(列表);
//! - `create`:登录后 `POST /api/v1/frontend/widgets`,一次仓储写。**每个请求留下一行数据**:内存模式下列表是全表扫描,
//!   跑过 `create` 之后再量 `widgets` 会慢几个数量级 —— 要比较就先量读、后量写,或者重启服务;
//! - `login`:`POST /api/v1/public/auth/login`,耗时由 argon2 主导(量的是 CPU,不是 I/O);
//! - `get`:登录后 `GET <--path>`,任意一个读接口。`/api/v1/admin` 下的走后台登录。后台各列表在百万级数据下的一整套见
//!   `scripts/bench/`(`just bench-seed` / `just bench`)。
//!
//! 其它参数:`--username` / `--password`(默认 seed 里的 `admin` / `pwd`)。
//!
//! 数字只在**同一台机器、同一种构建、同样的并发**下可比。压测机和服务在同一台机器上会互相抢 CPU,
//! 所以看的是两次测量之间的相对变化,不是绝对值。

use reqwest::{Client, StatusCode};
use serde_json::json;
use std::env;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::task::JoinSet;

const USAGE: &str = "用法: loadgen [--base URL] [--scenario health|widgets|create|login|get] [--path PATH] \
                     [--concurrency N] [--seconds N] [--username NAME] [--password PASSWORD]";

/// 压测场景(见文件头)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    Health,
    Widgets,
    Create,
    Login,
    Get,
}

impl Scenario {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "health" => Some(Self::Health),
            "widgets" => Some(Self::Widgets),
            "create" => Some(Self::Create),
            "login" => Some(Self::Login),
            "get" => Some(Self::Get),
            _ => None,
        }
    }

    /// 这个场景的请求该得到的状态码;别的都算失败。
    fn expected_status(self) -> StatusCode {
        match self {
            Self::Create => StatusCode::CREATED,
            Self::Health | Self::Widgets | Self::Login | Self::Get => StatusCode::OK,
        }
    }

    /// 发请求前要不要先登录(拿 httponly cookie)。
    fn needs_session(self) -> bool {
        matches!(self, Self::Widgets | Self::Create | Self::Get)
    }
}

/// 命令行参数。
#[derive(Clone, Debug)]
struct Options {
    base: String,
    scenario: Scenario,
    /// `get` 场景请求的路径(含查询参数)。
    path: String,
    concurrency: usize,
    duration: Duration,
    username: String,
    password: String,
    /// 本次运行的标记,拼进 `create` 场景的 widget 名字里:名字在同一个创建者下唯一,
    /// 不带它的话第二次跑就全是 409。
    run_tag: u128,
}

fn parse_options(arguments: &[String]) -> Result<Options, String> {
    let mut options = Options {
        base: "http://127.0.0.1:8137".to_owned(),
        scenario: Scenario::Health,
        path: "/health".to_owned(),
        concurrency: 32,
        duration: Duration::from_secs(10),
        username: "admin".to_owned(),
        password: "pwd".to_owned(),
        run_tag: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos()),
    };
    let mut remaining = arguments.iter();
    while let Some(flag) = remaining.next() {
        let value = remaining
            .next()
            .ok_or_else(|| format!("{flag} 后面缺一个值"))?;
        match flag.as_str() {
            "--base" => options.base = value.trim_end_matches('/').to_owned(),
            "--scenario" => {
                options.scenario =
                    Scenario::from_name(value).ok_or_else(|| format!("不认识的场景: {value}"))?;
            }
            "--path" => options.path.clone_from(value),
            "--concurrency" => {
                let concurrency: usize = value
                    .parse()
                    .map_err(|_| format!("--concurrency 要一个正整数: {value}"))?;
                options.concurrency = concurrency.max(1);
            }
            "--seconds" => {
                let seconds: u64 = value
                    .parse()
                    .map_err(|_| format!("--seconds 要一个正整数: {value}"))?;
                options.duration = Duration::from_secs(seconds.max(1));
            }
            "--username" => options.username.clone_from(value),
            "--password" => options.password.clone_from(value),
            _ => return Err(format!("不认识的参数: {flag}")),
        }
    }
    Ok(options)
}

/// 一个并发连接跑完后的统计。
#[derive(Default)]
struct WorkerReport {
    /// 每个成功请求的耗时(微秒)。
    latencies_micros: Vec<u64>,
    /// 状态码不对或网络层失败的请求数。
    errors: u64,
}

/// 每个并发连接一个客户端:各自的连接、各自的 cookie(和浏览器一样)。不走系统代理。
fn new_client() -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .cookie_store(true)
        .build()
        .map_err(|error| format!("建 HTTP 客户端失败: {error}"))
}

async fn login(client: &Client, options: &Options) -> Result<(), String> {
    // 前台、后台各一个会话:后台接口只认后台登录的 cookie。
    let surface = if options.scenario == Scenario::Get && options.path.starts_with("/api/v1/admin")
    {
        "admin"
    } else {
        "public"
    };
    let response = client
        .post(format!("{}/api/v1/{surface}/auth/login", options.base))
        .json(&json!({ "identifier": options.username, "password": options.password }))
        .send()
        .await
        .map_err(|error| format!("登录请求发不出去(服务起了吗?): {error}"))?;
    if response.status() == StatusCode::OK {
        Ok(())
    } else {
        Err(format!("登录失败: HTTP {}", response.status()))
    }
}

/// 发一个请求并读完响应体,返回状态码。
async fn send_one(
    client: &Client,
    options: &Options,
    worker: usize,
    sequence: u64,
) -> reqwest::Result<StatusCode> {
    let base = &options.base;
    let request = match options.scenario {
        Scenario::Health => client.get(format!("{base}/health")),
        Scenario::Widgets => client.get(format!("{base}/api/v1/frontend/widgets")),
        Scenario::Create => client
            .post(format!("{base}/api/v1/frontend/widgets"))
            .json(&json!({ "name": format!("loadgen-{}-{worker}-{sequence}", options.run_tag) })),
        Scenario::Get => client.get(format!("{base}{}", options.path)),
        Scenario::Login => client
            .post(format!("{base}/api/v1/public/auth/login"))
            .json(&json!({ "identifier": options.username, "password": options.password })),
    };
    let response = request.send().await?;
    let status = response.status();
    response.bytes().await?;
    Ok(status)
}

async fn run_worker(
    options: Options,
    worker: usize,
    deadline: Instant,
) -> Result<WorkerReport, String> {
    let client = new_client()?;
    if options.scenario.needs_session() {
        login(&client, &options).await?;
    }
    let expected = options.scenario.expected_status();
    let mut report = WorkerReport::default();
    let mut sequence = 0;
    while Instant::now() < deadline {
        let started = Instant::now();
        let outcome = send_one(&client, &options, worker, sequence).await;
        let elapsed = started.elapsed();
        sequence += 1;
        match outcome {
            Ok(status) if status == expected => {
                let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
                report.latencies_micros.push(micros);
            }
            Ok(_) | Err(_) => report.errors += 1,
        }
    }
    Ok(report)
}

/// 已排好序的耗时里取分位数(毫秒)。`fraction` 取 0.5 / 0.95 / 0.99 这样的值。
fn percentile_millis(sorted_micros: &[u64], fraction: f64) -> f64 {
    if sorted_micros.is_empty() {
        return 0.0;
    }
    let last = sorted_micros.len() - 1;
    // 下标本来就是近似位置:向上取整后截成整数(非负、不超过切片长度),再用 min 兜住上界。
    let index = ((last as f64) * fraction).ceil() as usize;
    micros_to_millis(sorted_micros[index.min(last)])
}

fn micros_to_millis(micros: u64) -> f64 {
    // 换算成毫秒只为打印,u64 → f64 的精度损失无所谓。
    micros as f64 / 1000.0
}

async fn run(options: Options) -> Result<(), String> {
    // 先单发一次:服务没起、账号不对这类问题在这里就报,不用等并发跑完。
    let probe = new_client()?;
    if options.scenario.needs_session() {
        login(&probe, &options).await?;
    }
    let status = send_one(&probe, &options, usize::MAX, 0)
        .await
        .map_err(|error| format!("探测请求失败(服务起了吗?): {error}"))?;
    if status != options.scenario.expected_status() {
        return Err(format!("探测请求返回 HTTP {status},不是预期的状态码"));
    }

    let started = Instant::now();
    let deadline = started + options.duration;
    let mut workers = JoinSet::new();
    for worker in 0..options.concurrency {
        workers.spawn(run_worker(options.clone(), worker, deadline));
    }
    let mut latencies_micros = Vec::new();
    let mut errors = 0;
    while let Some(joined) = workers.join_next().await {
        let report = joined.map_err(|error| format!("压测任务异常退出: {error}"))??;
        latencies_micros.extend(report.latencies_micros);
        errors += report.errors;
    }
    let elapsed = started.elapsed().as_secs_f64();
    latencies_micros.sort_unstable();

    let requests = latencies_micros.len();
    let throughput = requests as f64 / elapsed;
    println!(
        "scenario={:?} concurrency={} seconds={:.1}",
        options.scenario, options.concurrency, elapsed
    );
    println!("requests={requests} errors={errors} throughput={throughput:.0} req/s");
    println!(
        "latency_ms p50={:.2} p95={:.2} p99={:.2} max={:.2}",
        percentile_millis(&latencies_micros, 0.50),
        percentile_millis(&latencies_micros, 0.95),
        percentile_millis(&latencies_micros, 0.99),
        latencies_micros
            .last()
            .copied()
            .map_or(0.0, micros_to_millis),
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let options = match parse_options(&arguments) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(options).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
