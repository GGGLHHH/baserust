//! 进程启动样板:`run(select_mount)` —— 读 .env、load 配置、init 日志、装配 AppState、挂路由、serve(优雅退出)。
//! app bin(main.rs)与 idm bin(src/bin/idm.rs)都调它,只差挂载范围
//! (对应 Go 的 cmd/realestate 与 cmd/realestate-login:同一套 lib,两个瘦 main)。

use std::future::{Future, IntoFuture};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::routing;
use axum_prometheus::{EndpointLabel, PrometheusMetricLayerBuilder};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::{signal, time};

use crate::app::app_state::BackgroundTasks;
use crate::app::monitoring::MonitoringSetup;
use crate::app::probes::Probes;
use crate::app::supervisor::Supervisor;
use crate::app::{AppState, Mount, build_router, monitoring};
use crate::infra::config::Config;
use crate::infra::monitor::logs;
use crate::infra::monitor::report::InstanceRole;
use crate::infra::telemetry;

/// 启动一个进程:读 .env → 配置 → 日志 → 装配 → 按 `select_mount(&config)` 挂路由 → serve(优雅退出)。
/// mount 以回调传入:挂载范围可依赖配置(app bin 看 `idm_embedded`),而 config 由本函数统一 load。
pub async fn run(select_mount: impl FnOnce(&Config) -> Mount) -> anyhow::Result<()> {
    // 只加载项目根目录的 .env(不向上递归;缺文件不报错)
    let _ = dotenvy::from_path(".env");
    // config 先于日志:环境变量(含 RUST_LOG/LOG_FILE)全收口在 Config。
    // load 失败时 tracing 尚未 init —— anyhow 错误由 main 落 stderr,不丢。
    let config = Config::try_new().context("加载配置失败")?;
    let mount = select_mount(&config);
    init_tracing(&config)?;
    // 先定进程身份再装配:装配期间(连库、seed…)打出的警告也要标对是 app 还是 idm。
    logs::set_instance(InstanceRole::from(mount).as_str());

    log_effective_config(&config);
    let assembled = AppState::try_new(&config, mount).await?;
    let state = assembled.state;
    let background = assembled.background_tasks;
    let probes = state.probes.clone();
    let monitoring_setup = state.monitoring.clone();
    let app = build_router(state, &config, mount);
    // metrics(opt-in,METRICS_ENABLED):Prometheus 请求计数/延迟直方图 + /metrics 端点。
    // 放这(不进 build_router):prometheus 全局 recorder 只能 install 一次,oneshot 测试多次
    // build_router 会重复 install 而 panic;放进程启动唯一路径就稳。/metrics 内部端点,不进 OpenAPI。
    let app = if config.metrics_enabled {
        // endpoint 标签用路由模板(/widgets/{id});没匹配上路由的(404 扫描等)一律记 "unmatched",
        // 否则任意乱打的 URL 都会变成一条新时间序列(标签基数爆炸)。
        let (layer, handle) = PrometheusMetricLayerBuilder::new()
            .with_endpoint_label_type(EndpointLabel::MatchedPathWithFallbackFn(|_| {
                "unmatched".to_owned()
            }))
            .with_ignore_pattern("/metrics")
            .with_default_metrics()
            .build_pair();
        telemetry::describe_metrics();
        app.route(
            "/metrics",
            routing::get(move || async move { handle.render() }),
        )
        .layer(layer)
    } else {
        app
    };

    let listener = TcpListener::bind(config.bind_address)
        .await
        .with_context(|| format!("无法绑定 {}", config.bind_address))?;
    // 启动时打印关键地址(0.0.0.0 用 localhost 显示,方便点击)。
    let port = config.bind_address.port();
    let host = if config.bind_address.ip().is_unspecified() {
        "localhost".to_string()
    } else {
        config.bind_address.ip().to_string()
    };
    tracing::info!("启动 mount={mount:?}  监听 http://{host}:{port}");
    tracing::info!("API 文档 (Scalar)  http://{host}:{port}/docs");
    tracing::info!("OpenAPI JSON      http://{host}:{port}/api-docs/openapi.json");

    // 两个关停信号,先后置位:先停收新请求、等在途的做完,再停后台任务 —— 最后那些请求产生的日志、指标和事件
    // 还有人处理。
    let (http_shutdown_sender, http_shutdown) = watch::channel(false);
    let (background_shutdown_sender, background_shutdown) = watch::channel(false);
    let metrics_endpoint = if config.metrics_enabled {
        monitoring::MetricsEndpoint::Enabled
    } else {
        monitoring::MetricsEndpoint::Disabled
    };
    let supervisor = spawn_background_tasks(
        background,
        probes,
        monitoring_setup,
        metrics_endpoint,
        background_shutdown,
    );

    // into_make_service_with_connect_info:给 SmartIpKeyExtractor 的 peer-IP fallback 提供 ConnectInfo
    // (生产 nginx 设 X-Forwarded-For 时走 header;直连/无代理时回落到对端 IP)。
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = http_shutdown_sender.send(true);
    })
    .into_future();
    let served = serve_until_drained(server, http_shutdown, DRAIN_TIMEOUT).await;
    let _ = background_shutdown_sender.send(true);
    supervisor.join(BACKGROUND_TIMEOUT).await;
    served
}

/// 启动时打一行实际生效的配置(不含地址和口令):缺了某个变量、悄悄落到内存实现这类事,一眼看得出来。
fn log_effective_config(config: &Config) {
    let store = |host: &Option<String>| if host.is_some() { "pg" } else { "memory" };
    tracing::info!(
        environment = ?config.app_environment,
        app = store(&config.app_db_host),
        idm = store(&config.idm_db_host),
        content = store(&config.content_db_host),
        search = if config.search_db_host.is_some() { "pg" } else { "off" },
        ops = store(&config.ops_db_host),
        objects = if config.s3_endpoint.is_some() { "s3" } else { "memory" },
        nats = config.nats_url.is_some(),
        rate_limit = config.rate_limit_enabled,
        metrics = config.metrics_enabled,
        "生效配置"
    );
}

/// 起全部后台任务,都交给 [`Supervisor`] 看管(出错重启、关停时等收尾)。
fn spawn_background_tasks(
    tasks: BackgroundTasks,
    probes: Probes,
    monitoring_setup: MonitoringSetup,
    metrics_endpoint: monitoring::MetricsEndpoint,
    shutdown: watch::Receiver<bool>,
) -> Supervisor {
    let mut supervisor = Supervisor::new(shutdown);
    // outbox relay:各 schema 的发件箱发到 JetStream。
    for relay in tasks.relays {
        let relay = Arc::new(relay);
        supervisor.spawn("outbox_relay", move |shutdown| relay.clone().run(shutdown));
    }
    // 投影器:消费 JetStream,写 search 读模型 / 登录日志。
    if let Some(projector) = tasks.projector.map(Arc::new) {
        supervisor.spawn("search_projector", move |shutdown| {
            projector.clone().run(shutdown)
        });
    }
    if let Some(projector) = tasks.auth_projector.map(Arc::new) {
        supervisor.spawn("auth_event_projector", move |shutdown| {
            projector.clone().run(shutdown)
        });
    }
    // widget 事件:整个进程订阅一份,收进来分给各条 SSE 连接。
    if let Some(bus) = tasks.widget_event_receiver {
        supervisor.spawn("widget_event_receiver", move |shutdown| {
            bus.clone().run(shutdown)
        });
    }
    // 保留期清理:登录日志,以及发件箱、会话这些只增不减的表。
    if let Some(job) = tasks.auth_retention.map(Arc::new) {
        supervisor.spawn("auth_event_retention", move |shutdown| {
            job.clone().run(shutdown)
        });
    }
    for retention in tasks.table_retentions {
        let retention = Arc::new(retention);
        supervisor.spawn("table_retention", move |shutdown| {
            retention.clone().run(shutdown)
        });
    }
    // 监控采样(后台监控页的历史曲线;开了 /metrics 时顺带刷新进程资源 / 连接池指标)。
    let sampler_probes = probes.clone();
    supervisor.spawn("monitoring_sampler", move |shutdown| {
        monitoring::run_sampler(sampler_probes.clone(), metrics_endpoint, shutdown)
    });
    // 监控历史与日志:每分钟落盘、日志批量写入、保留期清理(存储是 ops 库,没配就是内存)。
    let setup = monitoring_setup.clone();
    let flusher_probes = probes.clone();
    supervisor.spawn("monitoring_minute_flusher", move |shutdown| {
        monitoring::run_minute_flusher(setup.clone(), flusher_probes.clone(), shutdown)
    });
    // 服务器报告、数据库状况(只在提供监控页的进程里)。
    if let Some(watch) = monitoring_setup.watch() {
        let store = monitoring_setup.shared_store();
        supervisor.spawn("monitoring_watch", move |shutdown| {
            watch.clone().run(store.clone(), probes.clone(), shutdown)
        });
    }
    let setup = monitoring_setup.clone();
    supervisor.spawn("monitoring_log_writer", move |shutdown| {
        monitoring::run_log_writer(setup.clone(), shutdown)
    });
    supervisor.spawn("monitoring_retention", move |shutdown| {
        monitoring::run_retention(monitoring_setup.clone(), shutdown)
    });
    supervisor
}

/// 在途请求收完之后,最多再等后台任务这么久(最后一批日志和指标落盘、手上的消息处理完)。
/// 和 [`DRAIN_TIMEOUT`] 加起来要小于容器的停止宽限。
const BACKGROUND_TIMEOUT: Duration = Duration::from_secs(5);

/// 收到关闭信号后,最多再等这么久就放弃剩余连接。这段加上 [`BACKGROUND_TIMEOUT`] 要 < 容器的停止宽限(k8s 默认 30s;
/// docker 默认只有 10s,compose 里要显式设 `stop_grace_period`),才轮得到我们自己善终 —— 超了就是 SIGKILL,等于没做优雅退出。
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// 等 server 跑完,但给 drain **封顶**。
///
/// `with_graceful_shutdown` 停止 accept 后要等**所有**在途连接的 future 结束,而 SSE 流
/// (`widget_events` / `auth_events`)只在总线关闭时才结束 —— 没人关它,浏览器挂着一个
/// EventSource 就能让 drain 永不完成:等满 grace period 被 SIGKILL 硬杀、在途请求一起断
/// (正是 [`shutdown_signal`] 头注要避免的失败模式,滚动发布每次都中)。keep-alive 还在持续
/// 写帧,TCP 层也不会自己超时。故到点放弃剩余连接、主动善终。
///
/// 更彻底的做法是把 shutdown 信号送进 SSE handler 逐流 select 结束(要给 `AppState` 加字段);
/// 封顶这层对**任何**长连接都成立,先要它。
async fn serve_until_drained(
    server: impl Future<Output = io::Result<()>>,
    mut shutdown_receiver: watch::Receiver<bool>,
    cap: Duration,
) -> anyhow::Result<()> {
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => result.context("服务器异常退出")?,
        _ = async {
            // 从**收到信号那刻**起算,不是从进程启动起算。
            let _ = shutdown_receiver.wait_for(|stopping| *stopping).await;
            time::sleep(cap).await;
        } => {
            tracing::warn!(
                timeout_secs = cap.as_secs(),
                "优雅退出超时:仍有长连接(SSE?)未结束,放弃 drain 直接退出"
            );
        }
    }
    Ok(())
}

/// 结构化日志 + 数据库操作计时。日志格式:`LOG_FORMAT`,不设按 `config.app_environment`(**prod → JSON**,机器可解析、
/// 便于采集;非 prod → 彩色易读)。级别:`config.log_filter()`(`RUST_LOG` 优先;缺省 prod=info、dev=debug)。
///
/// 过滤是**逐层**的:日志级别只管日志输出;[`DbTimingLayer`](crate::infra::monitor::DbTimingLayer)
/// 单独只收 `pg.*` span 给后台监控页计时,[`LogCaptureLayer`](crate::infra::monitor::logs::LogCaptureLayer)
/// 单独收 WARN 及以上进监控日志 —— 改 `RUST_LOG` 不影响这两样。
///
/// `LOG_FILE` 指定的文件建不出来 → 返回错误(进程启动失败)。
fn init_tracing(config: &Config) -> anyhow::Result<()> {
    use std::fs::{self, OpenOptions};
    use std::path::Path;
    use std::sync::Mutex;

    use crate::infra::monitor::DbTimingLayer;
    use crate::infra::monitor::logs::LogCaptureLayer;
    use tracing_subscriber::filter::filter_fn;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, Layer, fmt};
    let prod = config.app_environment.is_production();

    // 文件日志**仅在设置了 LOG_FILE 时启用**:
    //   本地开发在 .env 里设 LOG_FILE=logs/dev.log 即可在文件观察(每次启动 truncate);
    //   容器/生产不设 → 只输出 stdout,由 docker 收集,绝不在容器内写文件。
    let file_layer = match &config.log_file {
        Some(path) => {
            if let Some(directory) = Path::new(path).parent() {
                fs::create_dir_all(directory).ok();
            }
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .with_context(|| format!("无法创建 LOG_FILE 指定的日志文件 {path}"))?;
            Some(
                fmt::layer()
                    .with_ansi(false)
                    .with_writer(Mutex::new(file))
                    .with_filter(EnvFilter::new(config.log_filter())),
            )
        }
        None => None,
    };

    // stdout:JSON(`LOG_FORMAT=json`,prod 默认)/ 彩色易读(`pretty`,非 prod 默认)。boxed 统一两分支类型。
    let json = match config.log_format.as_deref() {
        Some("json") => true,
        Some("pretty") => false,
        _ => prod,
    };
    let stdout_layer = if json {
        fmt::layer().json().boxed()
    } else {
        fmt::layer().boxed()
    }
    .with_filter(EnvFilter::new(config.log_filter()));

    tracing_subscriber::registry()
        .with(file_layer)
        .with(stdout_layer)
        .with(DbTimingLayer.with_filter(filter_fn(DbTimingLayer::wants)))
        .with(LogCaptureLayer.with_filter(filter_fn(LogCaptureLayer::wants)))
        .init();
    Ok(())
}

/// 优雅退出信号:SIGINT(Ctrl-C)与 SIGTERM(docker stop / k8s)**都**触发。
/// 漏掉 SIGTERM,容器停机时 `with_graceful_shutdown` 的 future 永不 resolve
/// → 等满 grace period 被 SIGKILL 硬杀、在途请求断流。滚动发布必断。
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use std::future;

        use tokio::signal::unix::{self, SignalKind};
        match unix::signal(SignalKind::terminate()) {
            Ok(mut terminate_signal) => {
                terminate_signal.recv().await;
            }
            Err(error) => {
                // 装不上就只靠 Ctrl-C;这里不能直接返回,否则 select! 立刻完成、进程启动即退出。
                tracing::error!("安装 SIGTERM handler 失败: {error}");
                future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = {
        use std::future;
        future::pending::<()>()
    };

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("收到关闭信号,优雅退出");
}

#[cfg(test)]
mod tests {
    use std::future::{self, Pending};
    use std::io;
    use std::time::Duration;

    use tokio::sync::watch;
    use tokio::time;

    use super::serve_until_drained;

    /// **drain 不能无限等**:模拟"连接 future 永不结束"(SSE 流就是这样 —— 只在总线关闭时才完)。
    /// 收到关闭信号后必须到点放弃返回;不封顶就会一直等到容器 grace period 用尽被 SIGKILL,
    /// 优雅退出形同虚设(滚动发布每次都中)。
    #[tokio::test]
    async fn drain_is_capped_when_connections_never_finish() {
        let (sender, receiver) = watch::channel(false);
        let never_ending: Pending<io::Result<()>> = future::pending();
        sender.send(true).unwrap(); // 已收到 SIGTERM
        let result = time::timeout(
            Duration::from_secs(5),
            serve_until_drained(never_ending, receiver, Duration::from_millis(50)),
        )
        .await
        .expect("drain 必须封顶返回,而不是一直等长连接(不封顶这里会挂到 5s 超时)");
        assert!(result.is_ok(), "放弃 drain 是正常退出,不是错误");
    }

    /// server 自己先跑完(无长连接挂着)→ 照常返回,不等满封顶时长。
    #[tokio::test]
    async fn normal_shutdown_returns_immediately() {
        async fn done() -> io::Result<()> {
            Ok(())
        }
        let (_sender, receiver) = watch::channel(false);
        let result = time::timeout(
            Duration::from_millis(500),
            serve_until_drained(done(), receiver, Duration::from_secs(3600)),
        )
        .await
        .expect("正常结束不该被封顶拖住");
        assert!(result.is_ok(), "正常结束应返回 Ok");
    }
}
