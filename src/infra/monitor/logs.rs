//! 日志采集:把 WARN 及以上的日志、失败请求(5xx)和慢请求收进 [`super::store::OpsStore`],
//! 后台「系统监控 → 日志」查看。
//!
//! - [`LogCaptureLayer`](tracing layer):收 WARN / ERROR 事件,带上所在 HTTP 请求的 request_id / 方法 / 路由;
//! - [`record_access`]:请求统计中间件对 5xx 与慢请求各记一条;
//! - 都进一个**有界队列**,由写入任务批量落库([`take_receiver`]);队列满了就丢、只计数,绝不拖慢请求;
//! - 写入前脱敏:字段名像密码 / token / cookie 的值一律替换,正文与字段值截断。

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{Map, Value};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber, span};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use super::lock_or_reset;
use super::monitor::{CLIENT_CLOSED_REQUEST, RequestOutcome};
use super::store::{LogEntry, LogOrigin, Severity, classify_service};

/// 队列容量:写库跟不上时最多积这么多条,再多就丢。
const QUEUE_CAPACITY: usize = 10_000;
/// 慢请求阈值。
pub const SLOW_REQUEST: Duration = Duration::from_secs(1);
/// 正文最长字符数。
const MAX_BODY_CHARS: usize = 4_000;
/// 单个字段值最长字符数。
const MAX_VALUE_CHARS: usize = 1_000;
/// 写库失败时打日志用的 target:采集层跳过它,避免"写日志失败"的日志再进队列形成循环。
pub const STORE_TARGET: &str = "ops_store";

/// 本进程在日志里的实例名(app / idm / combined),启动时设一次。
static INSTANCE: OnceLock<String> = OnceLock::new();

/// 设本进程的实例名(启动时调一次;再调不生效)。
pub fn set_instance(name: &str) {
    let _ = INSTANCE.set(name.to_owned());
}

fn instance() -> String {
    INSTANCE
        .get()
        .cloned()
        .unwrap_or_else(|| "combined".to_owned())
}

struct Sink {
    tx: mpsc::Sender<LogEntry>,
    rx: Mutex<Option<mpsc::Receiver<LogEntry>>>,
    dropped: AtomicU64,
}

static SINK: LazyLock<Sink> = LazyLock::new(|| {
    let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
    Sink {
        tx: sender,
        rx: Mutex::new(Some(receiver)),
        dropped: AtomicU64::new(0),
    }
});

/// 队列的接收端。丢弃时放回去:写入任务异常退出后重启,还能接着消费同一个队列。
pub struct LogReceiver {
    receiver: Option<mpsc::Receiver<LogEntry>>,
}

impl Deref for LogReceiver {
    type Target = mpsc::Receiver<LogEntry>;

    fn deref(&self) -> &Self::Target {
        self.receiver.as_ref().expect("只在 drop 里取走")
    }
}

impl DerefMut for LogReceiver {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.receiver.as_mut().expect("只在 drop 里取走")
    }
}

impl Drop for LogReceiver {
    fn drop(&mut self) {
        *lock_or_reset(&SINK.rx, || None) = self.receiver.take();
    }
}

/// 取走队列的接收端;已经有人拿着就返回 `None`,等它丢弃才能再取。
///
/// 存接收端的锁按 [`lock_or_reset()`] 的锁中毒策略处理:中毒时重置成 `None`(当作已被取走),
/// 不读里面的数据。锁内只有一次 `Option::take`,持锁时不会 panic,实际不会走到那一步。
#[must_use = "拿着它日志队列才有消费者"]
pub fn take_receiver() -> Option<LogReceiver> {
    let receiver = lock_or_reset(&SINK.rx, || None).take()?;
    Some(LogReceiver {
        receiver: Some(receiver),
    })
}

/// 取出并清零"因队列满而丢弃"的条数(写入任务定期报告)。
pub fn take_dropped() -> u64 {
    SINK.dropped.swap(0, Ordering::Relaxed)
}

fn emit(entry: LogEntry) {
    if SINK.tx.try_send(entry).is_err() {
        SINK.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// 按字符截断(不能按字节切:多字节字符会 panic),截掉的用 `…` 标出。
pub(crate) fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// 字段名像敏感信息 → 值不入库。
fn is_sensitive(name: &str) -> bool {
    let lowercase = name.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "cookie",
        "authorization",
        "api_key",
        "apikey",
    ]
    .iter()
    .any(|keyword| lowercase.contains(keyword))
}

const REDACTED: &str = "[REDACTED]";

/// 收集事件字段:`message` 作正文,其余进 attributes。
#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    attrs: Map<String, Value>,
}

impl FieldCollector {
    fn put(&mut self, field: &Field, value: Value) {
        let name = field.name();
        if is_sensitive(name) {
            self.attrs
                .insert(name.to_owned(), Value::String(REDACTED.to_owned()));
        } else {
            self.attrs.insert(name.to_owned(), value);
        }
    }
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let text = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(text);
        } else {
            self.put(field, Value::String(truncate(&text, MAX_VALUE_CHARS)));
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.put(field, Value::String(truncate(value, MAX_VALUE_CHARS)));
        }
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, Value::from(value));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, Value::from(value));
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(field, Value::from(value));
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, Value::from(value));
    }
}

/// HTTP 请求 span(`app::router::make_http_span` 建的 `http`)上的上下文。
#[derive(Clone, Default)]
struct HttpContext {
    request_id: Option<String>,
    method: Option<String>,
    route: Option<String>,
}

impl HttpContext {
    /// 要留的字段放哪;别的字段(路径、用户、状态码 …)不留。
    fn slot(&mut self, name: &str) -> Option<&mut Option<String>> {
        match name {
            "request_id" => Some(&mut self.request_id),
            "method" => Some(&mut self.method),
            "route" => Some(&mut self.route),
            _ => None,
        }
    }
}

/// 每个请求建 span 时都走一遍,所以先看是不是要留的字段,再分配字符串。空串和 `-` 当没有。
impl Visit for HttpContext {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if let Some(slot) = self.slot(field.name()) {
            let text = format!("{value:?}");
            *slot = (!text.is_empty() && text != "-").then_some(text);
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if let Some(slot) = self.slot(field.name()) {
            *slot = (!value.is_empty() && value != "-").then(|| value.to_owned());
        }
    }
}

/// 采集 WARN / ERROR 日志的 tracing layer(装配见 `app::runtime::init_tracing`,配 [`LogCaptureLayer::wants`] 过滤)。
pub struct LogCaptureLayer;

impl LogCaptureLayer {
    /// 只放行:WARN 及以上的事件(跳过写库失败自己的日志),以及 `http` span(取请求上下文)。
    #[must_use]
    pub fn wants(metadata: &Metadata<'_>) -> bool {
        if metadata.is_span() {
            return metadata.name() == "http";
        }
        *metadata.level() <= Level::WARN && metadata.target() != STORE_TARGET
    }
}

impl<S> Layer<S> for LogCaptureLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attributes: &span::Attributes<'_>,
        id: &span::Id,
        context: Context<'_, S>,
    ) {
        if attributes.metadata().name() != "http" {
            return;
        }
        let mut http = HttpContext::default();
        attributes.record(&mut http);
        if let Some(span) = context.span(id) {
            span.extensions_mut().insert(http);
        }
    }

    fn on_event(&self, event: &Event<'_>, context: Context<'_, S>) {
        let metadata = event.metadata();
        let severity = if *metadata.level() == Level::ERROR {
            Severity::Error
        } else if *metadata.level() == Level::WARN {
            Severity::Warn
        } else {
            return;
        };
        let mut fields = FieldCollector::default();
        event.record(&mut fields);
        let http = context.event_scope(event).and_then(|scope| {
            scope
                .from_root()
                .find_map(|span| span.extensions().get::<HttpContext>().cloned())
        });
        let http = http.unwrap_or_default();
        let instance = instance();
        let service = classify_service(LogOrigin {
            instance: &instance,
            target: metadata.target(),
            route: http.route.as_deref(),
        });
        emit(LogEntry {
            timestamp: OffsetDateTime::now_utc(),
            instance,
            service,
            severity,
            target: metadata.target().to_owned(),
            body: truncate(fields.message.as_deref().unwrap_or(""), MAX_BODY_CHARS),
            request_id: http.request_id,
            method: http.method,
            route: http.route,
            status: None,
            duration_ms: None,
            attributes: fields.attrs,
        });
    }
}

/// 请求统计中间件对**失败请求(5xx)与慢请求**各记一条(其余请求不进日志库)。
pub fn record_access(request_id: Option<String>, outcome: RequestOutcome<'_>) {
    let RequestOutcome {
        method,
        route,
        audience,
        status,
        elapsed,
    } = outcome;
    let slow = elapsed >= SLOW_REQUEST;
    if status < 500 && !slow {
        return;
    }
    let duration_ms = elapsed.as_secs_f64() * 1000.0;
    let (severity, body) = if status >= 500 {
        (
            Severity::Error,
            format!("请求失败:{method} {route} 返回 {status}"),
        )
    } else if status == CLIENT_CLOSED_REQUEST {
        (
            Severity::Warn,
            format!("请求没等到结果:{method} {route} 等了 {duration_ms:.0} ms 后断开"),
        )
    } else {
        (
            Severity::Warn,
            format!("慢请求:{method} {route} 用时 {duration_ms:.0} ms"),
        )
    };
    let instance = instance();
    let service = classify_service(LogOrigin {
        instance: &instance,
        target: "http.access",
        route: Some(route),
    });
    emit(LogEntry {
        timestamp: OffsetDateTime::now_utc(),
        instance,
        service,
        severity,
        target: "http.access".to_owned(),
        body,
        request_id,
        method: Some(method.to_owned()),
        route: Some(route.to_owned()),
        status: Some(status),
        duration_ms: Some(duration_ms),
        attributes: Map::from_iter([("audience".to_owned(), audience.as_str().into())]),
    });
}

#[cfg(test)]
mod tests {
    use super::super::active_users::Audience;
    use super::*;

    #[test]
    fn access_records_only_failed_and_slow_requests() {
        let mut receiver = take_receiver().expect("本测试是唯一的接收方");
        record_access(
            None,
            RequestOutcome {
                audience: Audience::Frontend,
                method: "GET",
                route: "/ok",
                status: 200,
                elapsed: Duration::from_millis(5),
            },
        );
        record_access(
            Some("r1".into()),
            RequestOutcome {
                audience: Audience::Frontend,
                method: "GET",
                route: "/boom",
                status: 503,
                elapsed: Duration::from_millis(5),
            },
        );
        record_access(
            None,
            RequestOutcome {
                audience: Audience::Frontend,
                method: "POST",
                route: "/slow",
                status: 200,
                elapsed: Duration::from_millis(1500),
            },
        );
        record_access(
            None,
            RequestOutcome {
                audience: Audience::Admin,
                method: "GET",
                route: "/stuck",
                status: CLIENT_CLOSED_REQUEST,
                elapsed: Duration::from_millis(2300),
            },
        );
        let failed = receiver.try_recv().unwrap();
        assert_eq!(
            (failed.severity, failed.status, failed.request_id.as_deref()),
            (Severity::Error, Some(503), Some("r1"))
        );
        let slow = receiver.try_recv().unwrap();
        assert_eq!(
            (slow.severity, slow.route.as_deref()),
            (Severity::Warn, Some("/slow"))
        );
        let abandoned = receiver.try_recv().unwrap();
        assert_eq!(
            abandoned.body,
            "请求没等到结果:GET /stuck 等了 2300 ms 后断开"
        );
        assert!(receiver.try_recv().is_err(), "正常请求不记");
    }

    #[test]
    fn sensitive_field_names_are_detected() {
        for field_name in [
            "password",
            "new_password",
            "access_token",
            "Cookie",
            "authorization",
            "client_secret",
        ] {
            assert!(is_sensitive(field_name), "{field_name}");
        }
        for field_name in ["user_id", "route", "status", "identifier"] {
            assert!(!is_sensitive(field_name), "{field_name}");
        }
    }

    #[test]
    fn truncate_keeps_short_and_cuts_long() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("中文字符串", 2), "中文…");
    }

    /// 从 `http` span 取的请求上下文:只留请求 id / 方法 / 路由;空串和 `-`(没有值)当没有,别的字段不留。
    #[test]
    fn http_context_keeps_request_id_method_and_route() {
        use std::sync::Arc;

        use tracing::subscriber;
        use tracing_subscriber::layer::SubscriberExt;

        #[derive(Clone, Default)]
        struct Grab(Arc<Mutex<Vec<HttpContext>>>);
        impl<S: Subscriber> Layer<S> for Grab {
            fn on_new_span(
                &self,
                attributes: &span::Attributes<'_>,
                _: &span::Id,
                _: Context<'_, S>,
            ) {
                let mut http = HttpContext::default();
                attributes.record(&mut http);
                self.0.lock().unwrap().push(http);
            }
        }
        let grab = Grab::default();
        subscriber::with_default(tracing_subscriber::registry().with(grab.clone()), || {
            let (method, route, request_id) = ("GET", "/widgets/{id}", "r-1");
            tracing::info_span!(
                "http",
                %method, path = %"/widgets/7", %route, %request_id, user_id = 7
            );
            tracing::info_span!("http", method, route, request_id, status = 200);
            tracing::info_span!("http", %method, route = %"", request_id = %"-");
            tracing::info_span!("http", method = "", route = "-");
        });
        let seen: Vec<_> = grab
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|http| {
                (
                    http.method.clone(),
                    http.route.clone(),
                    http.request_id.clone(),
                )
            })
            .collect();
        let some = |text: &str| Some(text.to_owned());
        let full = (some("GET"), some("/widgets/{id}"), some("r-1"));
        assert_eq!(
            seen,
            [
                full.clone(),
                full,
                (some("GET"), None, None),
                (None, None, None)
            ]
        );
    }

    #[test]
    fn collector_redacts_sensitive_values() {
        use std::sync::Arc;

        use tracing::subscriber;
        use tracing_subscriber::layer::SubscriberExt;
        type Captured = (Option<String>, Map<String, Value>);
        #[derive(Clone, Default)]
        struct Grab(Arc<Mutex<Vec<Captured>>>);
        impl<S: Subscriber> Layer<S> for Grab {
            fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
                let mut collector = FieldCollector::default();
                event.record(&mut collector);
                self.0
                    .lock()
                    .unwrap()
                    .push((collector.message, collector.attrs));
            }
        }
        let grab = Grab::default();
        let test_subscriber = tracing_subscriber::registry().with(grab.clone());
        subscriber::with_default(test_subscriber, || {
            tracing::warn!(password = "hunter2", user_id = 7, "登录失败");
        });
        let got = grab.0.lock().unwrap();
        let (message, attributes) = &got[0];
        assert_eq!(message.as_deref(), Some("登录失败"));
        assert_eq!(attributes["password"], Value::String(REDACTED.to_owned()));
        assert_eq!(attributes["user_id"], Value::from(7));
    }
}
