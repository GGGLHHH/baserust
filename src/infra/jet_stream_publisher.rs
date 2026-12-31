//! JetStream 发布端 —— durable events(P1)的投递通道,relay(P3)拉 [`crate::infra::outbox::OutboxSource`]
//! 后调本模块发布。**与 `src/features/widget/adapters/bus.rs` 的 NATS 总线是两条平行路径,互不复用**:
//! 那条是 core NATS、fire-and-forget、无回放(SSE 场景够用);这条要durable(consumer 可回放)+
//! server 端去重(`Nats-Msg-Id`),所以上 JetStream —— 语义不同,故意不共享抽象。
//!
//! stream 名 `USER_SEARCH_EVENTS`,收敛 idm/app 两个 schema 的 outbox 事件(subject 前缀
//! `events.idm.>` / `events.app.>`,与 `outbox::build_outbox_item` 拼的 subject 对齐)。

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use async_nats::connection::State;
use async_nats::header::{
    NATS_BATCH_COMMIT, NATS_BATCH_COMMIT_FINAL, NATS_BATCH_ID, NATS_BATCH_SEQUENCE, NATS_MESSAGE_ID,
};
use async_nats::jetstream::stream::Config as StreamConfig;
use async_nats::jetstream::{self, ErrorCode};
use async_nats::{Client, HeaderMap};
use async_trait::async_trait;
use tokio::time;
use uuid::Uuid;

use crate::infra::outbox::{EventPublisher, OutboundEvent, PublishedPrefix, publish_one_by_one};

/// JetStream 流名。relay/projector 读同一个流,名字只在这定义一处。
pub(crate) const STREAM_NAME: &str = "USER_SEARCH_EVENTS";

/// 投影器要绑定的 durable pull consumer(`Projector::try_new` / `AuthEventProjector::try_new` 的入参):
/// 两个字符串按名字区分,不靠参数位置。
#[derive(Clone, Copy, Debug)]
pub struct DurableConsumer<'settings> {
    /// NATS 地址(`NATS_URL`)。
    pub nats_url: &'settings str,
    /// durable 名(同名即复用服务端已有的消费进度)。
    pub durable_name: &'settings str,
}

/// 保留窗口:7 天(P1 只保证近期可回放追赶;更长留给下游自己落地存储)。
const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// 流最多占多少磁盘,满了丢最旧的。流和数据库在同一块盘上,不封顶的话事件猛增时会把盘写满、连数据库一起停。
/// 正常几秒就消费完,要积压约 1 GB 才会丢。丢了的账号目录 / 成员索引用 `rebuild_search` 补;登录日志和项目自己的消费者
/// (如新账号的初始化)它补不了,要把发件箱(留 7 天)里那段的 `published_at` 改回 null 重发。
const MAX_BYTES: i64 = 1024 * 1024 * 1024;

/// 不满这么多条就逐条发。原子批的开销是固定的(服务端先把整批另存一份,几次落盘),条数少时反而更慢;平时一轮只有几条,
/// 走的就是逐条,积压时才用得上整批。
const ATOMIC_BATCH_MIN: usize = 256;

/// 往客户端的发送队列里放一整批最多等多久(和 async-nats 等确认的缺省一样)。正常只要几毫秒。
const ENQUEUE_TIMEOUT: Duration = Duration::from_secs(5);

/// server 端去重窗口:同一 `Nats-Msg-Id` 在此窗口内重复 publish 只落一次 —— relay 崩溃重试的安全网。
/// 它不保证「恰好一次」:其实已经进流、但确认没收到,又断线超过这么久才重发,就会再落一份(见 [`publish_preferring_whole`])。
/// 不为此拉长窗口:窗口里的去重键全在 NATS 的内存里;消费端按编号幂等,重复的那份不改变结果。
const DUPLICATE_WINDOW: Duration = Duration::from_secs(120);

/// JetStream 发布端。持有 `Context`(内部即 `Client` 的 Arc 句柄,廉价 Clone)。
pub struct JetStreamPublisher {
    context: jetstream::Context,
    client: Client,
    /// 这个流能不能原子批发布(NATS 2.12 起,流配置 `allow_atomic`)。不能就一直逐条发。
    atomic_batches: AtomicBool,
}

impl JetStreamPublisher {
    /// 启动期连接 + **幂等** ensure stream,fail-fast(同 widget 事件总线连 NATS 的哲学:
    /// NATS 挂着进程起不来,好过带着一个连不上的发布端悄悄跑)。
    /// 流已存在就把配置更新成这里写的(改了保留窗口、上限,重启即生效),重复执行结果一样 —— 多进程/重启并发调用安全。
    pub async fn try_new(nats_url: &str) -> anyhow::Result<Self> {
        let client = async_nats::connect(nats_url)
            .await
            .with_context(|| format!("连接 NATS 失败: {nats_url}"))?;
        let context = jetstream::new(client);
        let config = StreamConfig {
            name: STREAM_NAME.to_owned(),
            subjects: vec!["events.idm.>".to_owned(), "events.app.>".to_owned()],
            max_age: MAX_AGE,
            max_bytes: MAX_BYTES,
            duplicate_window: DUPLICATE_WINDOW,
            allow_atomic_publish: true,
            ..Default::default()
        };
        let config = match context.create_or_update_stream(config).await {
            Ok(info) => info.config,
            Err(error) => {
                // 流在、只是配置没更新成(比如磁盘剩的不够 NATS 预留 1 GB):照旧能用,不因此让整个服务起不来。
                let stream = context
                    .get_stream(STREAM_NAME)
                    .await
                    .with_context(|| format!("ensure JetStream 流 {STREAM_NAME} 失败: {error}"))?;
                tracing::warn!(%error, "更新 JetStream 流 {STREAM_NAME} 的配置失败,沿用现有配置");
                stream.cached_info().config.clone()
            }
        };
        Ok(Self {
            client: context.client(),
            context,
            // 看服务端回的配置,不看自己写的:2.12 之前的服务端不认识这一项,会当没有。
            atomic_batches: AtomicBool::new(config.allow_atomic_publish),
        })
    }

    /// 发布一条事件到 `event.subject`,带 `Nats-Msg-Id: event.event_id`(server 端去重键)。
    /// **等 ack**(而非 fire-and-forget):relay 要确认服务端已持久化才能推进水位线 /
    /// `mark_published`,发丢了下一轮还得能重投 —— 与 widget 那条总线的契约不同。
    pub async fn publish(&self, event: OutboundEvent<'_>) -> anyhow::Result<()> {
        let OutboundEvent {
            subject,
            event_id,
            payload,
        } = event;
        let mut headers = HeaderMap::new();
        headers.insert(NATS_MESSAGE_ID, event_id);
        self.context
            .publish_with_headers(subject.to_owned(), headers, payload.to_vec().into())
            .await
            .with_context(|| format!("发布事件失败(subject={subject})"))?
            .await
            .with_context(|| format!("等待 JetStream ack 失败(subject={subject})"))?;
        Ok(())
    }
}

/// 「整批还是逐条」要用到的发布端能力。单列成 trait,是为了不连 NATS 也能单测这个取舍([`publish_preferring_whole`])。
#[async_trait]
trait AtomicBatches: EventPublisher {
    /// 现在值不值得试整批。
    fn takes_batches(&self) -> bool;

    /// 服务端明说做不了:以后都逐条发,不必每批先碰一次壁。
    fn stop_batches(&self);

    /// 一批事件**要么全部按先后进流、要么一条都不进**。
    async fn publish_atomically(&self, events: &[OutboundEvent<'_>]) -> anyhow::Result<()>;
}

#[async_trait]
impl AtomicBatches for JetStreamPublisher {
    fn takes_batches(&self) -> bool {
        // 断线时不试:发出去的只是在客户端里排队,没有失败也没有日志,几批就把队列塞满,之后一直卡到重连、连关停都等不到它。
        // 逐条那条路等不到确认就报失败。
        self.atomic_batches.load(Ordering::Relaxed)
            && self.client.connection_state() == State::Connected
    }

    fn stop_batches(&self) {
        self.atomic_batches.store(false, Ordering::Relaxed);
    }

    /// ADR-50 的原子批:每条带批号和批内序号,只有最后一条带提交标记、只等它一个确认。中间缺了一条(断线)、或者有一条的
    /// 去重键已经在流里,服务端整批拒收。
    async fn publish_atomically(&self, events: &[OutboundEvent<'_>]) -> anyhow::Result<()> {
        let Some((last, others)) = events.split_last() else {
            return Ok(());
        };
        let batch_id = Uuid::now_v7().simple().to_string();
        let headers_of = |event: &OutboundEvent<'_>, sequence: usize| {
            let mut headers = HeaderMap::new();
            headers.insert(NATS_MESSAGE_ID, event.event_id);
            headers.insert(NATS_BATCH_ID, batch_id.as_str());
            headers.insert(NATS_BATCH_SEQUENCE, sequence.to_string());
            headers
        };
        let enqueue = async {
            for (nth, event) in others.iter().enumerate() {
                let headers = headers_of(event, nth + 1);
                self.client
                    .publish_with_headers(
                        event.subject.to_owned(),
                        headers,
                        event.payload.to_vec().into(),
                    )
                    .await?;
            }
            anyhow::Ok(())
        };
        // 限时:对端悄悄没了、心跳还没超时的那几分钟,连接状态仍是「连着」,可是没人往外取,队列满了会一直等到重连。
        time::timeout(ENQUEUE_TIMEOUT, enqueue)
            .await
            .context("客户端的发送队列满了,放不进去")??;
        let mut headers = headers_of(last, events.len());
        headers.insert(NATS_BATCH_COMMIT, NATS_BATCH_COMMIT_FINAL);
        let ack = self
            .context
            .publish_with_headers(
                last.subject.to_owned(),
                headers,
                last.payload.to_vec().into(),
            )
            .await?
            .await?;
        anyhow::ensure!(
            ack.batch_id.as_deref() == Some(batch_id.as_str())
                && ack.batch_size == Some(events.len() as u64),
            "服务端没有按原子批提交:{ack:?}"
        );
        Ok(())
    }
}

/// 服务端明说做不了原子批(流没开、或版本太老):以后都逐条发,不必每批先碰一次壁。
fn atomic_batches_unsupported(error: &anyhow::Error) -> bool {
    let code = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<jetstream::Error>())
        .map(jetstream::Error::error_code);
    matches!(
        code,
        Some(ErrorCode::ATOMIC_PUBLISH_DISABLED | ErrorCode::ATOMIC_PUBLISH_UNSUPPORTED_HEADER)
    )
}

/// relay(`OutboxRelay`)靠这个 trait 脱离具体客户端单测;此处只转调上面的 inherent 方法。
#[async_trait]
impl EventPublisher for JetStreamPublisher {
    async fn publish(&self, event: OutboundEvent<'_>) -> anyhow::Result<()> {
        JetStreamPublisher::publish(self, event).await
    }

    async fn publish_batch(&self, events: &[OutboundEvent<'_>]) -> PublishedPrefix {
        publish_preferring_whole(self, events).await
    }
}

/// 条数多(见 [`ATOMIC_BATCH_MIN`])先试整批,没成就退回逐条:发一截就返回,调用方标记之后拿剩下的再来,那时重新试整批。
///
/// 不管整批没成是因为什么,退回逐条都**不会乱序、不会丢**:
/// - 一条都没进流:逐条发就是第一次发;
/// - 其实整批进流了,只是确认没收到:重发的每一条都由去重键认出来。晚到的整批同理插不进来 —— 逐条发过的去重键会让它整批被拒;
/// - 上一个进程发到一半就没了、有几条已经在流里:整批被拒,逐条补齐。
///
/// **但可能重复**:去重键只管最近 [`DUPLICATE_WINDOW`]。整批进了流、确认丢了,又断线超过这个窗口才重发,流里就多出一份(最多一轮
/// 取的量),照样是按先后排的。投递本来就是至少一次,消费端按编号幂等,多出来的那份什么也不改。
async fn publish_preferring_whole<P: AtomicBatches>(
    publisher: &P,
    events: &[OutboundEvent<'_>],
) -> PublishedPrefix {
    if events.len() >= ATOMIC_BATCH_MIN && publisher.takes_batches() {
        match publisher.publish_atomically(events).await {
            Ok(()) => {
                return PublishedPrefix {
                    count: events.len(),
                    failure: None,
                };
            }
            Err(error) if atomic_batches_unsupported(&error) => {
                tracing::warn!(%error, "流 {STREAM_NAME} 不能原子批发布,之后都逐条发");
                publisher.stop_batches();
            }
            Err(error) => {
                tracing::info!(%error, events = events.len(), "整批发布没成,退回逐条");
            }
        }
    }
    publish_one_by_one(publisher, events).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::time::Instant;

    use super::*;
    use crate::infra::offline_jet_stream;

    fn events(count: usize, payload: &[u8]) -> Vec<OutboundEvent<'_>> {
        let event = OutboundEvent {
            subject: "events.idm.test",
            event_id: "idm-1",
            payload,
        };
        vec![event; count]
    }

    /// 服务端拒收整批时回的错误,按错误码造。
    fn refusal(code: u64) -> anyhow::Error {
        let error = json!({ "code": 400, "err_code": code, "description": "拒收" });
        let error: jetstream::Error = serde_json::from_value(error).unwrap();
        anyhow::Error::new(error).context("发布失败")
    }

    /// 流不支持(没开、服务端太老)才是「以后都别试了」。这一批里有重复的、缺了一条、别人正占着名额、等确认超时,下一批
    /// 照样可能成。
    #[test]
    fn only_an_unsupported_stream_turns_batches_off() {
        for code in [10_174, 10_177] {
            assert!(atomic_batches_unsupported(&refusal(code)), "{code}");
        }
        for code in [10_176, 10_201, 10_210] {
            assert!(!atomic_batches_unsupported(&refusal(code)), "{code}");
        }
        assert!(!atomic_batches_unsupported(&anyhow::anyhow!("等确认超时")));
    }

    /// 发布端怎么把一批交出去的。
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Sent {
        /// 整批,几条。
        Whole(usize),
        /// 逐条,连着几条。
        OneByOne(usize),
    }

    /// 假的发布端:记下每次怎么交的。
    struct FakeStream {
        takes_batches: AtomicBool,
        /// 整批发布一律回这个错误码;没有 = 都成功。
        refusal: Option<u64>,
        sent: Mutex<Vec<Sent>>,
    }

    impl FakeStream {
        fn new(takes_batches: bool, refusal: Option<u64>) -> Self {
            Self {
                takes_batches: AtomicBool::new(takes_batches),
                refusal,
                sent: Mutex::new(Vec::new()),
            }
        }

        /// 交 `count` 条,返回发出去了几条、是怎么交的。
        async fn publish(&self, count: usize) -> (usize, Vec<Sent>) {
            let prefix = publish_preferring_whole(self, &events(count, b"{}")).await;
            assert!(prefix.failure.is_none());
            (prefix.count, self.sent.lock().unwrap().split_off(0))
        }
    }

    #[async_trait]
    impl EventPublisher for FakeStream {
        async fn publish(&self, _: OutboundEvent<'_>) -> anyhow::Result<()> {
            let mut sent = self.sent.lock().unwrap();
            if let Some(Sent::OneByOne(count)) = sent.last_mut() {
                *count += 1;
            } else {
                sent.push(Sent::OneByOne(1));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl AtomicBatches for FakeStream {
        fn takes_batches(&self) -> bool {
            self.takes_batches.load(Ordering::Relaxed)
        }

        fn stop_batches(&self) {
            self.takes_batches.store(false, Ordering::Relaxed);
        }

        async fn publish_atomically(&self, events: &[OutboundEvent<'_>]) -> anyhow::Result<()> {
            self.sent.lock().unwrap().push(Sent::Whole(events.len()));
            self.refusal.map_or(Ok(()), |code| Err(refusal(code)))
        }
    }

    /// 有积压就整批发;条数少、断着线、流不支持时逐条,而且一次只发一截(好让调用方先标记)。
    #[tokio::test]
    async fn backlogs_go_out_whole() {
        let stream = FakeStream::new(true, None);
        assert_eq!(stream.publish(1000).await, (1000, vec![Sent::Whole(1000)]));
        assert_eq!(stream.publish(256).await, (256, vec![Sent::Whole(256)]));
        assert_eq!(stream.publish(255).await, (128, vec![Sent::OneByOne(128)]));
        assert_eq!(stream.publish(3).await, (3, vec![Sent::OneByOne(3)]));

        let stream = FakeStream::new(false, None);
        assert_eq!(stream.publish(1000).await, (128, vec![Sent::OneByOne(128)]));
    }

    /// 这一批没成,只有这一批退回逐条;服务端说做不了,才不再试。
    #[tokio::test]
    async fn a_refused_batch_goes_out_one_by_one() {
        let fallback = vec![Sent::Whole(300), Sent::OneByOne(128)];
        let duplicates = FakeStream::new(true, Some(10_201));
        assert_eq!(duplicates.publish(300).await, (128, fallback.clone()));
        assert_eq!(duplicates.publish(300).await, (128, fallback.clone()));

        let unsupported = FakeStream::new(true, Some(10_174));
        assert_eq!(unsupported.publish(300).await, (128, fallback));
        let one_by_one = vec![Sent::OneByOne(128)];
        assert_eq!(unsupported.publish(300).await, (128, one_by_one));
    }

    fn publisher(context: jetstream::Context) -> JetStreamPublisher {
        JetStreamPublisher {
            client: context.client(),
            context,
            atomic_batches: AtomicBool::new(true),
        }
    }

    /// 发一批比客户端的发送队列(2048 条)还多的积压,返回隔了多久才报失败。时钟是假的:没有别的事可做就直接跳到下一个定时。
    async fn time_to_failure(publisher: &JetStreamPublisher, payload: &[u8]) -> Duration {
        let started = Instant::now();
        let backlog = events(3000, payload);
        let prefix = time::timeout(Duration::from_secs(60), publisher.publish_batch(&backlog))
            .await
            .expect("卡在发送队列里了");
        assert_eq!(prefix.count, 0);
        assert!(prefix.failure.is_some());
        started.elapsed()
    }

    /// 断着线:不试整批,等一条的确认(5 秒)就报失败。不然中继既没有失败日志,也关不掉。
    #[tokio::test(start_paused = true)]
    async fn a_backlog_fails_fast_while_disconnected() {
        let publisher = publisher(offline_jet_stream::context().await);
        assert!(!publisher.takes_batches());
        assert!(time_to_failure(&publisher, b"{}").await < Duration::from_secs(6));
    }

    /// 对端悄悄没了(握过手,之后不读也不回):连接状态还是「连着」,整批塞不进发送队列也要按时报失败,不等心跳超时、重连。
    #[tokio::test]
    async fn a_backlog_does_not_hang_on_a_silent_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let info = json!({ "server_id": "x", "version": "2.15.3", "headers": true, "max_payload": 1_048_576 });
            socket
                .write_all(format!("INFO {info}\r\n").as_bytes())
                .await
                .unwrap();
            let (reader, mut writer) = socket.split();
            let mut lines = BufReader::new(reader).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line == "PING" {
                    break;
                }
            }
            writer.write_all(b"PONG\r\n").await.unwrap();
            socket // 不再读,也不断开
        });
        let client = async_nats::connect(address.to_string()).await.unwrap();
        let _socket = peer.await.unwrap();
        let publisher = publisher(jetstream::new(client));
        assert!(publisher.takes_batches());

        time::pause();
        // 每条 16 KB:收发缓冲装满之后,剩下的才会压在队列里
        time_to_failure(&publisher, &[b'x'; 16 * 1024]).await;
    }
}
