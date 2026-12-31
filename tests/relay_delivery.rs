//! 发件箱中继 → JetStream 的**投递语义**(打真 NATS;发件箱用内存里的假表):流里的先后 = 发件箱的编号先后、一条不少、
//! 重发不重复;发到一半断线,重连之后照样如此(同一账号的旧事件晚到会被投影器的水位守卫丢掉,所以顺序不能乱)。
//!
//! 不关心中继一次发几条、怎么等确认 —— 换掉内部做法都得照样过。门 `nats-conformance`(`just test-nats`)。
#![cfg(feature = "nats-conformance")]

use std::collections::HashSet;
use std::env;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_nats::jetstream;
use async_nats::jetstream::consumer::pull;
use async_nats::jetstream::stream::Stream;
use async_trait::async_trait;
use baserust::infra::jet_stream_publisher::JetStreamPublisher;
use baserust::infra::outbox::{OutboundEvent, OutboxItem, OutboxRelay, OutboxSource};
use baserust::kernel::app_error::AppError;
use futures_util::{StreamExt, future};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, watch};
use tokio::time;
use uuid::Uuid;

fn nats_url() -> String {
    env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:2224".to_owned())
}

/// 中继一轮最多取几条。取得够多,整批发布那条路才走得到(条数少时发布端就逐条发)。
const BATCH: i64 = 300;

/// 流是共享的:关掉原子批的那条用例要独占它,不然同时在跑的用例会悄悄退回逐条,整批那条路就没测到。
static STREAM_CONFIG: RwLock<()> = RwLock::const_new(());

/// 假的发件箱表:一批编号连续的行,记着哪些已标成「已发布」。
struct OutboxTable {
    /// 本用例专用的主题(流是共享的,读回时按它筛)。
    subject: String,
    count: i64,
    /// 每行内容的长度在这个数以内,大小不一。
    longest_payload: usize,
    published: Mutex<HashSet<i64>>,
}

impl OutboxTable {
    fn new(count: i64) -> Arc<Self> {
        Self::with_payloads(count, 400)
    }

    fn with_payloads(count: i64, longest_payload: usize) -> Arc<Self> {
        Arc::new(Self {
            subject: format!("events.idm.user.relay-{}", Uuid::now_v7().simple()),
            count,
            longest_payload,
            published: Mutex::new(HashSet::new()),
        })
    }

    fn item(&self, id: i64) -> OutboxItem {
        // 大小不一,掐断的位置才落得到各种地方
        let length = (id as usize * 3_701) % self.longest_payload;
        OutboxItem {
            id,
            subject: self.subject.clone(),
            event_id: format!("{}-{id}", self.subject),
            payload: format!("{id}|{}", "x".repeat(length)).into_bytes(),
        }
    }

    fn unpublished(&self) -> usize {
        self.count as usize - self.published.lock().unwrap().len()
    }

    /// 全部改回「没发布」(备份恢复后就是这样重发的)。
    fn reset(&self) {
        self.published.lock().unwrap().clear();
    }
}

#[async_trait]
impl OutboxSource for OutboxTable {
    async fn poll_unpublished(&self, limit: i64) -> Result<Vec<OutboxItem>, AppError> {
        let published = self.published.lock().unwrap();
        Ok((1..=self.count)
            .filter(|id| !published.contains(id))
            .take(limit as usize)
            .map(|id| self.item(id))
            .collect())
    }

    async fn mark_published(&self, ids: &[i64]) -> Result<(), AppError> {
        self.published.lock().unwrap().extend(ids);
        Ok(())
    }
}

/// 中继跑到发件箱清空为止。
async fn relay_until_drained(table: &Arc<OutboxTable>, url: &str) {
    let publisher = JetStreamPublisher::try_new(url)
        .await
        .expect("需要跑着的 NATS(先 just up)");
    relay_with(table, publisher).await;
}

async fn relay_with(table: &Arc<OutboxTable>, publisher: JetStreamPublisher) {
    let relay = OutboxRelay::new(
        table.clone(),
        Arc::new(publisher),
        Duration::from_millis(50),
        BATCH,
    );
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(Arc::new(relay).run(receiver));
    time::timeout(Duration::from_secs(60), async {
        while table.unpublished() > 0 {
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("60 秒内没发完");
    let _ = shutdown.send(true);
    task.await.unwrap();
}

/// 从流里按先后读回这个主题的全部消息:(去重键, 内容)。
async fn stored(subject: &str) -> Vec<(String, Vec<u8>)> {
    read_back(subject)
        .await
        .into_iter()
        .map(|message| {
            let event_id = header(&message, "Nats-Msg-Id").expect("带去重键");
            (event_id, message.payload.to_vec())
        })
        .collect()
}

/// 这个主题的消息上某个头的全部取值。
async fn stored_headers(subject: &str, name: &str) -> HashSet<Option<String>> {
    let messages = read_back(subject).await;
    messages
        .iter()
        .map(|message| header(message, name))
        .collect()
}

fn header(message: &jetstream::Message, name: &str) -> Option<String> {
    let headers = message.headers.as_ref()?;
    headers.get(name).map(ToString::to_string)
}

async fn shared_stream() -> Stream {
    let client = async_nats::connect(nats_url()).await.unwrap();
    jetstream::new(client)
        .get_stream("USER_SEARCH_EVENTS")
        .await
        .unwrap()
}

async fn read_back(subject: &str) -> Vec<jetstream::Message> {
    let consumer = shared_stream()
        .await
        .create_consumer(pull::Config {
            filter_subject: subject.to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
    let pending = consumer.cached_info().num_pending as usize;
    if pending == 0 {
        return Vec::new();
    }
    let mut messages = consumer.messages().await.unwrap().take(pending);
    let mut stored = Vec::new();
    while let Some(message) = messages.next().await {
        let message = message.unwrap();
        message.ack().await.unwrap();
        stored.push(message);
    }
    stored
}

/// 流里恰好是每行一条、按编号先后、内容一字不差。对不上时只报编号:内容一条可能有几十 KB。
async fn assert_stored_in_order(table: &OutboxTable, situation: &str) {
    let expected: Vec<(String, Vec<u8>)> = (1..=table.count)
        .map(|id| {
            let item = table.item(id);
            (item.event_id, item.payload)
        })
        .collect();
    let stored = stored(&table.subject).await;
    let ids: Vec<&str> = stored
        .iter()
        .filter_map(|(event_id, _)| event_id.rsplit('-').next())
        .collect();
    assert!(stored == expected, "{situation}:流里依次是 {ids:?}");
}

/// 积压几批(空 / 不足一批 / 刚好一批 / 一批多一条 / 好几批,以及逐条和整批的分界两边):按编号先后全部进流;整个重发一遍,流里不多一条。
#[tokio::test(flavor = "multi_thread")]
async fn a_backlog_is_stored_in_order_exactly_once() {
    let _shared = STREAM_CONFIG.read().await;
    for count in [0, 1, 2, 255, 256, 300, 301, 1000] {
        let table = OutboxTable::new(count);
        relay_until_drained(&table, &nats_url()).await;
        assert_stored_in_order(&table, &format!("{count} 条")).await;
        table.reset();
        relay_until_drained(&table, &nats_url()).await;
        assert_stored_in_order(&table, &format!("{count} 条重发一遍")).await;
    }
}

/// 真的是整批发的(不是悄悄退回了逐条);流上关掉原子批(比如旧版本的进程启动时把流配置改了回去)之后,
/// 手上的发布端照样发得出去、先后不变。
#[tokio::test(flavor = "multi_thread")]
async fn batches_go_out_whole_and_survive_a_stream_without_them() {
    let _alone = STREAM_CONFIG.write().await;
    let table = OutboxTable::new(BATCH * 3);
    relay_until_drained(&table, &nats_url()).await;
    let batches: HashSet<Option<String>> = stored_headers(&table.subject, "Nats-Batch-Id").await;
    assert_eq!(batches.len(), 3, "{batches:?}");
    assert!(!batches.contains(&None), "每一条都带批号");

    let publisher = JetStreamPublisher::try_new(&nats_url()).await.unwrap();
    let context = jetstream::new(async_nats::connect(nats_url()).await.unwrap());
    let mut config = context
        .get_stream("USER_SEARCH_EVENTS")
        .await
        .unwrap()
        .cached_info()
        .config
        .clone();
    config.allow_atomic_publish = false;
    context.update_stream(config).await.unwrap();
    let table = OutboxTable::new(BATCH * 2);
    relay_with(&table, publisher).await;
    assert_stored_in_order(&table, "流上关掉了原子批").await;

    // 新版本的进程再启动一次就又打开了。
    JetStreamPublisher::try_new(&nats_url()).await.unwrap();
    let stream = context.get_stream("USER_SEARCH_EVENTS").await.unwrap();
    assert!(stream.cached_info().config.allow_atomic_publish);
}

/// 上一个进程发到一半就没了:前面若干条已经在流里、发件箱还没标。接着发的这一轮补齐剩下的,不重复、不乱序。
#[tokio::test(flavor = "multi_thread")]
async fn a_half_published_batch_is_completed_without_duplicates() {
    let _shared = STREAM_CONFIG.read().await;
    let publisher = JetStreamPublisher::try_new(&nats_url()).await.unwrap();
    for already_stored in [1, 40, 300, 450] {
        let table = OutboxTable::new(700);
        for id in 1..=already_stored {
            let item = table.item(id);
            publisher
                .publish(OutboundEvent {
                    subject: &item.subject,
                    event_id: &item.event_id,
                    payload: &item.payload,
                })
                .await
                .unwrap();
        }
        relay_until_drained(&table, &nats_url()).await;
        assert_stored_in_order(&table, &format!("已有 {already_stored} 条")).await;
    }
}

/// 夹在中继和 NATS 之间的转发:第 n 条连接从客户端收够 `cuts[n]` 字节就掐断(两头一起断);之后的连接正常转发。
async fn flaky_proxy(cuts: Vec<usize>) -> String {
    let upstream = nats_url()
        .trim_start_matches("nats://")
        .replace("localhost", "127.0.0.1");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut cuts = cuts.into_iter();
        loop {
            let (client, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect(&upstream).await.unwrap();
            tokio::spawn(forward(client, server, cuts.next()));
        }
    });
    format!("nats://{address}")
}

async fn forward(client: TcpStream, server: TcpStream, cut_after: Option<usize>) {
    let (mut client_reader, mut client_writer) = client.into_split();
    let (mut server_reader, mut server_writer) = server.into_split();
    let upload = async {
        let mut budget = cut_after.unwrap_or(usize::MAX);
        let mut buffer = vec![0; 4096];
        loop {
            let read = client_reader.read(&mut buffer).await.unwrap_or(0);
            if read == 0 {
                return;
            }
            let forwarded = read.min(budget);
            if server_writer.write_all(&buffer[..forwarded]).await.is_err() {
                return;
            }
            budget -= forwarded;
            if budget == 0 {
                // 让已经转发的那部分真的被服务端处理掉,再断
                time::sleep(Duration::from_millis(20)).await;
                return;
            }
        }
    };
    let download = async {
        let mut buffer = vec![0; 4096];
        loop {
            let read = server_reader.read(&mut buffer).await.unwrap_or(0);
            if read == 0 || client_writer.write_all(&buffer[..read]).await.is_err() {
                return;
            }
        }
    };
    // 任一方向结束就整条连接一起丢掉
    tokio::select! {
        () = upload => {}
        () = download => {}
    }
}

/// 发到一半断线(断在不同的位置,有的连断两次):重连后补齐,流里仍然一条不少、一条不多、先后不变。
///
/// 一轮凑不够整批、只能逐条发的(200 行)和整批发的都来一遍。每行几十 KB 的几组,总量超过系统收发缓冲装得下的(几 MB):断线时
/// 还有一截压在客户端里、重连之后才出门 —— 「全发出去再一起等确认」就是在这里乱序的。
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_connection_keeps_the_order() {
    let _shared = STREAM_CONFIG.read().await;
    let scenarios = [
        (200, 400, vec![3_000]),
        (200, 400, vec![20_000, 9_000]),
        (200, 60_000, vec![90_000]),
        (200, 60_000, vec![2_000_000, 500_000]),
        (1000, 400, vec![3_000]),
        (1000, 400, vec![40_000]),
        (1000, 400, vec![90_000, 20_000]),
        (1000, 400, vec![130_000]),
        (1000, 400, vec![200_000, 60_000]),
        (1000, 400, vec![270_000]),
        (600, 60_000, vec![90_000]),
        (600, 60_000, vec![4_000_000, 2_000_000]),
        (600, 60_000, vec![12_000_000]),
    ];
    future::join_all(scenarios.map(|(count, longest_payload, cuts)| async move {
        let table = OutboxTable::with_payloads(count, longest_payload);
        let url = flaky_proxy(cuts.clone()).await;
        relay_until_drained(&table, &url).await;
        let situation = format!("{count} 行、每行 {longest_payload} 字节以内,断在 {cuts:?} 字节");
        assert_stored_in_order(&table, &situation).await;
        // 流是共享的、总量有上限:这几十 MB 用完就清掉,别把别的消息挤出去。
        let stream = shared_stream().await;
        stream.purge().filter(&table.subject).await.unwrap();
    }))
    .await;
}
