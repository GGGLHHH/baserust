//! 投影器从 JetStream 拉消息:**到手几条算几条**,成批交出去。平时一条一条来,交出去的就是一条,不为凑批多等;有积压时一批
//! 最多 [`MAX_BATCH`] 条,投影器一批一次落盘。

use std::fmt::Display;

use async_nats::jetstream::Message;
use async_nats::jetstream::consumer::pull::{Config, Stream as PullStream};
use async_nats::jetstream::consumer::{Consumer, StreamError};
use futures_util::stream::ReadyChunks;
use futures_util::{Stream, StreamExt};
use tokio::task;

/// 一批最多几条:登录日志推送总线容量(`AuthEventBus`,256)的一半。一批是一口气推出去的,再大,跟得上的订阅者也会掉队丢帧
/// (压测里一批 500 条就丢过)。积压时吞吐还能再涨一些,但事务更长,也不值得拿丢帧去换。
const MAX_BATCH: usize = 128;

/// 一个消费者的消息流,一批一批地取。`Messages` 只有单测里才换成别的。
pub struct MessageBatches<Messages: Stream = PullStream> {
    chunks: ReadyChunks<Messages>,
}

impl MessageBatches {
    /// 开始拉消息(async-nats 的缺省:一次要 200 条、快用完就接着要)。
    pub async fn try_new(consumer: &Consumer<Config>) -> Result<Self, StreamError> {
        let messages = consumer.messages().await?;
        Ok(Self {
            chunks: messages.ready_chunks(MAX_BATCH),
        })
    }
}

impl<Messages, Failure> MessageBatches<Messages>
where
    Messages: Stream<Item = Result<Message, Failure>> + Unpin,
    Failure: Display,
{
    /// 等下一批,先后不变。拉取出错的跳过(记 WARN),所以可能是空的。`None` = 流结束(连接没了)。
    /// 可以放进 `select!`:没等到就被取消,不丢消息。
    pub async fn next(&mut self) -> Option<Vec<Message>> {
        // tokio 每次轮询只给一个任务 128 份额度,上一批剩下的不够时,已经到手的消息也会假装没到 —— 一批被切成一大一小,
        // 多提交一次。这里最多取 MAX_BATCH 条就返回,不会霸着线程,所以不受它限制。
        let received = task::unconstrained(self.chunks.next()).await?;
        let mut messages = Vec::with_capacity(received.len());
        for message in received {
            match message {
                Ok(message) => messages.push(message),
                Err(error) => {
                    tracing::warn!(error = %error, "projector 拉取消息失败,跳过本条");
                }
            }
        }
        Some(messages)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use futures_util::stream;
    use tokio::sync::mpsc;

    use super::*;
    use crate::infra::offline_jet_stream;

    /// 有积压时每批都取满,哪怕这一次轮询的额度前面已经用掉了一些 —— 不然一批被切成一大一小,多提交一次。
    #[tokio::test]
    async fn a_backlog_comes_in_full_batches() {
        let context = offline_jet_stream::context().await;
        let (sender, mut receiver) = mpsc::channel(300);
        for _ in 0..300 {
            let message = offline_jet_stream::message(&context, Vec::new());
            sender.try_send(Ok::<_, Infallible>(message)).unwrap();
        }
        let messages = stream::poll_fn(move |task_context| receiver.poll_recv(task_context));
        let mut batches = MessageBatches {
            chunks: messages.ready_chunks(MAX_BATCH),
        };
        let mut sizes = Vec::new();
        for _ in 0..3 {
            task::consume_budget().await;
            sizes.push(batches.next().await.unwrap().len());
        }
        assert_eq!(sizes, [128, 128, 44]);
    }
}
