//! 不连 NATS 也能造出来的客户端、消费者和消息,给发布端、投影器的单测用。

use async_nats::ConnectOptions;
use async_nats::jetstream::consumer::Consumer;
use async_nats::jetstream::consumer::pull::Config;
use async_nats::jetstream::{self, Context, Message};
use serde_json::json;

/// 没连上任何服务端的 JetStream:发出去的(确认、续期)只是在客户端里排队,不报错也没有回音。
pub(crate) async fn context() -> Context {
    let client = ConnectOptions::new()
        .retry_on_initial_connect()
        .connect("nats://127.0.0.1:1")
        .await
        .expect("在后台慢慢连,不等结果");
    jetstream::new(client)
}

/// 投影器要的消费者句柄。拿它拉不到消息,只为凑齐字段。
pub(crate) fn consumer(context: &Context) -> Consumer<Config> {
    let position = json!({ "consumer_seq": 0, "stream_seq": 0 });
    let info = serde_json::from_value(json!({
        "stream_name": "test", "name": "test", "created": "2026-01-01T00:00:00Z",
        "config": { "deliver_policy": "all", "ack_policy": "explicit", "replay_policy": "instant" },
        "delivered": position, "ack_floor": position,
        "num_ack_pending": 0, "num_redelivered": 0, "num_waiting": 0, "num_pending": 0,
    }))
    .expect("和服务端回的消费者信息同形状");
    Consumer::new(Config::default(), info, context.clone())
}

/// 一条「刚投递到手」的消息。
pub(crate) fn message(context: &Context, payload: Vec<u8>) -> Message {
    Message {
        message: async_nats::Message {
            subject: "events.test".into(),
            reply: Some("ack".into()),
            length: payload.len(),
            payload: payload.into(),
            headers: None,
            status: None,
            description: None,
        },
        context: context.clone(),
    }
}
