//! 不连 NATS 也能造出来的客户端,给发布端的单测用。

use async_nats::ConnectOptions;
use async_nats::jetstream::{self, Context};

/// 没连上任何服务端的 JetStream:发出去的(确认、续期)只是在客户端里排队,不报错也没有回音。
pub(crate) async fn context() -> Context {
    let client = ConnectOptions::new()
        .retry_on_initial_connect()
        .connect("nats://127.0.0.1:1")
        .await
        .expect("在后台慢慢连,不等结果");
    jetstream::new(client)
}
