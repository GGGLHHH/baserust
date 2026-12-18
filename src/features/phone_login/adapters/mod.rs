//! phone_login 的适配器:验证码状态的 Redis 实现(内存实现在核心 crate)。

mod redis_phone_code_store;

pub use redis_phone_code_store::RedisPhoneCodeStore;
