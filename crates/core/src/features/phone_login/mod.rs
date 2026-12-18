//! 手机号 + 短信验证码登录的**核心**:短信通道端口、验证码的发放 / 校验与限流、验证码状态的存储端口
//! (内存实现在这里,Redis 实现在主 crate)、开发用的短信通道。
//!
//! 账号本身(按已验证的手机号登录 / 注册、设初始密码)在 idm 领域库;HTTP 端点在主 crate 的 `features::auth`
//! (`/public/auth/phone/*`、`/frontend/auth/me/password/initial`,和别的认证端点一样归 idm 进程)。

pub mod dev_sms_sender;
pub mod in_memory_phone_code_store;
pub mod model;
mod phone_code_service;
pub mod phone_code_store;
pub mod sms_sender;

pub use dev_sms_sender::DevSmsSender;
pub use in_memory_phone_code_store::InMemoryPhoneCodeStore;
pub use model::{CodeVerification, PhoneCodeLimits, is_e164_phone, is_verification_code};
pub use phone_code_service::PhoneCodeService;
pub use phone_code_store::{CodeReservation, PhoneCodeStore};
pub use sms_sender::SmsSender;
