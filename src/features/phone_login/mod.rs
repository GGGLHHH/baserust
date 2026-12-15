//! 手机号 + 短信验证码登录 —— **核心**(短信端口、验证码发放 / 校验与限流、开发用短信通道)在 `baserust-core`,
//! 这里按名重新导出;端点在 `features::auth`(验证码对了再调 idm 的 `login_with_verified_phone` /
//! `register_with_verified_phone`),通道按 `SMS_PROVIDER` 在组合根(`app::app_state`)装配。

pub use baserust_core::features::phone_login::{
    CodeVerification, DevSmsSender, PhoneCodeLimits, PhoneCodeService, SmsSender, dev_sms_sender,
    is_e164_phone, is_verification_code, model, sms_sender,
};
