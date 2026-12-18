use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time;

use super::*;

const PHONE: &str = "+8613800000000";
const OTHER_PHONE: &str = "+8613900000000";

/// 记下发出的每条验证码的假通道。
#[derive(Default)]
struct RecordingSender {
    sent: Mutex<Vec<(String, String)>>,
}

impl RecordingSender {
    fn last_code_for(&self, phone: &str) -> String {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(to, _)| to == phone)
            .map(|(_, code)| code.clone())
            .expect("应该给这个号码发过验证码")
    }
}

#[async_trait]
impl SmsSender for RecordingSender {
    async fn send_code(&self, phone: &str, code: &str) -> Result<(), AppError> {
        self.sent
            .lock()
            .unwrap()
            .push((phone.to_owned(), code.to_owned()));
        Ok(())
    }
}

fn strict() -> (PhoneCodeService, Arc<RecordingSender>) {
    let sender = Arc::new(RecordingSender::default());
    let service = PhoneCodeService::new(sender.clone(), CodeVerification::IssuedCodeOnly);
    (service, sender)
}

fn ip(last_octet: u8) -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet)))
}

/// 和 `code` 不同的另一个 6 位验证码。
fn wrong(code: &str) -> String {
    if code == "000000" {
        "111111".to_owned()
    } else {
        "000000".to_owned()
    }
}

/// 状态存储挂了。
struct BrokenStore;

#[async_trait]
impl PhoneCodeStore for BrokenStore {
    async fn reserve(
        &self,
        _reservation: CodeReservation<'_>,
        _limits: &PhoneCodeLimits,
    ) -> Result<(), AppError> {
        Err(AppError::Unavailable)
    }
    async fn discard(&self, _phone: &str, _code: &str) -> Result<(), AppError> {
        Err(AppError::Unavailable)
    }
    async fn redeem(&self, _phone: &str, _code: &str, _max_attempts: u32) -> Result<(), AppError> {
        Err(AppError::Unavailable)
    }
}

async fn is_rejected(service: &PhoneCodeService, phone: &str, code: &str) -> bool {
    matches!(
        service.verify_code(phone, code).await,
        Err(AppError::InvalidCredentials)
    )
}

async fn is_limited(service: &PhoneCodeService, phone: &str, client_ip: Option<IpAddr>) -> bool {
    matches!(
        service.send_code(phone, client_ip).await,
        Err(AppError::RateLimited)
    )
}

#[tokio::test(start_paused = true)]
async fn issued_code_is_accepted_once() {
    let (service, sender) = strict();
    service.send_code(PHONE, ip(1)).await.unwrap();
    let code = sender.last_code_for(PHONE);
    assert!(is_verification_code(&code), "{code}");
    assert!(service.verify_code(PHONE, &code).await.is_ok());
    assert!(is_rejected(&service, PHONE, &code).await, "用过一次就作废");
}

#[tokio::test(start_paused = true)]
async fn wrong_unknown_and_expired_codes_are_invalid_credentials() {
    let (service, sender) = strict();
    assert!(is_rejected(&service, PHONE, "123456").await);
    service.send_code(PHONE, ip(1)).await.unwrap();
    let code = sender.last_code_for(PHONE);
    assert!(is_rejected(&service, PHONE, &wrong(&code)).await);
    assert!(is_rejected(&service, OTHER_PHONE, &code).await);
    time::advance(Duration::from_secs(5 * 60)).await;
    assert!(is_rejected(&service, PHONE, &code).await);
}

#[tokio::test(start_paused = true)]
async fn code_is_void_after_five_wrong_attempts() {
    let (service, sender) = strict();
    service.send_code(PHONE, ip(1)).await.unwrap();
    let code = sender.last_code_for(PHONE);
    for _ in 0..4 {
        assert!(is_rejected(&service, PHONE, &wrong(&code)).await);
    }
    assert!(
        service.verify_code(PHONE, &code).await.is_ok(),
        "错 4 次还能用"
    );

    time::advance(Duration::from_secs(60)).await;
    service.send_code(PHONE, ip(1)).await.unwrap();
    let code = sender.last_code_for(PHONE);
    for _ in 0..5 {
        assert!(is_rejected(&service, PHONE, &wrong(&code)).await);
    }
    assert!(
        is_rejected(&service, PHONE, &code).await,
        "错满 5 次,对的也不认"
    );
}

#[tokio::test(start_paused = true)]
async fn resend_within_60_seconds_is_rate_limited_and_new_code_replaces_old() {
    let (service, sender) = strict();
    service.send_code(PHONE, ip(1)).await.unwrap();
    let first = sender.last_code_for(PHONE);
    assert!(
        service.send_code(OTHER_PHONE, ip(1)).await.is_ok(),
        "别的号码不受影响"
    );
    time::advance(Duration::from_secs(59)).await;
    assert!(is_limited(&service, PHONE, ip(2)).await);
    time::advance(Duration::from_secs(1)).await;
    service.send_code(PHONE, ip(1)).await.unwrap();
    let second = sender.last_code_for(PHONE);
    if first != second {
        assert!(is_rejected(&service, PHONE, &first).await, "旧验证码被顶掉");
    }
    assert!(service.verify_code(PHONE, &second).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn phone_gets_at_most_10_codes_per_day() {
    let (service, _sender) = strict();
    let minute = Duration::from_secs(60);
    for _ in 0..10 {
        service.send_code(PHONE, ip(1)).await.unwrap();
        time::advance(minute).await;
    }
    // 第 11 次换个 IP 也不行
    assert!(is_limited(&service, PHONE, ip(2)).await);
    // 第一次发送滑出 24 小时窗口后又能发
    time::advance(Duration::from_secs(24 * 60 * 60) - minute * 10).await;
    assert!(service.send_code(PHONE, ip(2)).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn ip_gets_at_most_30_codes_per_hour() {
    let (service, _sender) = strict();
    for i in 0..30 {
        let phone = format!("+86139{i:08}");
        service.send_code(&phone, ip(1)).await.unwrap();
    }
    assert!(is_limited(&service, PHONE, ip(1)).await);
    assert!(
        service.send_code(PHONE, ip(2)).await.is_ok(),
        "别的 IP 不受影响"
    );
    time::advance(Duration::from_secs(60 * 60)).await;
    assert!(service.send_code(OTHER_PHONE, ip(1)).await.is_ok());
}

#[test]
fn ipv6_is_limited_per_64_and_unknown_ip_shares_one_bucket() {
    let first: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
    let second: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
    let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!(limit_key(Some(first)), limit_key(Some(second)));
    assert_ne!(limit_key(Some(first)), limit_key(Some(other)));
    assert_eq!(limit_key(ip(1)), ip(1).unwrap());
    assert_eq!(limit_key(None), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
}

#[tokio::test(start_paused = true)]
async fn rejected_sends_do_not_count() {
    let (service, _sender) = strict();
    service.send_code(PHONE, ip(1)).await.unwrap();
    // 60 秒内被拒 29 次:不占这个 IP 的额度
    for _ in 0..29 {
        assert!(is_limited(&service, PHONE, ip(1)).await);
    }
    for i in 0..29 {
        let phone = format!("+86139{i:08}");
        service.send_code(&phone, ip(1)).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn failed_delivery_voids_the_code_but_still_counts() {
    /// 记下验证码之后再失败的通道。
    #[derive(Default)]
    struct FailingSender(RecordingSender);

    #[async_trait]
    impl SmsSender for FailingSender {
        async fn send_code(&self, phone: &str, code: &str) -> Result<(), AppError> {
            self.0.send_code(phone, code).await?;
            Err(AppError::Internal(anyhow::anyhow!("通道挂了")))
        }
    }

    let sender = Arc::new(FailingSender::default());
    let service = PhoneCodeService::new(sender.clone(), CodeVerification::IssuedCodeOnly);
    assert!(matches!(
        service.send_code(PHONE, ip(1)).await,
        Err(AppError::Internal(_))
    ));
    let code = sender.0.last_code_for(PHONE);
    assert!(
        is_rejected(&service, PHONE, &code).await,
        "没发出去的验证码不能留着"
    );
    assert!(is_limited(&service, PHONE, ip(1)).await);
}

/// 状态存储挂了:发码、验码都报 503,一条短信都不发,也绝不放行。
#[tokio::test]
async fn unavailable_store_fails_closed() {
    let sender = Arc::new(RecordingSender::default());
    let service = PhoneCodeService::new_with_store(
        sender.clone(),
        CodeVerification::IssuedCodeOnly,
        Arc::new(BrokenStore),
    );
    assert!(matches!(
        service.send_code(PHONE, ip(1)).await,
        Err(AppError::Unavailable)
    ));
    assert!(sender.sent.lock().unwrap().is_empty());
    assert!(matches!(
        service.verify_code(PHONE, "123456").await,
        Err(AppError::Unavailable)
    ));
}

#[tokio::test(start_paused = true)]
async fn any_six_digits_pass_in_development_mode() {
    let service = PhoneCodeService::new(
        Arc::new(RecordingSender::default()),
        CodeVerification::AnySixDigits,
    );
    assert_eq!(service.verification(), CodeVerification::AnySixDigits);
    assert!(
        service.verify_code(PHONE, "123456").await.is_ok(),
        "没发过码也放行"
    );
    assert!(service.verify_code(PHONE, "123456").await.is_ok());
    assert!(matches!(
        service.verify_code(PHONE, "12345").await,
        Err(AppError::Validation(_))
    ));
    // 发码照样限流
    service.send_code(PHONE, ip(1)).await.unwrap();
    assert!(is_limited(&service, PHONE, ip(1)).await);
}

#[tokio::test]
async fn malformed_phone_or_code_is_validation() {
    let (service, _sender) = strict();
    assert!(matches!(
        service.send_code("13800000000", ip(1)).await,
        Err(AppError::Validation(_))
    ));
    assert!(matches!(
        service.verify_code("13800000000", "123456").await,
        Err(AppError::Validation(_))
    ));
    assert!(matches!(
        service.verify_code(PHONE, "abcdef").await,
        Err(AppError::Validation(_))
    ));
}

#[test]
fn random_codes_are_six_digits() {
    for _ in 0..100 {
        let code = random_code();
        assert!(is_verification_code(&code), "{code}");
    }
}
