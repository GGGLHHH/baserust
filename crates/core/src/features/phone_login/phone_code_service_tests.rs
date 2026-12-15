use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;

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

/// 总是失败的通道。
struct FailingSender;

#[async_trait]
impl SmsSender for FailingSender {
    async fn send_code(&self, _phone: &str, _code: &str) -> Result<(), AppError> {
        Err(AppError::Internal(anyhow::anyhow!("通道挂了")))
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

#[tokio::test]
async fn issued_code_is_accepted_once() {
    let (service, sender) = strict();
    let start = Instant::now();
    service.send_code_at(PHONE, ip(1), start).await.unwrap();
    let code = sender.last_code_for(PHONE);
    assert!(is_verification_code(&code), "{code}");
    assert!(service.verify_code_at(PHONE, &code, start).is_ok());
    assert!(
        matches!(
            service.verify_code_at(PHONE, &code, start),
            Err(AppError::InvalidCredentials)
        ),
        "用过一次就作废"
    );
}

#[tokio::test]
async fn wrong_unknown_and_expired_codes_are_invalid_credentials() {
    let (service, sender) = strict();
    let start = Instant::now();
    assert!(matches!(
        service.verify_code_at(PHONE, "123456", start),
        Err(AppError::InvalidCredentials)
    ));
    service.send_code_at(PHONE, ip(1), start).await.unwrap();
    let code = sender.last_code_for(PHONE);
    assert!(matches!(
        service.verify_code_at(PHONE, &wrong(&code), start),
        Err(AppError::InvalidCredentials)
    ));
    assert!(matches!(
        service.verify_code_at(OTHER_PHONE, &code, start),
        Err(AppError::InvalidCredentials)
    ));
    let expired = start + Duration::from_secs(5 * 60);
    assert!(matches!(
        service.verify_code_at(PHONE, &code, expired),
        Err(AppError::InvalidCredentials)
    ));
}

#[tokio::test]
async fn code_is_void_after_five_wrong_attempts() {
    let (service, sender) = strict();
    let start = Instant::now();
    service.send_code_at(PHONE, ip(1), start).await.unwrap();
    let code = sender.last_code_for(PHONE);
    for _ in 0..4 {
        assert!(service.verify_code_at(PHONE, &wrong(&code), start).is_err());
    }
    assert!(
        service.verify_code_at(PHONE, &code, start).is_ok(),
        "错 4 次还能用"
    );

    service
        .send_code_at(PHONE, ip(1), start + Duration::from_secs(60))
        .await
        .unwrap();
    let code = sender.last_code_for(PHONE);
    for _ in 0..5 {
        assert!(service.verify_code_at(PHONE, &wrong(&code), start).is_err());
    }
    assert!(
        matches!(
            service.verify_code_at(PHONE, &code, start),
            Err(AppError::InvalidCredentials)
        ),
        "错满 5 次,对的也不认"
    );
}

#[tokio::test]
async fn resend_within_60_seconds_is_rate_limited_and_new_code_replaces_old() {
    let (service, sender) = strict();
    let start = Instant::now();
    service.send_code_at(PHONE, ip(1), start).await.unwrap();
    let first = sender.last_code_for(PHONE);
    assert!(matches!(
        service
            .send_code_at(PHONE, ip(2), start + Duration::from_secs(59))
            .await,
        Err(AppError::RateLimited)
    ));
    assert!(
        service
            .send_code_at(OTHER_PHONE, ip(1), start)
            .await
            .is_ok(),
        "别的号码不受影响"
    );
    let later = start + Duration::from_secs(60);
    service.send_code_at(PHONE, ip(1), later).await.unwrap();
    let second = sender.last_code_for(PHONE);
    if first != second {
        assert!(
            service.verify_code_at(PHONE, &first, later).is_err(),
            "旧验证码被顶掉"
        );
    }
    assert!(service.verify_code_at(PHONE, &second, later).is_ok());
}

#[tokio::test]
async fn phone_gets_at_most_10_codes_per_day() {
    let (service, _sender) = strict();
    let start = Instant::now();
    let minute = Duration::from_secs(60);
    let mut now = start;
    for _ in 0..10 {
        service.send_code_at(PHONE, ip(1), now).await.unwrap();
        now += minute;
    }
    // 第 11 次换个 IP 也不行
    assert!(matches!(
        service.send_code_at(PHONE, ip(2), now).await,
        Err(AppError::RateLimited)
    ));
    // 第一次发送滑出 24 小时窗口后又能发
    let next_day = start + Duration::from_secs(24 * 60 * 60);
    assert!(service.send_code_at(PHONE, ip(2), next_day).await.is_ok());
}

#[tokio::test]
async fn ip_gets_at_most_30_codes_per_hour() {
    let (service, _sender) = strict();
    let start = Instant::now();
    for i in 0..30 {
        let phone = format!("+86139{i:08}");
        service.send_code_at(&phone, ip(1), start).await.unwrap();
    }
    assert!(matches!(
        service.send_code_at(PHONE, ip(1), start).await,
        Err(AppError::RateLimited)
    ));
    assert!(
        service.send_code_at(PHONE, ip(2), start).await.is_ok(),
        "别的 IP 不受影响"
    );
    let next_hour = start + Duration::from_secs(60 * 60);
    assert!(
        service
            .send_code_at(OTHER_PHONE, ip(1), next_hour)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn ipv6_is_limited_per_64_and_unknown_ip_shares_one_bucket() {
    let first: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
    let second: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
    let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!(limit_key(Some(first)), limit_key(Some(second)));
    assert_ne!(limit_key(Some(first)), limit_key(Some(other)));
    assert_eq!(limit_key(ip(1)), ip(1).unwrap());
    assert_eq!(limit_key(None), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
}

#[tokio::test]
async fn rejected_sends_do_not_count() {
    let (service, _sender) = strict();
    let start = Instant::now();
    service.send_code_at(PHONE, ip(1), start).await.unwrap();
    // 60 秒内被拒 29 次:不占这个 IP 的额度
    for _ in 0..29 {
        assert!(service.send_code_at(PHONE, ip(1), start).await.is_err());
    }
    for i in 0..29 {
        let phone = format!("+86139{i:08}");
        service.send_code_at(&phone, ip(1), start).await.unwrap();
    }
}

#[tokio::test]
async fn failed_delivery_voids_the_code_but_still_counts() {
    let service = PhoneCodeService::new(Arc::new(FailingSender), CodeVerification::IssuedCodeOnly);
    let start = Instant::now();
    assert!(matches!(
        service.send_code_at(PHONE, ip(1), start).await,
        Err(AppError::Internal(_))
    ));
    {
        let state = service.lock().unwrap();
        assert!(
            !state.issued.contains_key(PHONE),
            "没发出去的验证码不能留着"
        );
    }
    assert!(matches!(
        service.send_code_at(PHONE, ip(1), start).await,
        Err(AppError::RateLimited)
    ));
}

#[tokio::test]
async fn any_six_digits_pass_in_development_mode() {
    let service = PhoneCodeService::new(
        Arc::new(RecordingSender::default()),
        CodeVerification::AnySixDigits,
    );
    assert_eq!(service.verification(), CodeVerification::AnySixDigits);
    let now = Instant::now();
    assert!(
        service.verify_code_at(PHONE, "123456", now).is_ok(),
        "没发过码也放行"
    );
    assert!(service.verify_code_at(PHONE, "123456", now).is_ok());
    assert!(matches!(
        service.verify_code_at(PHONE, "12345", now),
        Err(AppError::Validation(_))
    ));
    // 发码照样限流
    service.send_code_at(PHONE, ip(1), now).await.unwrap();
    assert!(matches!(
        service.send_code_at(PHONE, ip(1), now).await,
        Err(AppError::RateLimited)
    ));
}

#[tokio::test]
async fn malformed_phone_or_code_is_validation() {
    let (service, _sender) = strict();
    let now = Instant::now();
    assert!(matches!(
        service.send_code_at("13800000000", ip(1), now).await,
        Err(AppError::Validation(_))
    ));
    assert!(matches!(
        service.verify_code_at("13800000000", "123456", now),
        Err(AppError::Validation(_))
    ));
    assert!(matches!(
        service.verify_code_at(PHONE, "abcdef", now),
        Err(AppError::Validation(_))
    ));
}

#[tokio::test]
async fn prune_drops_expired_codes_and_old_sends() {
    let (service, _sender) = strict();
    let start = Instant::now();
    service.send_code_at(PHONE, ip(1), start).await.unwrap();
    let next_day = start + Duration::from_secs(24 * 60 * 60);
    service
        .send_code_at(OTHER_PHONE, ip(2), next_day)
        .await
        .unwrap();
    let state = service.lock().unwrap();
    assert!(!state.issued.contains_key(PHONE));
    assert!(!state.sends_by_phone.contains_key(PHONE));
    assert!(!state.sends_by_ip.contains_key(&ip(1).unwrap()));
    assert!(state.issued.contains_key(OTHER_PHONE));
}

#[test]
fn random_codes_are_six_digits() {
    for _ in 0..100 {
        let code = random_code();
        assert!(is_verification_code(&code), "{code}");
    }
}

#[test]
fn same_code_compares_every_byte() {
    assert!(same_code("123456", "123456"));
    assert!(!same_code("123456", "123457"));
    assert!(!same_code("123456", "023456"));
    assert!(!same_code("123456", "12345"));
}
