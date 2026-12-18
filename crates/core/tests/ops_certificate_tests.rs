//! 证书状态与域名。用例取自 rust-tw 仓库 `scripts/1panel-batch-site/tests/test_units.py`。

#![expect(clippy::expect_used, reason = "测试代码：取不到值就该让测试失败")]

use baserust_core::features::ops::{
    CertificateChallenge,
    Certificate, CertificateState, CertificateStatus, DomainName, panel_time,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

fn at(text: &str) -> OffsetDateTime {
    OffsetDateTime::parse(text, &Rfc3339).expect("time")
}

fn certificate(primary: &str, others: &str, status: CertificateStatus) -> Certificate {
    Certificate {
        id: 1,
        primary_domain: primary.to_owned(),
        other_domains: others.to_owned(),
        status,
        message: String::new(),
        expires_at: Some(at("2027-03-01T00:00:00Z")),
        updated_at: String::new(),
        pem: String::new(),
        acme_account_id: 1,
        challenge: CertificateChallenge::Http,
    }
}

#[test]
fn state_follows_status_and_expiry() {
    let now = at("2026-12-08T12:00:00Z");
    for (status, want) in [
        (CertificateStatus::Ready, CertificateState::Ready),
        (CertificateStatus::Applying, CertificateState::Pending),
        (CertificateStatus::Failed, CertificateState::Broken),
        (CertificateStatus::NotStarted, CertificateState::Broken),
    ] {
        assert_eq!(certificate("a.com", "", status).state(now), want);
    }
    let expired = Certificate {
        expires_at: Some(at("2026-12-01T00:00:00Z")),
        ..certificate("a.com", "", CertificateStatus::Ready)
    };
    assert_eq!(expired.state(now), CertificateState::Broken);
    // 到期的那一刻就不能用了；没写到期时间的照用。
    let expires_at = |at| Certificate {
        expires_at: at,
        ..certificate("a.com", "", CertificateStatus::Ready)
    };
    assert_eq!(expires_at(Some(now)).state(now), CertificateState::Broken);
    assert_eq!(expires_at(None).state(now), CertificateState::Ready);
}

#[test]
fn the_panels_status_text_maps_to_four_cases() {
    for (text, want) in [
        ("", CertificateStatus::NotStarted),
        ("init", CertificateStatus::NotStarted),
        ("Applying", CertificateStatus::Applying),
        ("ready", CertificateStatus::Ready),
        ("applyError", CertificateStatus::Failed),
        ("error", CertificateStatus::Failed),
    ] {
        assert_eq!(CertificateStatus::from(text), want, "{text}");
    }
}

#[test]
fn names_list_the_primary_domain_then_the_others_without_repeats() {
    for (primary, others, want) in [
        ("A.com", "b.com,C.com", vec!["a.com", "b.com", "c.com"]),
        ("a.com", "", vec!["a.com"]),
        (
            "a.com",
            " b.com, a.com\nc.com ,",
            vec!["a.com", "b.com", "c.com"],
        ),
    ] {
        assert_eq!(
            certificate(primary, others, CertificateStatus::Ready).names(),
            want
        );
    }
}

#[test]
fn only_a_single_domain_certificate_for_exactly_this_name_counts() {
    let name: DomainName = "a.com".parse().expect("domain");
    let covers =
        |primary, others| certificate(primary, others, CertificateStatus::Ready).covers_only(&name);
    assert!(covers("A.com", ""));
    assert!(!covers("a.com.cn", ""));
    assert!(!covers("aa.com", ""));
    assert!(!covers("a.com", "b.com"));
    assert!(!covers("b.com", "a.com"));
}

#[test]
fn parses_panel_timestamps() {
    assert_eq!(
        panel_time::parse("2026-12-14T10:13:48Z"),
        Some(at("2026-12-14T10:13:48Z"))
    );
    assert_eq!(
        panel_time::parse("2026-12-08T18:21:26.349683505+08:00"),
        Some(at("2026-12-08T10:21:26.349683505Z"))
    );
    for unusable in ["", "not a date", "0001-01-01T00:00:00Z"] {
        assert_eq!(panel_time::parse(unusable), None, "{unusable}");
    }
}
