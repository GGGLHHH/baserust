//! 存库与对外返回的文本：写出去的都读得回来，认不出的要报错而不是猜一个。

use std::fmt::Debug;
use std::str::FromStr;

use baserust_core::features::ops::{
    BatchStep, Cdn, CdnOutcome, CertificateOutcome, CertificateStatus, DomainName, DomainOutcome,
    DomainStatus, HttpsOutcome, PanelSite, ProxyTarget, SiteOutcome, UnknownText,
};

fn round_trip<T>(values: &[(T, &str)], as_str: impl Fn(T) -> &'static str)
where
    T: FromStr<Err = UnknownText> + Copy + Debug + PartialEq,
{
    for (value, text) in values {
        assert_eq!(as_str(*value), *text, "{value:?}");
        assert_eq!(text.parse(), Ok(*value), "{text}");
        // 大小写、空白都不将就：库里出现这种值，说明写它的不是我们。
        assert!(text.to_uppercase().parse::<T>().is_err(), "{text}");
        assert!(format!("{text} ").parse::<T>().is_err(), "{text}");
    }
    assert_eq!("".parse::<T>(), Err(UnknownText::new("")), "an empty value");
}

#[test]
fn every_stored_value_reads_back_as_itself() {
    round_trip(
        &[
            (BatchStep::Certificate, "certificate"),
            (BatchStep::Site, "site"),
            (BatchStep::Https, "https"),
        ],
        BatchStep::as_str,
    );
    round_trip(
        &[
            (DomainStatus::Waiting, "waiting"),
            (DomainStatus::Running, "running"),
            (DomainStatus::Succeeded, "succeeded"),
            (DomainStatus::Failed, "failed"),
        ],
        DomainStatus::as_str,
    );
    round_trip(
        &[
            (CertificateOutcome::Issued, "issued"),
            (CertificateOutcome::Replaced, "replaced"),
            (CertificateOutcome::Reused, "reused"),
            (CertificateOutcome::Failed, "failed"),
        ],
        CertificateOutcome::as_str,
    );
    round_trip(
        &[
            (SiteOutcome::Created, "created"),
            (SiteOutcome::Replaced, "replaced"),
            (SiteOutcome::Split, "split"),
            (SiteOutcome::Failed, "failed"),
        ],
        SiteOutcome::as_str,
    );
    round_trip(
        &[
            (HttpsOutcome::Active, "active"),
            (HttpsOutcome::Failed, "failed"),
        ],
        HttpsOutcome::as_str,
    );
}

#[test]
fn certificate_status_text_survives_the_fingerprint() {
    for status in [
        CertificateStatus::NotStarted,
        CertificateStatus::Applying,
        CertificateStatus::Ready,
        CertificateStatus::Failed,
    ] {
        assert_eq!(CertificateStatus::from(status.as_str()), status);
    }
}

#[test]
fn notes_are_joined_only_when_there_is_something_to_join() {
    let name: DomainName = "a.com".parse().expect("domain");
    let mut outcome = DomainOutcome::waiting(name);
    outcome.append_note("一");
    assert_eq!(outcome.note, "一");
    outcome.append_note("二");
    assert_eq!(outcome.note, "一；二");
}

#[test]
fn interrupting_keeps_results_that_are_already_final() {
    let name: DomainName = "a.com".parse().expect("domain");
    for (status, step, kept, part) in [
        (DomainStatus::Succeeded, None, true, ""),
        (DomainStatus::Failed, Some(BatchStep::Site), true, ""),
        (DomainStatus::Waiting, None, false, "还没开始"),
        (DomainStatus::Running, None, false, "还没开始"),
        (
            DomainStatus::Running,
            Some(BatchStep::Certificate),
            false,
            "证书这一步",
        ),
        (
            DomainStatus::Running,
            Some(BatchStep::Site),
            false,
            "请到面板确认",
        ),
        (
            DomainStatus::Running,
            Some(BatchStep::Https),
            false,
            "网站已建好",
        ),
    ] {
        let mut outcome = DomainOutcome {
            status,
            step,
            note: "原来的说明".to_owned(),
            ..DomainOutcome::waiting(name.clone())
        };
        outcome.interrupt();
        if kept {
            assert_eq!(
                (outcome.status, outcome.note.as_str()),
                (status, "原来的说明")
            );
        } else {
            assert_eq!(outcome.status, DomainStatus::Failed);
            assert!(outcome.note.contains(part), "{}", outcome.note);
        }
    }
}

#[test]
fn names_shown_to_people_fall_back_sensibly() {
    let site = |primary: &str| PanelSite {
        id: 1,
        primary_domain: primary.to_owned(),
        alias: "directory".to_owned(),
    };
    assert_eq!(site("a.com").label(), "a.com");
    assert_eq!(site("").label(), "directory");
    let proxy: ProxyTarget = "127.0.0.1:80".parse().expect("proxy");
    assert_eq!(proxy.to_string(), "http://127.0.0.1:80");
}

#[test]
fn cdn_choices_read_back_as_themselves() {
    round_trip(
        &[(Cdn::None, "none"), (Cdn::Cloudflare, "cloudflare")],
        Cdn::as_str,
    );
    round_trip(
        &[
            (CdnOutcome::Active, "active"),
            (CdnOutcome::Unverified, "unverified"),
        ],
        CdnOutcome::as_str,
    );
}
