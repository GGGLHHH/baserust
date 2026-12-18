//! 输入解析。用例取自 rust-tw 仓库 `scripts/1panel-batch-site/tests/test_units.py` 的 `ParseDomainsTest`。

use baserust_core::features::ops::{DomainName, DomainNameError, domain_list};

fn valid(text: &str) -> Vec<String> {
    domain_list::parse(text)
        .valid
        .iter()
        .map(|name| name.as_str().to_owned())
        .collect()
}

fn invalid(text: &str) -> Vec<String> {
    domain_list::parse(text)
        .invalid
        .into_iter()
        .map(|entry| entry.raw)
        .collect()
}

#[test]
fn splits_on_spaces_commas_newlines_and_chinese_punctuation() {
    let text = "a.com b.com,c.com\nd.com；e.com，f.com、g.com;h.com";
    assert_eq!(
        valid(text),
        [
            "a.com", "b.com", "c.com", "d.com", "e.com", "f.com", "g.com", "h.com"
        ]
    );
    assert!(invalid(text).is_empty());
}

#[test]
fn normalizes_case_scheme_path_and_trailing_dot() {
    for (raw, want) in [
        ("A.COM", "a.com"),
        ("https://a.com/", "a.com"),
        ("http://b.com/path?x=1", "b.com"),
        ("c.com.", "c.com"),
        ("sub.d-e.co.uk", "sub.d-e.co.uk"),
        ("中文.com", "xn--fiq228c.com"),
    ] {
        assert_eq!(valid(raw), [want], "{raw}");
        assert!(invalid(raw).is_empty(), "{raw}");
    }
}

#[test]
fn removes_duplicates_keeping_first_position() {
    assert_eq!(
        valid("b.com a.com B.com https://a.com/"),
        ["b.com", "a.com"]
    );
}

#[test]
fn rejects_names_that_http_validation_cannot_issue() {
    let too_long_label = format!("{}.com", "x".repeat(64));
    let too_long_name = vec!["a".repeat(60); 5].join(".");
    for raw in [
        "*.a.com",
        "localhost",
        "1.2.3",
        "a_b.com",
        "-a.com",
        "a-.com",
        "a..com",
        "a.com:8080",
        &too_long_label,
        &too_long_name,
    ] {
        let parsed = domain_list::parse(raw);
        assert!(parsed.valid.is_empty(), "{raw}");
        assert_eq!(parsed.invalid.len(), 1, "{raw}");
        let entry = parsed.invalid.first().expect("one invalid entry");
        assert_eq!(entry.raw, raw);
        assert!(!entry.reason.to_string().is_empty(), "{raw}");
    }
}

#[test]
fn an_address_is_not_a_domain_name() {
    assert_eq!(
        "1.2.3.4".parse::<DomainName>(),
        Err(DomainNameError::IpAddress)
    );
}

#[test]
fn keeps_valid_names_when_others_are_invalid() {
    let text = "a.com *.b.com c.com";
    assert_eq!(valid(text), ["a.com", "c.com"]);
    assert_eq!(invalid(text), ["*.b.com"]);
}

#[test]
fn empty_input_gives_nothing() {
    let parsed = domain_list::parse("  \n , ");
    assert!(parsed.valid.is_empty());
    assert!(parsed.invalid.is_empty());
}

#[test]
fn a_single_name_parses_the_same_way() {
    let name: DomainName = "HTTPS://A.com/x".parse().expect("domain");
    assert_eq!(name.as_str(), "a.com");
}
#[test]
fn length_limits_are_exact() {
    let label = |length: usize| "a".repeat(length);
    assert_eq!(valid(&format!("{}.com", label(63))).len(), 1);
    assert!(valid(&format!("{}.com", label(64))).is_empty());
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
    let longest = [label(63), label(63), label(63), label(61)].join(".");
    assert_eq!(longest.len(), 253);
    assert_eq!(valid(&longest), [longest.as_str()]);
    assert!(valid(&format!("{longest}b")).is_empty());
}

#[test]
fn the_same_name_in_two_spellings_is_one_domain() {
    assert_eq!(
        valid("中文.com xn--fiq228c.com XN--FIQ228C.COM 中文。com"),
        ["xn--fiq228c.com"]
    );
    assert_eq!(valid("Ａ.com a.com"), ["a.com"], "全角字母");
    assert_eq!(
        valid("a.com\u{200b} a.com"),
        ["a.com"],
        "粘贴带进来的零宽字符"
    );
}

#[test]
fn odd_things_people_paste_are_refused_with_the_original_text() {
    for raw in [
        "http://",
        "://a.com",
        "1http://a.com",
        "user@a.com",
        "user:pass@a.com",
        "http://user:pass@a.com/",
        "[::1]",
        "a.com..",
        ".a.com",
        ".",
        "a.com\u{0}",
        "a.com'--",
        "\"a.com\"",
        "<a.com>",
        "xn--.com",
        "a.123",
        "😀",
    ] {
        assert!(valid(raw).is_empty(), "{raw:?} -> {:?}", valid(raw));
        assert_eq!(invalid(raw), [raw], "{raw:?}");
    }
}

#[test]
fn whatever_is_accepted_is_plain_ascii_and_stable() {
    // 任何两段字符拼出来的东西，只要收下了，再解析一遍就得是它自己。
    let pieces = [
        "a", "-", ".", "中", "é", "İ", "ß", "ſ", "K", "_", "0", "com", "xn--", "\u{301}", "％",
        "/", ":", "@", "#",
    ];
    let mut accepted = 0;
    for first in pieces {
        for second in pieces {
            for third in pieces {
                let Ok(name) = format!("{first}{second}{third}.com").parse::<DomainName>() else {
                    continue;
                };
                accepted += 1;
                let text = name.as_str();
                assert!(
                    text.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'-')),
                    "{text}"
                );
                assert_eq!(text.parse(), Ok(name.clone()), "{text}");
            }
        }
    }
    assert!(accepted > 100, "{accepted}");
}
#[test]
fn the_same_invalid_entry_is_reported_once() {
    assert_eq!(invalid("*.a.com b *.a.com b"), ["*.a.com", "b"]);
}
/// 从表格里连「域名 + IP」一起复制过来：只取域名，IP 不算错。
#[test]
fn addresses_pasted_along_with_the_domains_are_skipped() {
    for text in [
        "a.com 203.0.113.1\nb.com 203.0.113.2\nc.com 203.0.113.3",
        "a.com\t203.0.113.1\r\nb.com\t203.0.113.1\r\nc.com\t2001:db8::1\r\n",
        "203.0.113.1 a.com, 203.0.113.2，b.com；c.com ::1",
    ] {
        assert_eq!(valid(text), ["a.com", "b.com", "c.com"], "{text:?}");
        assert!(invalid(text).is_empty(), "{text:?}");
    }
    // 只有单独的 IP 才跳过：写错的、带端口或协议的照样指出来。
    let typos = ["1.2.3", "1.2.3.256", "1.2.3.4:80", "http://1.2.3.4"];
    assert_eq!(invalid(&typos.join(" ")), typos);
}
