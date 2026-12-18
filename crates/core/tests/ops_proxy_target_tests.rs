//! 反代地址。用例取自 rust-tw 仓库 `scripts/1panel-batch-site/tests/test_units.py` 的 `NormalizeProxyTest`。

use baserust_core::features::ops::ProxyTarget;

#[test]
fn accepts_and_normalizes_backend_addresses() {
    for (raw, want) in [
        ("127.0.0.1:3000", "http://127.0.0.1:3000"),
        ("http://127.0.0.1:3000/", "http://127.0.0.1:3000"),
        (
            "  https://backend.example.com  ",
            "https://backend.example.com",
        ),
        ("HTTP://Localhost:8080", "http://localhost:8080"),
        ("http://127.0.0.1:3000/app", "http://127.0.0.1:3000/app"),
        ("[::1]:9000", "http://[::1]:9000"),
    ] {
        let target: ProxyTarget = raw.parse().expect(raw);
        assert_eq!(target.as_str(), want, "{raw}");
    }
}

#[test]
fn rejects_addresses_nginx_cannot_proxy_to() {
    for raw in [
        "",
        "   ",
        "ftp://127.0.0.1:21",
        "http://",
        "127.0.0.1:99999",
        "127.0.0.1:0",
        "http://a b:80",
        "127.0.0.1:abc",
    ] {
        assert!(raw.parse::<ProxyTarget>().is_err(), "{raw:?}");
    }
}

/// 这个值会被面板原样写进 nginx 配置：能结束一条指令的字符一个都不能放过去。
#[test]
fn rejects_characters_that_could_end_an_nginx_directive() {
    for raw in [
        "127.0.0.1:80/;return",
        "127.0.0.1:80/{x}",
        "127.0.0.1:80/\"x",
        "127.0.0.1:80/$host",
        "a.com;b:80",
        "a.com/x#y",
    ] {
        assert!(raw.parse::<ProxyTarget>().is_err(), "{raw:?}");
    }
}
#[test]
fn port_limits_are_exact() {
    for (port, accepted) in [
        ("1", true),
        ("65535", true),
        ("65536", false),
        ("0", false),
        ("", false),
        ("-1", false),
        ("+80", false),
        ("8 0", false),
        ("８０", false),
    ] {
        let raw = format!("a.com:{port}");
        assert_eq!(raw.parse::<ProxyTarget>().is_ok(), accepted, "{raw:?}");
    }
}

/// 比较「在不在允许的清单里」靠的是规整后相等：同一个地址不能有两种规整结果。
#[test]
fn spellings_of_the_same_address_compare_equal_and_others_do_not() {
    let parse = |raw: &str| raw.parse::<ProxyTarget>().expect(raw);
    for same in ["127.0.0.1:080", "HTTP://127.0.0.1:80/", " 127.0.0.1:80 "] {
        assert_eq!(parse(same), parse("127.0.0.1:80"), "{same}");
    }
    for other in [
        "https://127.0.0.1:80",
        "127.0.0.1:81",
        "127.0.0.2:80",
        "127.0.0.1:80/x",
        "127.0.0.1",
    ] {
        assert_ne!(parse(other), parse("127.0.0.1:80"), "{other}");
    }
}

#[test]
fn credentials_and_malformed_hosts_are_refused() {
    for raw in [
        "http://user:pass@127.0.0.1:80",
        "user@127.0.0.1",
        "http:///path",
        "http://:80",
        "[]:80",
        "[::1",
        "[::1]80",
        "[zz]:80",
        "::1",
        "http://http://a.com",
        "javascript://a.com",
        "a.com:80:80",
        "中文.com:80",
        "a.com/中文",
        "a.com/a b",
        "a.com/x\ny",
        "a.com/'x",
        "a.com?x=1",
        "unix:/var/run/docker.sock",
    ] {
        assert!(raw.parse::<ProxyTarget>().is_err(), "{raw:?}");
    }
}
