//! 面板地址。

use baserust_core::features::ops::PanelAddress;

#[test]
fn keeps_only_scheme_host_and_port() {
    for (raw, want, host) in [
        (
            "http://127.0.0.1:27086/demo",
            "http://127.0.0.1:27086",
            "127.0.0.1",
        ),
        (
            "panel.example.com",
            "http://panel.example.com",
            "panel.example.com",
        ),
        (
            " HTTPS://Panel:10086/x?y=1 ",
            "https://panel:10086",
            "panel",
        ),
        ("[::1]:10086", "http://[::1]:10086", "::1"),
    ] {
        let address: PanelAddress = raw.parse().expect(raw);
        assert_eq!(address.as_str(), want);
        assert_eq!(address.host(), host);
    }
}

#[test]
fn knows_the_port_and_whether_it_is_encrypted() {
    for (raw, port, uses_https) in [
        ("https://panel:10086", 10086, true),
        ("https://panel", 443, true),
        ("panel", 80, false),
        ("https://[::1]", 443, true),
        ("[::1]:10086", 10086, false),
    ] {
        let address: PanelAddress = raw.parse().expect(raw);
        assert_eq!(address.port(), port, "{raw}");
        assert_eq!(address.uses_https(), uses_https, "{raw}");
    }
}

#[test]
fn rejects_what_is_not_an_address() {
    for raw in ["", "ftp://x", "http://", "host:0", "a b"] {
        assert!(raw.parse::<PanelAddress>().is_err(), "{raw:?}");
    }
}
