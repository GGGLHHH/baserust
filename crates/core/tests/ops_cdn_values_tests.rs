//! 走 CDN 时用到的几样值:Token 不外露,真实 IP 的设置照 Cloudflare 的约定。

use baserust_core::features::ops::{CLOUDFLARE_DNS_ACCOUNT, CloudflareToken, RealIp};

#[test]
fn a_cloudflare_token_never_shows_up_in_debug_output() {
    let token = CloudflareToken::new("cf-secret-token".to_owned());
    let printed = format!("{token:?}");
    assert!(!printed.contains("cf-secret-token"), "{printed}");
    assert_eq!(token.expose(), "cf-secret-token");
}

#[test]
fn cloudflare_real_ip_trusts_the_given_ranges_and_reads_the_cloudflare_header() {
    let real_ip = RealIp::cloudflare(vec![
        "173.245.48.0/20".to_owned(),
        "2400:cb00::/32".to_owned(),
    ]);
    assert_eq!(real_ip.header, "CF-Connecting-IP");
    assert_eq!(
        real_ip.trusted_sources,
        ["173.245.48.0/20", "2400:cb00::/32"]
    );
}

#[test]
fn the_panel_dns_account_has_a_fixed_name() {
    assert_eq!(CLOUDFLARE_DNS_ACCOUNT, "batch-sites-cloudflare");
}
