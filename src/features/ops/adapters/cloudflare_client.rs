use std::error::Error;
use std::ops::RangeInclusive;
use std::time::Duration;

use crate::features::ops::{CdnError, Cloudflare, CloudflareToken, DomainName, ProbeError};
use async_trait::async_trait;
use reqwest::{Client, StatusCode, redirect};
use serde::Deserialize;

const DEFAULT_API: &str = "https://api.cloudflare.com/client/v4";
const API_TIMEOUT: Duration = Duration::from_secs(15);
const EDGE_TIMEOUT: Duration = Duration::from_secs(10);
/// Cloudflare 自己的错误页(源站连不上、证书不对……)用的状态码。
const EDGE_ERRORS: RangeInclusive<u16> = 520..=530;

/// Cloudflare 的接口,外加「像访客一样经它访问一次」。
#[derive(Debug, Clone)]
pub struct CloudflareClient {
    api: Client,
    edge: Client,
    api_base: String,
}

#[derive(Deserialize)]
struct ApiReply<T> {
    #[serde(default)]
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<ApiMessage>,
}

#[derive(Deserialize)]
struct ApiMessage {
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct TokenStatus {
    #[serde(default)]
    status: String,
}

#[derive(Deserialize)]
struct IpRanges {
    #[serde(default)]
    ipv4_cidrs: Vec<String>,
    #[serde(default)]
    ipv6_cidrs: Vec<String>,
}

impl CloudflareClient {
    /// `api_base` 形如 `https://api.cloudflare.com/client/v4`(测试时指向本地的假接口)。
    pub fn try_new(api_base: &str) -> Result<Self, CdnError> {
        let api = Client::builder()
            .timeout(API_TIMEOUT)
            .build()
            .map_err(|error| CdnError(root_cause(&error)))?;
        // 像浏览器那样访问:系统信任的证书、公共 DNS;不跟随跳转,第一跳就要看到 Cloudflare。
        let edge = Client::builder()
            .timeout(EDGE_TIMEOUT)
            .redirect(redirect::Policy::none())
            .build()
            .map_err(|error| CdnError(root_cause(&error)))?;
        Ok(Self {
            api,
            edge,
            api_base: api_base.trim_end_matches('/').to_owned(),
        })
    }

    /// 连 Cloudflare 的正式接口。
    pub fn try_default() -> Result<Self, CdnError> {
        Self::try_new(DEFAULT_API)
    }

    async fn get<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        token: Option<&CloudflareToken>,
    ) -> Result<T, CdnError> {
        let mut request = self.api.get(format!("{}{path}", self.api_base));
        if let Some(token) = token {
            request = request.bearer_auth(token.expose());
        }
        let response = request.send().await.map_err(|error| {
            CdnError(format!("连不上 Cloudflare 的接口({})", root_cause(&error)))
        })?;
        let status = response.status();
        // 认不出来的内容不放进错误里:可能是任意一个网页。
        let reply: ApiReply<T> = response.json().await.map_err(|_error| {
            CdnError(format!(
                "Cloudflare 的接口返回了认不出的内容(HTTP {status})"
            ))
        })?;
        let reason = || {
            reply
                .errors
                .iter()
                .map(|error| error.message.as_str())
                .find(|message| !message.is_empty())
                .map_or_else(|| format!("HTTP {status}"), str::to_owned)
        };
        if !reply.success || status != StatusCode::OK {
            return Err(CdnError(reason()));
        }
        reply.result.ok_or_else(|| CdnError(reason()))
    }
}

#[async_trait]
impl Cloudflare for CloudflareClient {
    async fn verify_token(&self, token: &CloudflareToken) -> Result<(), CdnError> {
        let status: TokenStatus = self.get("/user/tokens/verify", Some(token)).await?;
        if status.status == "active" {
            Ok(())
        } else {
            Err(CdnError(format!("Token 的状态是 {}", status.status)))
        }
    }

    async fn ip_ranges(&self) -> Result<Vec<String>, CdnError> {
        let ranges: IpRanges = self.get("/ips", None).await?;
        let all: Vec<String> = ranges
            .ipv4_cidrs
            .into_iter()
            .chain(ranges.ipv6_cidrs)
            .collect();
        if all.is_empty() {
            return Err(CdnError("Cloudflare 没有返回节点的 IP 段".to_owned()));
        }
        Ok(all)
    }

    async fn check_edge(&self, domain: &DomainName) -> Result<(), ProbeError> {
        let response = self
            .edge
            .get(format!("https://{domain}/"))
            .send()
            .await
            .map_err(|error| ProbeError(format!("访问不到({})", root_cause(&error))))?;
        let has_cf_ray = response.headers().contains_key("cf-ray");
        judge_edge(response.status().as_u16(), has_cf_ray).map_err(ProbeError)
    }
}

/// 经 CDN 访问的结果算不算通过:得是 Cloudflare 回的,而且不是它的错误页。
pub(crate) fn judge_edge(status: u16, has_cf_ray: bool) -> Result<(), String> {
    if !has_cf_ray {
        return Err("响应不是 Cloudflare 回的(没有 cf-ray 头)".to_owned());
    }
    if EDGE_ERRORS.contains(&status) {
        return Err(match status {
            525 => "Cloudflare 返回 525:和源站的 TLS 握手失败".to_owned(),
            526 => "Cloudflare 返回 526:源站证书没通过 Cloudflare 的校验".to_owned(),
            _ => format!("Cloudflare 返回 {status}:连不上源站"),
        });
    }
    Ok(())
}

/// reqwest 的错误只说「发送失败」,真正的原因在最里层。
fn root_cause(error: &dyn Error) -> String {
    let mut cause = error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    cause.to_string()
}

#[cfg(test)]
mod tests {
    use super::judge_edge;

    #[test]
    fn only_a_cloudflare_reply_that_is_not_its_error_page_passes() {
        for status in [200, 301, 403, 404, 500, 503] {
            assert_eq!(judge_edge(status, true), Ok(()), "{status}");
        }
        for status in [520, 521, 522, 523, 524, 525, 526, 527, 530] {
            let error = judge_edge(status, true).expect_err("edge error");
            assert!(error.contains(&status.to_string()), "{error}");
        }
        assert!(judge_edge(200, false).is_err(), "not through cloudflare");
    }
}
