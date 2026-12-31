//! 页面打开时间:浏览器每打开一次页面,把「主要内容出来用了多久」(LCP)报一次,经 `POST /api/v1/public/page-timings`
//! 存进 ops 库,后台「系统监控 → 应用」按页面看。
//!
//! 免登录(登录页也要算),所以限流、限长,而且**页面名只收路由模板**([`PageNames`]):谁都能往这里报,按原文存的话,
//! 随便编的名字会把表撑爆。超出的静默丢弃,照样回 204。不存 IP、账号:只有「哪个页面、多快」。

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{LazyLock, Mutex};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use serde::Deserialize;
use time::{Date, OffsetDateTime};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::app::app_state::AppState;
use crate::app::report_limiter::ReportLimiter;
use crate::infra::client_context::ClientContext;
use crate::infra::http::error::{ApiError, ErrorBody};
use crate::infra::http::extract::Json;
use crate::infra::monitor::histogram::Histogram;
use crate::infra::monitor::store::PageActivity;
use crate::infra::monitor::{lock_or_reset, logs};
use crate::kernel::app_error::AppError;

const MAX_BODY_BYTES: usize = 1024;
/// 每个 IP 每分钟收几次。整个办公室可能共用一个出口 IP,放宽些。
const PER_IP_PER_MINUTE: u32 = 120;
const GLOBAL_PER_MINUTE: u32 = 1200;
/// 一天里最多认多少个不同的页面。底座加派生项目的页面也就几十个。
const PAGES_PER_DAY: usize = 200;
const MAX_PAGE_LENGTH: usize = 120;
/// 认不下的都记在这个名字下面。
const OTHER_PAGES: &str = "other";
/// 比这还久的多半是电脑睡着了(毫秒),不是页面慢。
const LONGEST_LOAD_MS: f64 = 120_000.0;

/// 打开了一次页面。
#[derive(Debug, Deserialize, ToSchema)]
pub struct PageTiming {
    /// 路由模板(如 `/admin/users/$userId`),不是实际地址。
    pub page: String,
    /// 从开始打开到主要内容出来(LCP),毫秒。
    pub load_ms: f64,
}

/// public 组。只在挂了 app 的进程上(App / Both)。
pub fn public_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(report_page_timing))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
}

/// 上报一次页面打开用了多久(免登录)。超出限流的静默丢弃,同样回 204。
#[utoipa::path(
    post,
    path = "/page-timings",
    tag = "monitoring",
    request_body = PageTiming,
    responses(
        (status = 204, description = "已收下(超出限流的静默丢弃)"),
        (status = 400, description = "JSON 格式不对,或请求体太大", body = ErrorBody),
        (status = 422, description = "时间不是 0 ~ 120000 毫秒", body = ErrorBody)
    )
)]
pub async fn report_page_timing(
    State(state): State<AppState>,
    client: ClientContext,
    Json(timing): Json<PageTiming>,
) -> Result<StatusCode, ApiError> {
    static LIMITER: LazyLock<ReportLimiter> =
        LazyLock::new(|| ReportLimiter::new(PER_IP_PER_MINUTE, GLOBAL_PER_MINUTE));
    if !(0.0..=LONGEST_LOAD_MS).contains(&timing.load_ms) {
        return Err(AppError::Validation("load_ms 需在 0 ~ 120000 之间".to_owned()).into());
    }
    let ip = client.ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if LIMITER.admit(ip, 1).admitted == 0 {
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut load = Histogram::default();
    load.record(timing.load_ms);
    record(
        &state,
        PageActivity {
            page: page_name(&timing.page),
            load,
            errors: 0,
        },
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// 某个页面报了 `count` 条前端错误(前端错误上报接口调)。
pub async fn record_errors(state: &AppState, route: &str, count: u64) {
    record(
        state,
        PageActivity {
            page: page_name(route),
            load: Histogram::default(),
            errors: count,
        },
    )
    .await;
}

async fn record(state: &AppState, activity: PageActivity) {
    let now = OffsetDateTime::now_utc();
    if let Err(error) = state
        .monitoring
        .store()
        .record_pages(now, &[activity])
        .await
    {
        tracing::warn!(target: logs::STORE_TARGET, %error, "监控:写页面访问失败");
    }
}

fn page_name(reported: &str) -> String {
    static NAMES: LazyLock<Mutex<PageNames>> = LazyLock::new(Mutex::default);
    lock_or_reset(&NAMES, PageNames::default)
        .accept(reported, OffsetDateTime::now_utc().date())
        .to_owned()
}

/// 今天见过的页面。样子不像路由模板的、超过 [`PAGES_PER_DAY`] 个之后新来的,都算 [`OTHER_PAGES`]。
///
/// 每天清空:被人塞满了假名字,第二天真的页面又能进来。
#[derive(Default)]
struct PageNames {
    day: Option<Date>,
    known: BTreeSet<String>,
}

impl PageNames {
    fn accept<'name>(&mut self, reported: &'name str, today: Date) -> &'name str {
        if self.day != Some(today) {
            self.day = Some(today);
            self.known.clear();
        }
        let is_template = reported.len() <= MAX_PAGE_LENGTH
            && reported.starts_with('/')
            && reported
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.$".contains(&byte));
        if !is_template {
            return OTHER_PAGES;
        }
        if !self.known.contains(reported) {
            if self.known.len() >= PAGES_PER_DAY {
                return OTHER_PAGES;
            }
            self.known.insert(reported.to_owned());
        }
        reported
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    #[test]
    fn only_route_templates_are_kept() {
        let today = OffsetDateTime::UNIX_EPOCH.date();
        let mut names = PageNames::default();
        assert_eq!(
            names.accept("/admin/users/$userId", today),
            "/admin/users/$userId"
        );
        assert_eq!(names.accept("/", today), "/");
        let long = format!("/{}", "a".repeat(MAX_PAGE_LENGTH));
        for bad in [
            "",
            "admin",
            "/a b",
            "/a?token=x",
            "/<script>",
            "/用户",
            &long,
        ] {
            assert_eq!(names.accept(bad, today), OTHER_PAGES, "{bad}");
        }
    }

    #[test]
    fn made_up_pages_cannot_fill_the_table() {
        let today = OffsetDateTime::UNIX_EPOCH.date();
        let mut names = PageNames::default();
        names.accept("/real", today);
        for nth in 0..PAGES_PER_DAY {
            names.accept(&format!("/fake/{nth}"), today);
        }
        assert_eq!(names.accept("/one-more", today), OTHER_PAGES);
        assert_eq!(names.accept("/real", today), "/real", "先来的照常记");
        let tomorrow = today + Duration::DAY;
        assert_eq!(names.accept("/one-more", tomorrow), "/one-more");
    }
}
