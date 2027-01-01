//! 会话属于哪一边(前台 / 后台)。两边各一套 httponly cookie:同一个浏览器里前台登录 A、后台登录 B,
//! 互不覆盖,一边登出也不碰另一边。
//!
//! 一个请求用哪一边的 cookie,按顺序认:
//! 1. `x-auth-surface: admin | frontend` 请求头:前端 api-client 按所在页面给每个请求带上。后台页面也调
//!    前台 / 公开接口(我的租户、切换组织、刷新、登出……),这些只能靠它分;
//! 2. 路径在 `/api/v1/admin` 下 → 后台;
//! 3. `Referer` 是后台页面(`/admin`、`/admin/…`)→ 后台。`<img>`、EventSource 带不了自定义头,而同源请求的
//!    Referer 带完整路径(页面的 Referrer-Policy 是 `strict-origin-when-cross-origin`);
//! 4. 其余 → 前台。
//!
//! 选哪一边只决定用**请求者自己的**哪一个 cookie,不是安全边界:伪造请求头 / Referer 至多换成自己的另一个会话。
//! 认不出就落前台,不回落到另一边的 cookie —— 回落会让「前台登出了却还是后台那个账号」。
//! `Authorization: Bearer` 兜底不分边(调用方自己给 token)。

use std::convert::Infallible;
use std::str::FromStr;

use axum::extract::{FromRequestParts, OriginalUri};
use axum::http::header::REFERER;
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, Uri};

use crate::infra::monitor::active_users::Audience;

/// 前端声明所在页面属于哪一边的请求头。
pub const SURFACE_HEADER: &str = "x-auth-surface";

/// 后台接口的路径前缀。
const ADMIN_API_PREFIX: &str = "/api/v1/admin";
/// 后台页面的路径前缀(同前端 `src/lib/surface.ts` 的 `isAdminPath`)。
const ADMIN_PAGE_PREFIX: &str = "/admin";

/// 会话属于哪一边;决定读写哪一对 cookie。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthSurface {
    /// 公开站(前台)。
    Frontend,
    /// 后台。
    Admin,
}

impl AuthSurface {
    /// 这一边的 access token cookie 名。
    #[must_use]
    pub fn access_cookie(self) -> &'static str {
        match self {
            Self::Frontend => "access_token",
            Self::Admin => "admin_access_token",
        }
    }

    /// 这一边的 refresh token cookie 名。
    #[must_use]
    pub fn refresh_cookie(self) -> &'static str {
        match self {
            Self::Frontend => "refresh_token",
            Self::Admin => "admin_refresh_token",
        }
    }

    /// 按模块文档的顺序认一个请求属于哪一边。路径取路由嵌套之前的原始路径(`OriginalUri`),没有就用 `uri`。
    #[must_use]
    pub fn from_request(extensions: &Extensions, uri: &Uri, headers: &HeaderMap) -> Self {
        let declared: Option<Self> = headers
            .get(SURFACE_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        if let Some(surface) = declared {
            return surface;
        }
        let path = extensions
            .get::<OriginalUri>()
            .map_or(uri, |original| &original.0)
            .path();
        let from_admin_page = headers
            .get(REFERER)
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_admin_page);
        if is_under(path, ADMIN_API_PREFIX) || from_admin_page {
            Self::Admin
        } else {
            Self::Frontend
        }
    }
}

/// `x-auth-surface` 的取值不认识。
#[derive(Debug)]
pub struct UnknownAuthSurface;

impl From<AuthSurface> for Audience {
    fn from(surface: AuthSurface) -> Self {
        match surface {
            AuthSurface::Frontend => Audience::Frontend,
            AuthSurface::Admin => Audience::Admin,
        }
    }
}

impl FromStr for AuthSurface {
    type Err = UnknownAuthSurface;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "frontend" => Ok(Self::Frontend),
            "admin" => Ok(Self::Admin),
            _ => Err(UnknownAuthSurface),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for AuthSurface {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::from_request(
            &parts.extensions,
            &parts.uri,
            &parts.headers,
        ))
    }
}

/// `path` 是 `prefix` 本身或在它下面(`/admin`、`/admin/x` 是,`/administrators` 不是)。
fn is_under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Referer 是不是后台页面。解析不了的(相对地址、乱码)当不是。
fn is_admin_page(referer: &str) -> bool {
    let parsed: Result<Uri, _> = referer.parse();
    parsed.is_ok_and(|page| page.scheme().is_some() && is_under(page.path(), ADMIN_PAGE_PREFIX))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn surface_of(path: &str, headers: &[(&'static str, &'static str)]) -> AuthSurface {
        let mut header_map = HeaderMap::new();
        for (name, value) in headers {
            header_map.insert(*name, HeaderValue::from_static(value));
        }
        let uri: Uri = path.parse().unwrap();
        AuthSurface::from_request(&Extensions::new(), &uri, &header_map)
    }

    #[test]
    fn declared_header_wins() {
        assert_eq!(
            surface_of("/api/v1/frontend/auth/me", &[(SURFACE_HEADER, "admin")]),
            AuthSurface::Admin
        );
        assert_eq!(
            surface_of("/api/v1/admin/auth/me", &[(SURFACE_HEADER, "frontend")]),
            AuthSurface::Frontend
        );
    }

    #[test]
    fn admin_api_path_is_admin() {
        assert_eq!(surface_of("/api/v1/admin/auth/me", &[]), AuthSurface::Admin);
        assert_eq!(surface_of("/api/v1/admin", &[]), AuthSurface::Admin);
        assert_eq!(surface_of("/api/v1/administer", &[]), AuthSurface::Frontend);
        assert_eq!(
            surface_of("/api/v1/frontend/auth/me", &[]),
            AuthSurface::Frontend
        );
    }

    #[test]
    fn referer_from_admin_page_is_admin() {
        let path = "/api/v1/frontend/contents/c1/preview";
        for referer in [
            "https://example.test/admin",
            "https://example.test/admin/users?page=2",
        ] {
            assert_eq!(
                surface_of(path, &[("referer", referer)]),
                AuthSurface::Admin,
                "{referer}"
            );
        }
        for referer in [
            "https://example.test/",
            "https://example.test/administrators",
            "https://example.test/home?from=/admin",
            "/admin/users",
            "not a url",
        ] {
            assert_eq!(
                surface_of(path, &[("referer", referer)]),
                AuthSurface::Frontend,
                "{referer}"
            );
        }
    }

    #[test]
    fn unknown_header_value_falls_through() {
        assert_eq!(
            surface_of("/api/v1/admin/auth/me", &[(SURFACE_HEADER, "root")]),
            AuthSurface::Admin
        );
        assert_eq!(
            surface_of("/api/v1/frontend/auth/me", &[(SURFACE_HEADER, "root")]),
            AuthSurface::Frontend
        );
    }

    #[test]
    fn original_uri_beats_nested_uri() {
        let mut extensions = Extensions::new();
        extensions.insert(OriginalUri("/api/v1/admin/auth/me".parse().unwrap()));
        let nested: Uri = "/auth/me".parse().unwrap();
        assert_eq!(
            AuthSurface::from_request(&extensions, &nested, &HeaderMap::new()),
            AuthSurface::Admin
        );
    }

    #[test]
    fn cookie_names_differ_per_surface() {
        assert_eq!(AuthSurface::Frontend.access_cookie(), "access_token");
        assert_eq!(AuthSurface::Frontend.refresh_cookie(), "refresh_token");
        assert_eq!(AuthSurface::Admin.access_cookie(), "admin_access_token");
        assert_eq!(AuthSurface::Admin.refresh_cookie(), "admin_refresh_token");
    }
}
