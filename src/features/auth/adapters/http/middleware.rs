//! 鉴权中间件:**best-effort** 解析 token,验过就把 `idm::AuthUser` 塞进 `request.extensions`。
//!
//! best-effort = 无 / 非法 token **不报错、不塞、放行** —— 由下游决定:
//! - `CurrentUser` 提取器(受保护端点)读不到 → 401;
//! - `AuditContext` 读不到 → 降级 `Anonymous`(created_by 写 NULL)。
//!
//! token 校验是这里**唯一**的真相源(`AppTokenVerifier::verify_with_scope`),提取器只读 extension。
//! 具体 over `AppState`(直接持 `AuthService`)—— 不再需要 idm 旧版的 `HasAuth` 泛型机关。

use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::middleware::Next;
use axum::response::Response;
use axum_extra::extract::cookie::Cookie;
use time::OffsetDateTime;

use super::auth_surface::AuthSurface;
use crate::app::app_state::AppState;
use crate::infra::authorization::TokenScope;
use crate::infra::monitor::active_users::Audience;

/// 鉴权:**httponly cookie 优先,`Authorization: Bearer` 兜底**。cookie 读请求所属那一边的
/// (前台 / 后台各一对,见 [`AuthSurface`]),不回落到另一边的。
pub async fn authenticate(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let surface = AuthSurface::from_request(request.extensions(), request.uri(), request.headers());
    let audience = Audience::from(surface);
    request.extensions_mut().insert(audience);
    let cookie = cookie_named(request.headers(), surface.access_cookie());
    let token = cookie
        .as_ref()
        .map(Cookie::value)
        .or_else(|| bearer_token(&request));
    // 一次校验同时出身份 + scope + 当前租户(热路径;语义 == idm::authenticate_token + scope_of)。
    // user_id / tenant_id 进 tracing 根 span:鉴权层在 TraceLayer 之外(先跑),`make_http_span`
    // 建 span 时从这里塞的 `AuthUser` 读出来(见 app::router)。
    let verified = token.and_then(|token| state.token_verifier.verify_with_scope(token).ok());
    if let Some(verified) = verified {
        state.monitoring.active_users().record(
            audience,
            verified.user.id,
            OffsetDateTime::now_utc(),
        );
        request.extensions_mut().insert(verified.user);
        request.extensions_mut().insert(TokenScope(verified.scope));
        if let Some(tenant) = verified.tenant {
            request.extensions_mut().insert(tenant);
        }
    }
    next.run(request).await
}

/// 请求里名为 `name` 的 cookie。和 `CookieJar::from_headers(headers).get(name)` 取到的是同一个(同名的取最后一个,
/// 解析不了的跳过),但不去解析别的 cookie:每个请求都要走这里,而浏览器会把前台、后台两对令牌一起带上。
fn cookie_named<'headers>(headers: &'headers HeaderMap, name: &str) -> Option<Cookie<'headers>> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter(|pair| {
            // 名字也可能是百分号编码过的,那种要解析了才知道。
            pair.split_once('=')
                .is_some_and(|(raw_name, _)| raw_name.trim() == name || raw_name.contains('%'))
        })
        .filter_map(|pair| Cookie::parse_encoded(pair).ok())
        .rfind(|cookie| cookie.name() == name)
}

/// 从 `Authorization: Bearer <jwt>` 取出 token。无 header / 非 Bearer → `None`。
fn bearer_token(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use axum_extra::extract::CookieJar;

    use super::*;

    /// 只解析要用的 cookie,结果和解析整个 cookie 头一样:名字相近的、重复的、分成几个头的、编码过的、坏的。
    #[test]
    fn finds_the_same_cookie_as_the_full_jar() {
        let cases: &[&[&[u8]]] = &[
            &[],
            &[b""],
            &[b"access_token=a"],
            &[b"access_token=a; refresh_token=b"],
            &[b"refresh_token=b; access_token=a"],
            &[b"admin_access_token=x; access_token=a"],
            &[b"admin_access_token=x"],
            &[b"xaccess_token=x; access_tokens=y; ACCESS_TOKEN=z"],
            &[b"access_token=first; access_token=second"],
            &[b"access_token=first", b"access_token=second"],
            &[b"other=1", b"access_token=a"],
            &[b"access_token=first; access_token=%FF"],
            &[b"access_token=%FF"],
            &[b"access_token=a%20b"],
            &[b"access%5Ftoken=encoded-name"],
            &[b"access_token=plain; access%5Ftoken=encoded-name"],
            &[b"  access_token  =  spaced  "],
            &[b"\taccess_token=tab"],
            &[b"access_token="],
            &[b"access_token"],
            &[b"access_token;access_token=a"],
            &[b"=access_token"],
            &[b"access_token=a=b=c"],
            &[b"access_token=\"quoted\""],
            &[b";;; access_token=a ;;"],
            &[b"note=\xe4\xb8\xad; access_token=a"],
            &[b"%=1; access_token=a"],
            &[b"__Host-access_token=x; %5F%5FHost-access_token=y"],
        ];
        for case in cases {
            let mut headers = HeaderMap::new();
            for value in *case {
                headers.append(COOKIE, HeaderValue::from_bytes(value).unwrap());
            }
            let jar = CookieJar::from_headers(&headers);
            for name in ["access_token", "admin_access_token"] {
                assert_eq!(
                    cookie_named(&headers, name).as_ref().map(Cookie::value),
                    jar.get(name).map(Cookie::value),
                    "{name}: {headers:?}"
                );
            }
        }
    }
}
