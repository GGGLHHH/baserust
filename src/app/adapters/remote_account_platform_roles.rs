//! 账号平台角色的 **远程实现**(分进程拓扑的 app 进程):经 `IDM_INTERNAL_URL` 问 idm 的内部端点
//! (容器网络内可达,nginx 不转发 `/internal`)。
//!
//! **失败即关**:没配地址 / 连不上 / 超时 / 非 2xx / 响应解析不了 → 记 WARN,返回 [`AppError::Unavailable`](503)。不缓存。

use std::time::Duration;

use async_trait::async_trait;
use reqwest::Client;
use uuid::Uuid;

use crate::app::account_platform_roles::{
    ACCOUNT_PLATFORM_ROLES_PATH, AccountPlatformRolesResponse,
};
use crate::kernel::account_platform_roles::AccountPlatformRoles;
use crate::kernel::app_error::AppError;

/// 问 idm 的超时(idm 本地查一次库,正常几毫秒)。
const TIMEOUT: Duration = Duration::from_secs(3);

/// 问 idm 要账号的平台角色。
pub struct RemoteAccountPlatformRoles {
    /// 内部端点前缀;没配 `IDM_INTERNAL_URL` → `None`。
    endpoint: Option<String>,
    client: Client,
}

impl RemoteAccountPlatformRoles {
    /// `idm_base_url` = `IDM_INTERNAL_URL`(如 `http://idm:8080`)。
    #[must_use]
    pub fn new(idm_base_url: Option<&str>) -> Self {
        Self {
            endpoint: idm_base_url.map(|base| {
                format!(
                    "{}{ACCOUNT_PLATFORM_ROLES_PATH}",
                    base.trim_end_matches('/')
                )
            }),
            client: Client::new(),
        }
    }
}

#[async_trait]
impl AccountPlatformRoles for RemoteAccountPlatformRoles {
    async fn platform_role_names(&self, account_id: Uuid) -> Result<Option<Vec<String>>, AppError> {
        let Some(endpoint) = &self.endpoint else {
            tracing::warn!("账号平台角色:没配 IDM_INTERNAL_URL,app 进程查不到,拒绝这次操作");
            return Err(AppError::Unavailable);
        };
        let reply: reqwest::Result<AccountPlatformRolesResponse> = async {
            self.client
                .get(format!("{endpoint}/{account_id}"))
                .timeout(TIMEOUT)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await
        }
        .await;
        match reply {
            Ok(reply) => Ok(reply.account.map(|account| account.role_names)),
            Err(error) => {
                tracing::warn!(%error, "账号平台角色:问 idm 失败,拒绝这次操作");
                Err(AppError::Unavailable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::Router;
    use axum::http::StatusCode;
    use tokio::net::TcpListener;

    /// 本机假 idm:什么都回 `(status, body)`。返回基址。
    async fn fake_idm(status: StatusCode, body: &'static str) -> String {
        let app = Router::new().fallback(move || async move { (status, body) });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{address}/")
    }

    async fn ask(base: Option<&str>) -> Result<Option<Vec<String>>, AppError> {
        RemoteAccountPlatformRoles::new(base)
            .platform_role_names(Uuid::now_v7())
            .await
    }

    #[tokio::test]
    async fn tells_roles_no_roles_and_missing_accounts_apart() {
        for (body, expected) in [
            (
                r#"{"account":{"role_names":["superadmin","legacy"]}}"#,
                Some(vec!["superadmin".to_owned(), "legacy".to_owned()]),
            ),
            (r#"{"account":{"role_names":[]}}"#, Some(vec![])),
            (r#"{"account":null}"#, None),
        ] {
            let base = fake_idm(StatusCode::OK, body).await;
            assert_eq!(ask(Some(&base)).await.unwrap(), expected, "{body}");
        }
    }

    /// 任何问不到的情况都是 `Unavailable`,绝不当成「没有平台角色」。
    #[tokio::test]
    async fn failures_are_unavailable_never_no_roles() {
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let replies = [
            fake_idm(StatusCode::NOT_FOUND, r#"{"account":null}"#).await,
            fake_idm(StatusCode::INTERNAL_SERVER_ERROR, "{}").await,
            fake_idm(StatusCode::OK, r#"{"account":{}}"#).await,
            fake_idm(StatusCode::OK, "<html>").await,
            closed,
        ];
        for base in replies.iter().map(|base| Some(base.as_str())).chain([None]) {
            let result = ask(base).await;
            assert!(
                matches!(result, Err(AppError::Unavailable)),
                "{base:?}: {result:?}"
            );
        }
    }
}
