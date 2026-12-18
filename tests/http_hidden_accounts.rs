//! **隐藏账号名单**(系统所有者)的通用能力:idm 进程的内部端点 `GET /internal/hidden-accounts`、分进程 app 进程经
//! `IDM_INTERNAL_URL` 问它(`AppState.hidden_accounts`)、都没有时的空名单。内部端点不进 OpenAPI(不在 covers 里)。
//! 远程适配器的失败即关(超时 / 5xx / 连不上 → 503)与缓存在 `app::adapters::remote_hidden_accounts` 的单测里(本机假服务)。

use crate::http_support;

use std::sync::{Arc, Mutex};

use baserust::app::Mount;
use baserust::app::hidden_accounts::hidden_accounts_for;
use baserust::infra::config::Config;
use baserust::kernel::hidden_accounts::HiddenAccounts;
use http_support::{OWNER, PASSWORD, TestServer, expect, expect_json};
use reqwest::StatusCode;
use serde_json::json;
use uuid::Uuid;

const HIDDEN_ACCOUNTS: &str = "/internal/hidden-accounts";
const FRONT_ME: &str = "/api/v1/frontend/auth/me";

/// 某服务上系统所有者的 id(前台登录后读 /me)。
async fn owner_id(server: &TestServer) -> Uuid {
    let me = expect_json(
        server.login(OWNER, PASSWORD).await.get(FRONT_ME).await,
        StatusCode::OK,
    )
    .await;
    me["id"].as_str().unwrap().parse().unwrap()
}

/// 纯 idm 进程:内部端点免登录回全部隐藏账号的 id(就是系统所有者);单进程 / 纯 app 进程上没有这个端点(404)。
#[tokio::test]
async fn idm_internal_endpoint_lists_the_owner() {
    let idm = TestServer::start_mounted(Mount::Idm, |_| {}).await;
    let owner = owner_id(&idm).await;
    let body = expect_json(idm.anonymous().get(HIDDEN_ACCOUNTS).await, StatusCode::OK).await;
    assert_eq!(body, json!({ "user_ids": [owner.to_string()] }));

    let both = TestServer::start().await;
    expect(
        both.anonymous().get(HIDDEN_ACCOUNTS).await,
        StatusCode::NOT_FOUND,
    )
    .await;
}

/// 分进程:app 进程配了 `IDM_INTERNAL_URL` → `state.hidden_accounts` 经内部端点拿到 idm 里的系统所有者;
/// 单进程直接读 idm;纯 app 进程没配 → 空名单(启动时 WARN)。
#[tokio::test]
async fn app_process_reads_hidden_accounts_by_topology() {
    let idm = TestServer::start_mounted(Mount::Idm, |_| {}).await;
    let owner = owner_id(&idm).await;

    let slot: Arc<Mutex<Option<Arc<dyn HiddenAccounts>>>> = Arc::default();
    let remote_config = Config {
        idm_internal_url: Some(idm.base.clone()),
        ..Config::default()
    };
    {
        let slot = slot.clone();
        TestServer::start_mounted(Mount::App, move |state| {
            *slot.lock().unwrap() = Some(hidden_accounts_for(
                &remote_config,
                Mount::App,
                &state.user_admin,
            ));
        })
        .await;
    }
    let remote = slot.lock().unwrap().take().unwrap();
    assert_eq!(remote.hidden_account_ids().await.unwrap(), vec![owner]);

    // 单进程(组合根默认装配):直接读本进程的 idm
    let both_slot: Arc<Mutex<Option<Arc<dyn HiddenAccounts>>>> = Arc::default();
    let both = {
        let slot = both_slot.clone();
        TestServer::start_with(move |state| {
            *slot.lock().unwrap() = Some(state.hidden_accounts.clone());
        })
        .await
    };
    let local = both_slot.lock().unwrap().take().unwrap();
    assert_eq!(
        local.hidden_account_ids().await.unwrap(),
        vec![owner_id(&both).await]
    );

    // 纯 app 进程又没配 IDM_INTERNAL_URL:空名单
    let empty_slot: Arc<Mutex<Option<Arc<dyn HiddenAccounts>>>> = Arc::default();
    {
        let slot = empty_slot.clone();
        TestServer::start_mounted(Mount::App, move |state| {
            *slot.lock().unwrap() = Some(state.hidden_accounts.clone());
        })
        .await;
    }
    let empty = empty_slot.lock().unwrap().take().unwrap();
    assert!(empty.hidden_account_ids().await.unwrap().is_empty());
}
