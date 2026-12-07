//! minio / S3 对象存储后端冒烟测试 —— 需要跑着的 minio 和建好的桶(`just up` 起的 compose 服务里都有)。
//! 门 `s3-conformance` feature(和 `jetstream_smoke` 同一个口径):`just check` / `just test`(不开 feature)
//! 不编译本文件,用 `just test-s3` 跑。
//!
//! 内存后端的行为由 content 库自己的测试覆盖;这里只钉 `S3ObjectStore` 这一层适配:SDK 的 HTTP 栈真能连上、
//! 上传 / 元数据 / 读回 / 删除是对的,presign 出来的 URL 交给一个不认识 AWS 的 HTTP 客户端也真能用
//! (浏览器两步上传、307 跳转下载走的就是这条路)。换 SDK 的 feature / HTTP 栈之后跑它。
#![cfg(feature = "s3-conformance")]

use baserust::infra::s3_object_store::{PresignUrlStyle, S3ObjectStore, S3Settings};
use bytes::Bytes;
use content::{ContentError, ObjectStore, UploadRequest};
use reqwest::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use reqwest::{Client, StatusCode};
use std::env;
use uuid::Uuid;

fn env_or(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

/// 连接参数取和应用同名的环境变量(见 `.env.example`),默认值 = compose 的默认端口、凭据和桶。
fn store() -> S3ObjectStore {
    S3ObjectStore::new(S3Settings {
        endpoint: &env_or("S3_ENDPOINT", "http://localhost:9862"),
        region: &env_or("S3_REGION", "us-east-1"),
        bucket: &env_or("S3_BUCKET", "content"),
        access_key: &env_or("S3_ACCESS_KEY", "minio"),
        secret_key: &env_or("S3_SECRET_KEY", "minio12345"),
        presign_url_style: PresignUrlStyle::Absolute,
    })
}

/// 每次跑用不同的 key:桶是持久的,测试可以反复跑、并行跑。
fn unique_key(label: &str) -> String {
    format!("smoke/{label}-{}", Uuid::new_v4())
}

#[tokio::test]
async fn upload_metadata_download_delete_round_trip() {
    let store = store();
    let key = unique_key("round-trip");
    let body = Bytes::from_static("你好,minio".as_bytes());

    let mut request = UploadRequest::new(key.clone());
    request.mime_type = Some("text/plain".to_owned());
    request.file_name = Some("问候.txt".to_owned());
    store
        .upload(request, body.clone())
        .await
        .expect("上传应成功(需要跑着的 minio 和建好的桶,先 just up)");

    let metadata = store
        .metadata(&key)
        .await
        .expect("刚上传的对象应能取到元数据");
    assert_eq!(metadata.key, key);
    assert_eq!(metadata.size, i64::try_from(body.len()).unwrap());
    assert_eq!(metadata.content_type.as_deref(), Some("text/plain"));
    assert!(metadata.etag.is_some(), "S3 应返回 ETag");
    assert!(metadata.updated_at.is_some(), "S3 应返回 Last-Modified");

    let downloaded = store.download(&key).await.expect("刚上传的对象应能读回");
    assert_eq!(downloaded, body);

    store.delete(&key).await.expect("删除应成功");
    store
        .delete(&key)
        .await
        .expect("删除不存在的 key 也应成功(端口契约:幂等)");
    let gone = store.download(&key).await;
    assert!(
        matches!(gone, Err(ContentError::Storage(_))),
        "删除后再读应是存储错误,实际: {gone:?}"
    );
}

#[tokio::test]
async fn presigned_urls_work_with_a_plain_http_client() {
    let store = store();
    let key = unique_key("presigned");
    let http = Client::new();

    // 直传:presigned PUT。Content-Type 签进了凭证,客户端要带同一个。
    let upload_url = store
        .upload_url(&key, Some("text/plain"))
        .await
        .unwrap()
        .expect("S3 后端应支持直传凭证");
    let put = http
        .put(&upload_url)
        .header(CONTENT_TYPE, "text/plain")
        .body("presigned body")
        .send()
        .await
        .expect("presigned PUT 应能发出");
    assert_eq!(
        put.status(),
        StatusCode::OK,
        "presigned PUT 应被 minio 接受"
    );

    // 下载:presigned GET,attachment + 文件名。
    let download_url = store
        .download_url(&key, Some("report.txt"))
        .await
        .unwrap()
        .expect("S3 后端应支持 presign 下载");
    let download = http.get(&download_url).send().await.unwrap();
    assert_eq!(download.status(), StatusCode::OK);
    let disposition = download.headers()[CONTENT_DISPOSITION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        disposition.starts_with("attachment") && disposition.contains("report.txt"),
        "{disposition}"
    );
    assert_eq!(download.text().await.unwrap(), "presigned body");

    // 预览:presigned GET,inline。
    let preview_url = store
        .preview_url(&key)
        .await
        .unwrap()
        .expect("S3 后端应支持 presign 预览");
    let preview = http.get(&preview_url).send().await.unwrap();
    assert_eq!(preview.status(), StatusCode::OK);
    assert_eq!(
        preview.headers()[CONTENT_DISPOSITION].to_str().unwrap(),
        "inline"
    );

    // 签名被改过的 URL 必须被拒(证明上面的 200 不是桶开了匿名读)。
    let tampered = download_url.replace("X-Amz-Signature=", "X-Amz-Signature=0");
    let rejected = http.get(&tampered).send().await.unwrap();
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

    store.delete(&key).await.expect("清理");
}
