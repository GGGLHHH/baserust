//! ops 仓储契约(1Panel 面板设置 + 建站批次):同一套断言,内存版与 PG 版各跑一遍(照搬 rust-tw 的契约)。
//!
//! 两张表都是「全局只有一份」的:设置只有一行,同时在跑的批次只有一批。所以 PG 那组不碰开发库:
//! `#[sqlx::test]` 建一个临时库,在里面建 `ops` schema、跑 `migrations/ops`,仓储连 `search_path=ops`。
//! PG 入口只在 `--features pg-conformance`(`just test-pg`)。

use std::sync::Arc;
use std::time::Duration as StdDuration;

use baserust::features::ops::{
    Actor, BatchOwnership, BatchStatus, BatchStep, Cdn, CdnOutcome, CertificateOutcome,
    DomainOutcome, DomainStatus, ExistingCertificate, HttpsOutcome,
    InMemoryPanelSettingsRepository, InMemorySiteBatchRepository, OpsError, PanelSettings,
    PanelSettingsRepository, SiteBatch, SiteBatchRepository, SiteOutcome, SystemClock,
};
use baserust::kernel::pagination::{OffsetPosition, Page, PageInfo};
use futures_util::future;
use time::{Duration, OffsetDateTime};
use tokio::time as tokio_time;
use uuid::Uuid;

#[tokio::test]
async fn in_memory_repositories_satisfy_the_contract() {
    panel_settings_contract(&InMemoryPanelSettingsRepository::default()).await;
    site_batch_contract(&InMemorySiteBatchRepository::new(Arc::new(SystemClock))).await;
}

#[cfg(feature = "pg-conformance")]
mod pg {
    use baserust::features::ops::{PgPanelSettingsRepo, PgSiteBatchRepo};
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    use super::{panel_settings_contract, site_batch_contract};

    #[sqlx::test(migrations = false)]
    async fn pg_repositories_satisfy_the_contract(pool: PgPool) {
        sqlx::query("create schema ops")
            .execute(&pool)
            .await
            .expect("create schema ops");
        let options = pool
            .connect_options()
            .as_ref()
            .clone()
            .options([("search_path", "ops")]);
        let ops_pool = PgPoolOptions::new()
            .max_connections(16)
            .connect_with(options)
            .await
            .expect("connect with search_path=ops");
        sqlx::migrate!("migrations/ops")
            .run(&ops_pool)
            .await
            .expect("run migrations/ops");
        panel_settings_contract(&PgPanelSettingsRepo::new(ops_pool.clone())).await;
        site_batch_contract(&PgSiteBatchRepo::new(ops_pool.clone())).await;
        ops_pool.close().await;
    }
}

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("epoch") + Duration::seconds(seconds)
}

fn actor() -> Actor {
    Actor {
        user_id: Uuid::from_u128(2),
        account: "owner".to_owned(),
    }
}

async fn panel_settings_contract(repository: &dyn PanelSettingsRepository) {
    assert_eq!(repository.load().await, Ok(None));

    let first = PanelSettings {
        address: "127.0.0.1:27086".parse().expect("address"),
        trusted_certificate: Some("0a".repeat(32).parse().expect("fingerprint")),
        encrypted_api_key: Some(vec![0, 1, 255]),
        encrypted_cloudflare_token: Some(vec![9, 0, 8]),
        https_check_host: "127.0.0.1".to_owned(),
        acme_account_email: String::new(),
        allowed_proxies: vec![
            "127.0.0.1:8868".parse().expect("proxy"),
            "127.0.0.1:8878".parse().expect("proxy"),
        ],
        updated_by: actor(),
        updated_at: at(0),
    };
    repository.save(&first).await.expect("save");
    assert_eq!(repository.load().await, Ok(Some(first.clone())));

    // 整份覆盖，不是合并。
    let second = PanelSettings {
        encrypted_api_key: None,
        encrypted_cloudflare_token: None,
        allowed_proxies: Vec::new(),
        address: "127.0.0.2:27087".parse().expect("address"),
        trusted_certificate: None,
        https_check_host: "127.0.0.2".to_owned(),
        acme_account_email: "lab@x.com".to_owned(),
        updated_by: Actor {
            user_id: Uuid::from_u128(3),
            account: "someone-else".to_owned(),
        },
        updated_at: at(1),
    };
    // 比微秒更细的部分两边都存不下。
    let too_precise = PanelSettings {
        updated_at: second.updated_at + Duration::nanoseconds(999),
        ..second.clone()
    };
    repository.save(&too_precise).await.expect("save again");
    assert_eq!(repository.load().await, Ok(Some(second)));
}

fn batch(created_at: OffsetDateTime, domains: &[&str]) -> SiteBatch {
    SiteBatch {
        id: Uuid::new_v4(),
        submitted_by: actor(),
        proxy: "127.0.0.1:8868".parse().expect("proxy"),
        existing_certificate: ExistingCertificate::Reuse,
        cdn: Cdn::None,
        status: BatchStatus::Running,
        created_at,
        finished_at: None,
        outcomes: domains
            .iter()
            .map(|domain| DomainOutcome::waiting(domain.parse().expect("domain")))
            .collect(),
    }
}

async fn site_batch_contract(repository: &dyn SiteBatchRepository) {
    only_one_of_many_simultaneous_batches_is_accepted(repository).await;
    assert_eq!(repository.find(Uuid::new_v4()).await, Ok(None));

    // 往返，域名保持提交时的顺序;走不走 CDN 也存得住。
    let first = SiteBatch {
        cdn: Cdn::Cloudflare,
        ..batch(at(0), &["z.com", "a.com", "m.com"])
    };
    let too_precise = SiteBatch {
        created_at: first.created_at + Duration::nanoseconds(999),
        ..first.clone()
    };
    repository.create(&too_precise).await.expect("create");
    assert_eq!(repository.find(first.id).await, Ok(Some(first.clone())));

    // 同时只有一批；被拒的那批什么都没留下。
    let rejected = batch(at(1), &["b.com"]);
    assert_eq!(
        repository.create(&rejected).await,
        Err(OpsError::BatchRunning)
    );
    assert_eq!(repository.find(rejected.id).await, Ok(None));

    // 逐个域名更新，只动那一个。
    let mut done = first.outcomes[1].clone();
    done.status = DomainStatus::Succeeded;
    done.certificate = Some(CertificateOutcome::Issued);
    done.site = Some(SiteOutcome::Split);
    done.https = Some(HttpsOutcome::Active);
    done.cdn = Some(CdnOutcome::Unverified);
    "说明".clone_into(&mut done.note);
    assert_eq!(
        repository.record_outcome(first.id, &done).await,
        Ok(BatchOwnership::Held)
    );
    let stored = repository
        .find(first.id)
        .await
        .expect("find")
        .expect("batch");
    assert_eq!(stored.outcomes[1], done);
    assert_eq!(stored.outcomes[0], first.outcomes[0]);

    // 心跳决定算不算没人管。时间是存储那一侧的，测试里只能真等一下。
    tokio_time::sleep(StdDuration::from_millis(300)).await;
    let idle = Duration::milliseconds(200);
    let stalled = repository.find_stalled(idle).await.expect("stalled");
    assert_eq!(stalled.len(), 1);
    assert_eq!(stalled[0].outcomes.len(), 3);
    assert_eq!(
        repository.heartbeat(first.id).await,
        Ok(BatchOwnership::Held)
    );
    assert_eq!(repository.find_stalled(idle).await, Ok(Vec::new()));

    // 结束之后腾出位置，迟到的写入不生效。
    let mut failed = first.outcomes[0].clone();
    failed.status = DomainStatus::Failed;
    failed.step = Some(BatchStep::Certificate);
    failed.certificate = Some(CertificateOutcome::Failed);
    repository
        .finish(
            first.id,
            BatchStatus::Interrupted,
            at(200),
            &[failed.clone(), done],
        )
        .await
        .expect("finish");
    let finished = repository
        .find(first.id)
        .await
        .expect("find")
        .expect("batch");
    assert_eq!(finished.status, BatchStatus::Interrupted);
    assert_eq!(finished.finished_at, Some(at(200)));
    assert_eq!(finished.outcomes[0], failed);
    assert_eq!(
        repository
            .record_outcome(first.id, &first.outcomes[0])
            .await,
        Ok(BatchOwnership::Lost)
    );
    assert_eq!(
        repository.heartbeat(first.id).await,
        Ok(BatchOwnership::Lost)
    );
    repository
        .finish(first.id, BatchStatus::Completed, at(300), &[])
        .await
        .expect("late finish");
    assert_eq!(repository.find(first.id).await, Ok(Some(finished)));
    assert_eq!(
        repository.find_stalled(Duration::ZERO).await,
        Ok(Vec::new())
    );

    list_contract(repository, &first).await;
}

/// 很多人同一刻提交：只有一个写得进去，其余的什么都没留下。
async fn only_one_of_many_simultaneous_batches_is_accepted(repository: &dyn SiteBatchRepository) {
    let batches: Vec<SiteBatch> = (0..16)
        .map(|index| batch(at(-100 - index), &["a.com"]))
        .collect();
    let results =
        future::join_all(batches.iter().map(|candidate| repository.create(candidate))).await;
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    let mut stored = 0;
    for (candidate, result) in batches.iter().zip(&results) {
        let found = repository.find(candidate.id).await.expect("find");
        assert_eq!(found.is_some(), result.is_ok());
        if result.is_ok() {
            stored += 1;
            every_kind_of_outcome_survives(repository, candidate).await;
            repository
                .finish(candidate.id, BatchStatus::Completed, at(0), &[])
                .await
                .expect("finish");
        } else {
            assert_eq!(result, &Err(OpsError::BatchRunning));
        }
    }
    assert_eq!(stored, 1);
}

async fn every_kind_of_outcome_survives(repository: &dyn SiteBatchRepository, batch: &SiteBatch) {
    let steps = [
        Some(BatchStep::Certificate),
        Some(BatchStep::Site),
        Some(BatchStep::Https),
        None,
    ];
    let certificates = [
        CertificateOutcome::Issued,
        CertificateOutcome::Replaced,
        CertificateOutcome::Reused,
        CertificateOutcome::Failed,
    ];
    let sites = [
        SiteOutcome::Created,
        SiteOutcome::Replaced,
        SiteOutcome::Split,
        SiteOutcome::Failed,
    ];
    let statuses = [
        DomainStatus::Waiting,
        DomainStatus::Running,
        DomainStatus::Succeeded,
        DomainStatus::Failed,
    ];
    for index in 0..4 {
        let outcome = DomainOutcome {
            status: statuses[index],
            step: steps[index],
            certificate: Some(certificates[index]),
            site: Some(sites[index]),
            https: [
                Some(HttpsOutcome::Active),
                Some(HttpsOutcome::Failed),
                None,
                None,
            ][index],
            cdn: [
                Some(CdnOutcome::Active),
                Some(CdnOutcome::Unverified),
                None,
                None,
            ][index],
            // 说明里什么都可能有：面板的原文、引号、换行、表情。
            note: format!("{index} '; DROP TABLE x; -- \"\n\t😀 %s $1"),
            ..batch.outcomes[0].clone()
        };
        assert_eq!(
            repository.record_outcome(batch.id, &outcome).await,
            Ok(BatchOwnership::Held)
        );
        let stored = repository
            .find(batch.id)
            .await
            .expect("find")
            .expect("batch");
        assert_eq!(stored.outcomes[0], outcome);
    }
    // 数据库的文本列存不了 NUL：去掉它，别让面板的一句怪话毁掉整批结果。
    let outcome = DomainOutcome {
        note: "前\0后".to_owned(),
        ..batch.outcomes[0].clone()
    };
    assert_eq!(
        repository.record_outcome(batch.id, &outcome).await,
        Ok(BatchOwnership::Held)
    );
    let stored = repository
        .find(batch.id)
        .await
        .expect("find")
        .expect("batch");
    assert_eq!(stored.outcomes[0].note, "前后");
}

fn total<T>(page: &Page<T>) -> Option<u64> {
    match page.page_info {
        PageInfo::Offset { total, .. } => total,
        PageInfo::Cursor { .. } => None,
    }
}

/// 列表：新的在前，带计数。`first` 是已经结束的那一批，三个域名里一个成功一个失败。
async fn list_contract(repository: &dyn SiteBatchRepository, first: &SiteBatch) {
    let second = batch(at(2), &["b.com", "c.com"]);
    repository.create(&second).await.expect("create second");
    let done = DomainOutcome {
        status: DomainStatus::Succeeded,
        ..second.outcomes[0].clone()
    };
    repository
        .record_outcome(second.id, &done)
        .await
        .expect("record");
    let newest = repository
        .list(OffsetPosition { page: 1, size: 1 })
        .await
        .expect("list");
    assert_eq!(total(&newest), Some(3));
    assert_eq!(newest.items.len(), 1);
    assert_eq!(newest.items[0].id, second.id);
    assert_eq!(newest.items[0].cdn, Cdn::None);
    assert_eq!(
        (
            newest.items[0].total,
            newest.items[0].succeeded,
            newest.items[0].failed
        ),
        (2, 1, 0)
    );
    let older = repository
        .list(OffsetPosition { page: 2, size: 1 })
        .await
        .expect("list");
    assert_eq!(older.items[0].id, first.id);
    assert_eq!(older.items[0].cdn, Cdn::Cloudflare);
    assert_eq!(
        (
            older.items[0].total,
            older.items[0].succeeded,
            older.items[0].failed
        ),
        (3, 1, 1)
    );
}
