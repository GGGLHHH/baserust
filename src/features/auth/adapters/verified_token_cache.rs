//! 验过的 access token 的**进程内缓存** [`VerifiedTokenCache`]:同一个令牌在有效期内,每个请求都要认一遍;Ed25519 验签一次
//! 约 85 微秒,比一个普通读请求里其余的活加起来还多。记下验过的结果,之后同一个令牌只算一次哈希。
//!
//! # 为什么不改变安全性
//!
//! access token 现在就是「签名对 + 没过期 = 有效」:不查会话,签出去之后内容不变、也不能单独撤销(登出撤的是 refresh 会话)。
//! 所以同一串字符配同一把公钥,验签的结论永远一样,会变的只有时间。缓存正好只省下不变的那一半:
//!
//! - **只记验过的**。校验器完整走完验签和 claim 校验、成功之后才存;失败的一律不记,下次照样从头验 —— 坏令牌占不了位置;
//! - **每次命中都重判时间**,判法和验签那条路同一条(见 [`VerifiedTokenCache::get`]),缓存不会让令牌多活一秒。时间条件只有
//!   `exp`:`nbf` 本来就不校验、签发方也不写它(哪天打开,`expiry_is_the_only_time_rule` 会先红,提醒这里跟着判);
//! - **键是令牌全文的 SHA-256**。头、载荷、签名改了任何一个字符都是另一个键,落回完整验签;进程内存里也不留令牌原文;
//! - **跟着公钥走**。缓存是校验器自己的字段,不是全局的:换公钥就是换一个校验器、换一份空缓存,旧钥验过的一条也带不过来。
//!
//! 将来要是能单独撤销 access token,撤销名单要在命中之后再查,不能只写进这里(每个进程各有一份缓存)。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use sha2::{Digest, Sha256};

use super::token::VerifiedAccess;
use crate::infra::monitor;

/// 分多少片:同时来的请求多半落在不同的片上,不抢同一把锁。
const SHARDS: usize = 64;
/// 每片最多记多少个令牌;合起来约 1.6 万个,每个几百字节。在线的人比这还多时只是多验几次签。
const SHARD_CAPACITY: usize = 256;

/// 令牌全文的 SHA-256。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct TokenDigest([u8; 32]);

impl TokenDigest {
    pub(super) fn new(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }

    fn shard(self) -> usize {
        usize::from(self.0[0]) % SHARDS
    }
}

/// 一片:令牌 → 验过的结果。
type Shard = HashMap<TokenDigest, CachedToken>;

/// 一个验过的令牌。
struct CachedToken {
    access: Arc<VerifiedAccess>,
    /// 令牌的 `exp`(秒)。
    expires_at: u64,
}

/// 验过的令牌(见模块文档)。有容量上限:满了先丢过期的,再丢最早到期的那一个。
pub(super) struct VerifiedTokenCache {
    shards: Box<[Mutex<Shard>]>,
}

impl VerifiedTokenCache {
    pub(super) fn new() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::new())).collect(),
        }
    }

    /// 取一个验过、而且**此刻没过期**的令牌。`earliest_expiry` = 现在 − 宽限:`exp` 早于它就是过期,
    /// 和 jsonwebtoken 校验 `exp` 用的是同一个不等式。过期的顺手删掉,当没有。
    pub(super) fn get(
        &self,
        digest: &TokenDigest,
        earliest_expiry: u64,
    ) -> Option<Arc<VerifiedAccess>> {
        let mut shard = self.shard(digest);
        let token = shard.get(digest)?;
        if token.expires_at < earliest_expiry {
            shard.remove(digest);
            return None;
        }
        Some(token.access.clone())
    }

    /// 记下一个**刚刚完整验过**的令牌。
    pub(super) fn insert(
        &self,
        digest: TokenDigest,
        access: Arc<VerifiedAccess>,
        expires_at: u64,
        earliest_expiry: u64,
    ) {
        let mut shard = self.shard(&digest);
        if shard.len() >= SHARD_CAPACITY {
            shard.retain(|_, token| token.expires_at >= earliest_expiry);
        }
        if shard.len() >= SHARD_CAPACITY {
            let soonest = shard
                .iter()
                .min_by_key(|(_, token)| token.expires_at)
                .map(|(digest, _)| *digest);
            if let Some(soonest) = soonest {
                shard.remove(&soonest);
            }
        }
        shard.insert(digest, CachedToken { access, expires_at });
    }

    /// 锁中毒 → 这一片清空重来(丢了只是重新验签,见 [`monitor::lock_or_reset`] 的策略)。
    fn shard(&self, digest: &TokenDigest) -> MutexGuard<'_, Shard> {
        monitor::lock_or_reset(&self.shards[digest.shard()], Shard::new)
    }

    /// 现在记着多少个。
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().unwrap().len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use idm::AuthUser;
    use uuid::Uuid;

    use super::*;

    fn access(name: &str) -> Arc<VerifiedAccess> {
        Arc::new(VerifiedAccess {
            user: AuthUser::new(Uuid::nil(), name.to_owned(), vec![]),
            scope: vec![],
            tenant: None,
        })
    }

    /// 同一片上的 `count` 个摘要。
    fn digests_in_one_shard(count: usize) -> Vec<TokenDigest> {
        (0..count)
            .map(|index| {
                let mut bytes = [0; 32];
                bytes[1..9].copy_from_slice(&index.to_be_bytes());
                TokenDigest(bytes)
            })
            .collect()
    }

    fn found(cache: &VerifiedTokenCache, digest: &TokenDigest, now: u64) -> Option<String> {
        cache
            .get(digest, now)
            .map(|access| access.user.username.clone())
    }

    /// 过期线:`exp` 等于它还算有效,早一秒就不算;过期的取一次就从缓存里消失。
    #[test]
    fn a_token_is_served_until_its_expiry_and_not_a_second_longer() {
        let cache = VerifiedTokenCache::new();
        let digest = TokenDigest::new("token");
        cache.insert(digest, access("alice"), 1_000, 900);
        assert_eq!(found(&cache, &digest, 900).as_deref(), Some("alice"));
        assert_eq!(found(&cache, &digest, 1_000).as_deref(), Some("alice"));
        assert_eq!(cache.len(), 1);
        assert_eq!(found(&cache, &digest, 1_001), None);
        assert_eq!(cache.len(), 0);
    }

    /// 差一个字符就是另一个键。
    #[test]
    fn different_tokens_never_share_an_entry() {
        let cache = VerifiedTokenCache::new();
        cache.insert(TokenDigest::new("token-a"), access("alice"), 1_000, 0);
        cache.insert(TokenDigest::new("token-b"), access("bob"), 1_000, 0);
        for (token, expected) in [
            ("token-a", Some("alice")),
            ("token-b", Some("bob")),
            ("token-c", None),
            ("token-", None),
            ("", None),
        ] {
            assert_eq!(
                found(&cache, &TokenDigest::new(token), 0).as_deref(),
                expected,
                "{token}"
            );
        }
    }

    /// 一片装满:先给过期的腾地方;都没过期就丢最早到期的那个。
    #[test]
    fn a_full_shard_drops_expired_then_soonest_to_expire() {
        let cache = VerifiedTokenCache::new();
        let digests = digests_in_one_shard(SHARD_CAPACITY + 3);
        for (index, digest) in digests[..SHARD_CAPACITY].iter().enumerate() {
            cache.insert(*digest, access("old"), 1_000 + index as u64, 0);
        }
        assert_eq!(cache.len(), SHARD_CAPACITY, "刚好装满,一个都没丢");

        // 都没过期:丢最早到期的(0 号)
        cache.insert(digests[SHARD_CAPACITY], access("new"), 9_000, 0);
        assert_eq!(cache.len(), SHARD_CAPACITY);
        assert_eq!(found(&cache, &digests[0], 0), None);
        assert!(found(&cache, &digests[1], 0).is_some());

        // 过期线走到 1010:1~9 号都过期,一次清掉,没过期的不动
        cache.insert(digests[SHARD_CAPACITY + 1], access("new"), 9_000, 1_010);
        assert_eq!(cache.len(), SHARD_CAPACITY - 9 + 1);
        assert!(found(&cache, &digests[10], 1_010).is_some());
        assert!(found(&cache, &digests[SHARD_CAPACITY], 1_010).is_some());
    }

    /// 令牌再多也不超过上限。
    #[test]
    fn stays_bounded_under_many_tokens() {
        let cache = VerifiedTokenCache::new();
        for index in 0..2 * SHARDS * SHARD_CAPACITY {
            let digest = TokenDigest::new(&index.to_string());
            cache.insert(digest, access("a"), 1_000, 0);
            assert!(cache.get(&digest, 0).is_some(), "刚存的一定在");
        }
        assert!(cache.len() <= SHARDS * SHARD_CAPACITY);
        assert!(cache.shards.iter().all(|shard| {
            let len = shard.lock().unwrap().len();
            len > 0 && len <= SHARD_CAPACITY
        }));
    }
}
