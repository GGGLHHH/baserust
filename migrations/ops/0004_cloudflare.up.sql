-- 批量建站支持 Cloudflare CDN(stack 仓库 docs/superpowers/specs/2026-12-18-ops-cloudflare-cdn-design.md)。

-- Cloudflare API Token,和面板 API 密钥一样:12 字节 nonce + AES-256-GCM 密文,主密钥在 OPS_SECRET_KEY。
alter table panel_settings add column encrypted_cloudflare_token bytea;

-- 这批域名前面有没有 CDN。之前的批次都没有。
alter table site_batch
    add column cdn text not null default 'none' check (cdn in ('none', 'cloudflare'));

-- 经 CDN 实测的结果;没走 CDN、或还没测到为 null。
alter table site_batch_item
    add column cdn text check (cdn in ('active', 'unverified'));
