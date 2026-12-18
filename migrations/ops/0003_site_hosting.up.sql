-- 运维:1Panel 面板设置与批量建站(features/ops)。全局数据,不分组织;只有系统所有者(ops:manage)能读写。
-- 照搬 rust-tw 已验证的表结构(rust-tw 迁移 20261216130100 / 160000 / 180000 合并)。

-- 面板连接设置。整个系统只有一份,所以主键固定为 1。
create table panel_settings (
    id                 smallint    primary key default 1 check (id = 1),
    address            text        not null,
    -- 12 字节 nonce + AES-256-GCM 密文。主密钥在环境变量 OPS_SECRET_KEY 里,不在库里:
    -- 只拿到数据库备份的人解不开它。
    encrypted_api_key  bytea,
    https_check_host   text        not null,
    -- 用面板里的哪个 ACME 账户签证书,按邮箱认。空串表示用最早建的 Let's Encrypt 账户。
    acme_account_email text        not null default '',
    allowed_proxies    text[]      not null default '{}',
    -- 只信任这一张面板证书:SHA-256 指纹,64 位小写十六进制。面板用自签证书开了 HTTPS 时才要填。
    -- null 表示照系统信任的机构正常校验。没有「不校验」这一档。
    trusted_certificate text,
    -- 操作记录要比账号活得久,所以账号名一起存,也不设外键(账号在 idm 库)。
    updated_by         uuid        not null,
    updated_by_account text        not null,
    updated_at         timestamptz not null
);

create table site_batch (
    id                   uuid        primary key,
    submitted_by         uuid        not null,
    submitted_by_account text        not null,
    proxy                text        not null,
    reuse_certificate    boolean     not null,
    status               text        not null check (status in ('running', 'completed', 'interrupted')),
    created_at           timestamptz not null,
    heartbeat_at         timestamptz not null,
    finished_at          timestamptz
);

-- 同一时间只许有一批在跑:两个人同时提交,后写入的那个违反唯一约束。
create unique index site_batch_one_running on site_batch (status) where status = 'running';

create index site_batch_newest_first on site_batch (created_at desc, id desc);

create table site_batch_item (
    batch_id    uuid    not null references site_batch (id) on delete cascade,
    position    integer not null,
    domain      text    not null,
    status      text    not null check (status in ('waiting', 'running', 'succeeded', 'failed')),
    step        text,
    certificate text,
    site        text,
    https       text,
    note        text    not null default '',
    primary key (batch_id, position),
    unique (batch_id, domain)
);
