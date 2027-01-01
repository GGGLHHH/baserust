-- 后台「系统监控」:在线人数。每个登录用户在前台 / 后台各一行,记最近一次请求的时间(infra/monitor/active_users.rs)。
-- 只用来数最近几分钟有多少人,一天前的清掉;不是访问记录。
create table active_user (
    audience     text        not null,  -- frontend / admin
    user_id      uuid        not null,
    last_seen_at timestamptz not null,
    primary key (audience, user_id)
);
create index active_user_last_seen_idx on active_user (last_seen_at);
