-- 后台「系统监控」:用户那边打开页面要多久、哪些页面报错。浏览器上报,见 app/page_timings.rs 和 app/client_errors.rs。
-- 分层和 metric_minute / metric_hour 一样;直方图的桶界见 infra/monitor/histogram.rs。
create table page_minute (
    page         text        not null,  -- 路由模板,如 /admin/users/$userId
    bucket       timestamptz not null,  -- 整分(UTC)
    load_buckets bigint[]    not null,  -- 打开时间(LCP)的直方图
    errors       bigint      not null,  -- 前端报错的条数
    primary key (page, bucket)
);
create index page_minute_bucket_idx on page_minute (bucket);

create table page_hour (like page_minute including all);
