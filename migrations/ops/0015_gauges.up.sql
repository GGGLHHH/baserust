-- 后台「系统监控」:服务器和各依赖的读数、曲线上的标记。

-- 读数(CPU、内存、磁盘、数据库连接数……)。一种一行,名字是闭集(infra/monitor/gauge.rs);同一格里多次写入取大。
-- 分层和 metric_minute / metric_hour 一样:分钟级 15 天、小时级 13 个月。
create table gauge_minute (
    gauge  text             not null,
    bucket timestamptz      not null,  -- 整分(UTC)
    value  double precision not null,
    primary key (gauge, bucket)
);
create index gauge_minute_bucket_idx on gauge_minute (bucket);

create table gauge_hour (like gauge_minute including all);

-- 发版、退回、进程启动、服务器开机。同一件事会被重复上报,主键去重。
create table marker (
    at    timestamptz not null,
    kind  text        not null,
    label text        not null,
    primary key (at, kind, label)
);
