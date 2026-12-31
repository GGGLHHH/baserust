-- 登录日志的两张汇总表,由触发器随写入 / 清理一起维护;列表总数和统计从这里读,不再每次扫 auth_event。
--
-- 日志留 90 天,活跃的站点就是几百万行。原来打开日志页要 count(*) 一遍(300 万行 0.6 秒),「最近 90 天」的统计把同一段数据
-- 扫五遍再对 ip 去重排序(17 秒)。
--
-- 时间一律按 UTC 切(和应用连接的会话时区一致)。查询的起止时刻不会正好落在整点:中间整段读汇总,两头不满一格的零头
-- 仍然读原始行,所以结果和直接数原始行**逐个相等**。隐藏账号(系统所有者)的事件也计在汇总里,查询时按账号单独数出来减掉。

-- 每小时 × 类型 × 结果 × 失败原因一行。
create table auth_event_hour (
    hour           timestamptz not null,
    event_type     text        not null,
    outcome        text        not null,
    -- 空串 = 没有失败原因(主键列不能为 null)。
    failure_reason text        not null,
    events         bigint      not null,
    -- 这一格里事件 id 的范围(清理之后不收窄,只保证包住)。列表按 id 倒序、时间只是过滤条件:查一段较早的日期时,
    -- 用它把 id 的扫描范围框住,不用从最新一条开始一路跳过去。
    first_id       uuid        not null,
    last_id        uuid        not null,
    primary key (hour, event_type, outcome, failure_reason)
);

-- 每天 × ip 一行:来源 ip 排行、去重 ip 数。
create table auth_event_ip_day (
    day      date   not null,
    ip       inet   not null,
    events   bigint not null,
    failures bigint not null,
    primary key (day, ip)
);

-- 和 auth_event 一样只由 search_system(投影器 / 清理任务,经触发器)写,运行时账号只读。
-- 运行时账号名可配(SEARCH_DB_USER),不写死:收回「除 owner 外、非 BYPASSRLS 账号」的写权限(同 0003)。
do $$
declare r record;
begin
    for r in select ro.rolname, t.tbl
               from pg_roles ro
              cross join (values ('auth_event_hour'), ('auth_event_ip_day')) as t (tbl)
              where ro.rolname <> current_user
                and ro.rolname !~ '^pg_'
                and not ro.rolsuper
                and not ro.rolbypassrls
                and (has_table_privilege(ro.oid, t.tbl, 'INSERT')
                  or has_table_privilege(ro.oid, t.tbl, 'UPDATE')
                  or has_table_privilege(ro.oid, t.tbl, 'DELETE'))
    loop
        execute format('revoke insert, update, delete on %I from %I', r.tbl, r.rolname);
    end loop;
end $$;

-- 新行计入、旧行减掉。min / max 没有 uuid 版本,转成文本比(定长小写十六进制,字节序就是 uuid 的序)。
create function auth_event_rollup_change() returns trigger language plpgsql set search_path from current as $$
begin
    if tg_op = 'TRUNCATE' then
        delete from auth_event_hour;
        delete from auth_event_ip_day;
        return null;
    end if;
    if tg_op in ('INSERT', 'UPDATE') then
        insert into auth_event_hour as rollup (hour, event_type, outcome, failure_reason, events, first_id, last_id)
        select date_trunc('hour', occurred_at, 'UTC'), event_type, outcome, coalesce(failure_reason, ''), count(*),
               min(id::text collate "C")::uuid, max(id::text collate "C")::uuid
        from new_rows group by 1, 2, 3, 4 order by 1, 2, 3, 4
        on conflict (hour, event_type, outcome, failure_reason) do update set
            events = rollup.events + excluded.events,
            first_id = least(rollup.first_id, excluded.first_id),
            last_id = greatest(rollup.last_id, excluded.last_id);
        insert into auth_event_ip_day as rollup (day, ip, events, failures)
        select (occurred_at at time zone 'UTC')::date, ip, count(*), count(*) filter (where outcome = 'failure')
        from new_rows where ip is not null group by 1, 2 order by 1, 2
        on conflict (day, ip) do update set
            events = rollup.events + excluded.events, failures = rollup.failures + excluded.failures;
    end if;
    if tg_op in ('UPDATE', 'DELETE') then
        update auth_event_hour rollup set events = rollup.events - gone.events
        from (
            select date_trunc('hour', occurred_at, 'UTC') as hour, event_type, outcome,
                   coalesce(failure_reason, '') as failure_reason, count(*) as events
            from old_rows group by 1, 2, 3, 4
        ) gone
        where rollup.hour = gone.hour and rollup.event_type = gone.event_type
          and rollup.outcome = gone.outcome and rollup.failure_reason = gone.failure_reason;
        update auth_event_ip_day rollup set
            events = rollup.events - gone.events, failures = rollup.failures - gone.failures
        from (
            select (occurred_at at time zone 'UTC')::date as day, ip, count(*) as events,
                   count(*) filter (where outcome = 'failure') as failures
            from old_rows where ip is not null group by 1, 2
        ) gone
        where rollup.day = gone.day and rollup.ip = gone.ip;
        -- 清空的格子删掉,汇总表跟着保留期一起缩。
        delete from auth_event_hour
        where events = 0 and hour in (select distinct date_trunc('hour', occurred_at, 'UTC') from old_rows);
        delete from auth_event_ip_day
        where events = 0 and day in (select distinct (occurred_at at time zone 'UTC')::date from old_rows);
    end if;
    return null;
end $$;

-- 重新算一遍(什么时候要跑,见 0009 的 recount_account_tallies)。挡住写入直到事务提交,读不受影响。
create function recount_auth_events() returns void language plpgsql set search_path from current as $$
begin
    lock table auth_event in share row exclusive mode;
    delete from auth_event_hour;
    insert into auth_event_hour (hour, event_type, outcome, failure_reason, events, first_id, last_id)
    select date_trunc('hour', occurred_at, 'UTC'), event_type, outcome, coalesce(failure_reason, ''), count(*),
           min(id::text collate "C")::uuid, max(id::text collate "C")::uuid
    from auth_event group by 1, 2, 3, 4;
    delete from auth_event_ip_day;
    insert into auth_event_ip_day (day, ip, events, failures)
    select (occurred_at at time zone 'UTC')::date, ip, count(*), count(*) filter (where outcome = 'failure')
    from auth_event where ip is not null group by 1, 2 order by 1, 2;
end $$;

-- 先挡住写入再回填、再挂触发器(同一个事务):不漏数、不重数。
select recount_auth_events();

create trigger auth_event_rollup_insert after insert on auth_event
    referencing new table as new_rows for each statement execute function auth_event_rollup_change();
create trigger auth_event_rollup_update after update on auth_event
    referencing old table as old_rows new table as new_rows for each statement execute function auth_event_rollup_change();
create trigger auth_event_rollup_delete after delete on auth_event
    referencing old table as old_rows for each statement execute function auth_event_rollup_change();
create trigger auth_event_rollup_truncate after truncate on auth_event
    for each statement execute function auth_event_rollup_change();

-- 按类型筛(少见的类型原来要把整张表倒着翻一遍才凑够一页)。
create index auth_event_type_id_idx on auth_event (event_type, id desc);
-- 只看失败的。
create index auth_event_failure_id_idx on auth_event (id desc) where outcome = 'failure';
-- 排除隐藏账号时按「登录时填的账号名」找它的事件(查询写的是 lower(identifier_attempted))。
-- 不做成部分索引:规划器不采用部分索引上的表达式统计,会把命中的行数估高几百倍,改走整段扫描。
create index auth_event_identifier_idx on auth_event (lower(identifier_attempted));

-- 表达式的统计要等 analyze 才有;不等 autovacuum,建完就收集。
analyze auth_event;
analyze auth_event_hour;
analyze auth_event_ip_day;
