-- 接口明细 / 数据库操作明细按天再汇总一层,由触发器随小时表一起维护。
--
-- 「系统监控 → 历史」最长看 30 天,接口和数据库操作的合计要把小时明细全部读出来相加:每个进程每小时约一两百行,30 天就是
-- 十几万行,页面开着每分钟算一次。整天的部分改读这里(30 行 / 接口),只有头尾不满一天的零头还读小时表,合计逐个相等。
--
-- 触发器按「新行计入、旧行减掉」算,小时行累加(upsert)、清理(delete)都跟得上。

-- add_buckets 的反面:数组逐元素相减。
create function subtract_buckets(a bigint[], b bigint[]) returns bigint[]
language sql immutable as $$
  select coalesce(array_agg(coalesce(x, 0) - coalesce(y, 0) order by ord), '{}')
  from unnest(a, b) with ordinality as t(x, y, ord)
$$;

-- 一组直方图逐桶求和。
create aggregate sum_buckets(bigint[]) (sfunc = add_buckets, stype = bigint[], initcond = '{}');

create table route_day (
    instance        text     not null,
    day             date     not null,  -- UTC
    method          text     not null,
    route           text     not null,
    requests        bigint   not null,
    errors_4xx      bigint   not null,
    errors_5xx      bigint   not null,
    latency_buckets bigint[] not null,
    primary key (instance, day, method, route)
);
create index route_day_day_idx on route_day (day);

create table db_op_day (
    instance        text     not null,
    day             date     not null,  -- UTC
    operation       text     not null,
    calls           bigint   not null,
    latency_buckets bigint[] not null,
    primary key (instance, day, operation)
);
create index db_op_day_day_idx on db_op_day (day);

create function route_day_change() returns trigger language plpgsql set search_path from current as $$
begin
    if tg_op = 'TRUNCATE' then
        delete from route_day;
        return null;
    end if;
    if tg_op in ('INSERT', 'UPDATE') then
        insert into route_day as rollup (instance, day, method, route, requests, errors_4xx, errors_5xx, latency_buckets)
        select instance, (bucket at time zone 'UTC')::date, method, route,
               sum(requests), sum(errors_4xx), sum(errors_5xx), sum_buckets(latency_buckets)
        from new_rows group by 1, 2, 3, 4 order by 1, 2, 3, 4
        on conflict (instance, day, method, route) do update set
            requests = rollup.requests + excluded.requests,
            errors_4xx = rollup.errors_4xx + excluded.errors_4xx,
            errors_5xx = rollup.errors_5xx + excluded.errors_5xx,
            latency_buckets = add_buckets(rollup.latency_buckets, excluded.latency_buckets);
    end if;
    if tg_op in ('UPDATE', 'DELETE') then
        update route_day rollup set
            requests = rollup.requests - gone.requests,
            errors_4xx = rollup.errors_4xx - gone.errors_4xx,
            errors_5xx = rollup.errors_5xx - gone.errors_5xx,
            latency_buckets = subtract_buckets(rollup.latency_buckets, gone.latency_buckets)
        from (
            select instance, (bucket at time zone 'UTC')::date as day, method, route, sum(requests) as requests,
                   sum(errors_4xx) as errors_4xx, sum(errors_5xx) as errors_5xx, sum_buckets(latency_buckets) as latency_buckets
            from old_rows group by 1, 2, 3, 4
        ) gone
        where rollup.instance = gone.instance and rollup.day = gone.day
          and rollup.method = gone.method and rollup.route = gone.route;
    end if;
    if tg_op = 'DELETE' then
        -- 一天的小时行全清掉了,这一天的合计也不留。
        delete from route_day rollup
        where rollup.day in (select distinct (bucket at time zone 'UTC')::date from old_rows)
          and not exists (
            select from route_hour hourly
            where hourly.instance = rollup.instance and hourly.method = rollup.method and hourly.route = rollup.route
              and hourly.bucket >= rollup.day::timestamp at time zone 'UTC'
              and hourly.bucket < (rollup.day + 1)::timestamp at time zone 'UTC');
    end if;
    return null;
end $$;

create function db_op_day_change() returns trigger language plpgsql set search_path from current as $$
begin
    if tg_op = 'TRUNCATE' then
        delete from db_op_day;
        return null;
    end if;
    if tg_op in ('INSERT', 'UPDATE') then
        insert into db_op_day as rollup (instance, day, operation, calls, latency_buckets)
        select instance, (bucket at time zone 'UTC')::date, operation, sum(calls), sum_buckets(latency_buckets)
        from new_rows group by 1, 2, 3 order by 1, 2, 3
        on conflict (instance, day, operation) do update set
            calls = rollup.calls + excluded.calls,
            latency_buckets = add_buckets(rollup.latency_buckets, excluded.latency_buckets);
    end if;
    if tg_op in ('UPDATE', 'DELETE') then
        update db_op_day rollup set
            calls = rollup.calls - gone.calls,
            latency_buckets = subtract_buckets(rollup.latency_buckets, gone.latency_buckets)
        from (
            select instance, (bucket at time zone 'UTC')::date as day, operation, sum(calls) as calls,
                   sum_buckets(latency_buckets) as latency_buckets
            from old_rows group by 1, 2, 3
        ) gone
        where rollup.instance = gone.instance and rollup.day = gone.day and rollup.operation = gone.operation;
    end if;
    if tg_op = 'DELETE' then
        delete from db_op_day rollup
        where rollup.day in (select distinct (bucket at time zone 'UTC')::date from old_rows)
          and not exists (
            select from db_op_hour hourly
            where hourly.instance = rollup.instance and hourly.operation = rollup.operation
              and hourly.bucket >= rollup.day::timestamp at time zone 'UTC'
              and hourly.bucket < (rollup.day + 1)::timestamp at time zone 'UTC');
    end if;
    return null;
end $$;

-- 重新算一遍(什么时候要跑,见 search/0009 的 recount_account_tallies)。挡住写入直到事务提交,读不受影响。
create function recount_day_rollups() returns void language plpgsql set search_path from current as $$
begin
    lock table route_hour, db_op_hour in share row exclusive mode;
    delete from route_day;
    insert into route_day (instance, day, method, route, requests, errors_4xx, errors_5xx, latency_buckets)
    select instance, (bucket at time zone 'UTC')::date, method, route,
           sum(requests), sum(errors_4xx), sum(errors_5xx), sum_buckets(latency_buckets)
    from route_hour group by 1, 2, 3, 4;
    delete from db_op_day;
    insert into db_op_day (instance, day, operation, calls, latency_buckets)
    select instance, (bucket at time zone 'UTC')::date, operation, sum(calls), sum_buckets(latency_buckets)
    from db_op_hour group by 1, 2, 3;
end $$;

-- 先挡住写入再回填、再挂触发器(同一个事务):不漏数、不重数。
select recount_day_rollups();

create trigger route_day_insert after insert on route_hour
    referencing new table as new_rows for each statement execute function route_day_change();
create trigger route_day_update after update on route_hour
    referencing old table as old_rows new table as new_rows for each statement execute function route_day_change();
create trigger route_day_delete after delete on route_hour
    referencing old table as old_rows for each statement execute function route_day_change();
create trigger route_day_truncate after truncate on route_hour
    for each statement execute function route_day_change();

create trigger db_op_day_insert after insert on db_op_hour
    referencing new table as new_rows for each statement execute function db_op_day_change();
create trigger db_op_day_update after update on db_op_hour
    referencing old table as old_rows new table as new_rows for each statement execute function db_op_day_change();
create trigger db_op_day_delete after delete on db_op_hour
    referencing old table as old_rows for each statement execute function db_op_day_change();
create trigger db_op_day_truncate after truncate on db_op_hour
    for each statement execute function db_op_day_change();

analyze route_day;
analyze db_op_day;
