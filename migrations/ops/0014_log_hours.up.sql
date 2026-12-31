-- 后台「系统监控 → 日志」的总数从小时汇总读。日志留 15 天,出过一次日志风暴就是几十万行,原来每翻一页都 count(*) 全表。
--
-- 关键词搜索不建二字组索引(search schema 那边建了):日志正文长,500 行一批的写入会从几毫秒变成几百毫秒,日志最密的时候
-- 反而最容易写不进去。几十万行顺着扫一遍也就零点几秒。

-- 列表按 (ts, id) 倒序;带上 id,翻页只在索引里走。
drop index log_record_ts_idx;
create index log_record_ts_id_idx on log_record (ts desc, id desc);

-- 每小时 × 进程 × 服务 × 级别的条数。时间范围两头不满一小时的零头仍然数原始行,所以总数逐个相等。
create table log_record_hour (
    hour     timestamptz not null,
    instance text        not null,
    service  text        not null,
    severity text        not null,
    records  bigint      not null,
    primary key (hour, instance, service, severity)
);

create function log_record_hour_change() returns trigger language plpgsql set search_path from current as $$
begin
    if tg_op = 'TRUNCATE' then
        delete from log_record_hour;
        return null;
    end if;
    if tg_op in ('INSERT', 'UPDATE') then
        insert into log_record_hour as rollup (hour, instance, service, severity, records)
        select date_trunc('hour', ts, 'UTC'), instance, service, severity, count(*)
        from new_rows group by 1, 2, 3, 4 order by 1, 2, 3, 4
        on conflict (hour, instance, service, severity) do update set records = rollup.records + excluded.records;
    end if;
    if tg_op in ('UPDATE', 'DELETE') then
        update log_record_hour rollup set records = rollup.records - gone.records
        from (
            select date_trunc('hour', ts, 'UTC') as hour, instance, service, severity, count(*) as records
            from old_rows group by 1, 2, 3, 4
        ) gone
        where rollup.hour = gone.hour and rollup.instance = gone.instance
          and rollup.service = gone.service and rollup.severity = gone.severity;
        delete from log_record_hour
        where records = 0 and hour in (select distinct date_trunc('hour', ts, 'UTC') from old_rows);
    end if;
    return null;
end $$;

-- 重新算一遍(什么时候要跑,见 search/0009 的 recount_account_tallies)。挡住写入直到事务提交,读不受影响。
create function recount_log_hours() returns void language plpgsql set search_path from current as $$
begin
    lock table log_record in share row exclusive mode;
    delete from log_record_hour;
    insert into log_record_hour (hour, instance, service, severity, records)
    select date_trunc('hour', ts, 'UTC'), instance, service, severity, count(*) from log_record group by 1, 2, 3, 4;
end $$;

select recount_log_hours();

create trigger log_record_hour_insert after insert on log_record
    referencing new table as new_rows for each statement execute function log_record_hour_change();
create trigger log_record_hour_update after update on log_record
    referencing old table as old_rows new table as new_rows for each statement execute function log_record_hour_change();
create trigger log_record_hour_delete after delete on log_record
    referencing old table as old_rows for each statement execute function log_record_hour_change();
create trigger log_record_hour_truncate after truncate on log_record
    for each statement execute function log_record_hour_change();

analyze log_record;
analyze log_record_hour;
