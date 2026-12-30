-- 后台「系统监控 → 日志」:总数从小时汇总读,关键词搜索走二字组索引。
--
-- 日志留 15 天,出过一次日志风暴就是几十万行。原来每翻一页都 count(*) 全表(50 万行约 30 毫秒,并发时更久),
-- 搜关键词时列表和 count 各把正文从头比一遍(约 1 秒)。

-- 和 search schema 的 search_grams(migrations/search/0006,做法和取舍见那里)同一个函数:各 schema 的账号互相看不见
-- 对方的对象,所以这里也建一份。
create function search_grams(variadic fields text[]) returns text[]
language plpgsql immutable parallel safe cost 500 as $$
declare
    field text;
    chars text[];
    grams text[] := '{}';
    n int := 0;
begin
    foreach field in array fields loop
        chars := string_to_array(lower(field), null);
        for i in 1..coalesce(cardinality(chars), 0) loop
            if i < cardinality(chars) then
                n := n + 1;
                grams[n] := chars[i] || chars[i + 1];
            end if;
            if octet_length(chars[i]) > 1 then
                n := n + 1;
                grams[n] := chars[i];
            end if;
        end loop;
    end loop;
    return grams;
end $$;

-- 关键词搜的是 正文 / 来源模块 / 接口,查询仍用原来的 ILIKE 复核。
create index log_record_grams_idx on log_record using gin (search_grams(body, target, route));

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

lock table log_record in share row exclusive mode;
insert into log_record_hour (hour, instance, service, severity, records)
select date_trunc('hour', ts, 'UTC'), instance, service, severity, count(*) from log_record group by 1, 2, 3, 4;

create trigger log_record_hour_insert after insert on log_record
    referencing new table as new_rows for each statement execute function log_record_hour_change();
create trigger log_record_hour_update after update on log_record
    referencing old table as old_rows new table as new_rows for each statement execute function log_record_hour_change();
create trigger log_record_hour_delete after delete on log_record
    referencing old table as old_rows for each statement execute function log_record_hour_change();
create trigger log_record_hour_truncate after truncate on log_record
    for each statement execute function log_record_hour_change();

-- 表达式的统计要等 analyze 才有;不等 autovacuum,建完就收集。
analyze log_record;
analyze log_record_hour;
