-- 每个组织在每张表里「看得见的行数」,由触发器随写入一起维护。列表的总数、计数接口读这里,不再把本组织的行数一遍
-- (50 万行数一次 30 毫秒,并发时几百毫秒;读计数是几十微秒,和行数无关)。
--
-- 和现数一遍的 count(*) 一样准:计数和数据在同一个事务里改,提交一起生效、回滚一起撤销,同一个快照里读到的两个数恒等。
-- 触发器在库里,仓储、后台任务、手工 SQL 谁写都算;一条语句写多少行都只改一次计数,活着的行数没变的语句(改名)不碰它。
--
-- 新模块接入:表照基础实体的样子带 tenant_id、deleted_at(看得见 = deleted_at is null),建表的迁移里加一行
--     select track_visible_rows('orders');
-- 仓储用 infra::pg::visible_row_count(connection, tenant, "orders") 读。退回时表删掉触发器就跟着没了;表留着、只是不想
-- 再计数,就把那四个触发器删掉。按别的条件过滤的数(比如只数自己建的)不归它管,照常 count,走对应的索引。
--
-- 接入之后要知道的:
-- · 批量写用多行语句(insert … select、一条 values 带几百行、update … where):计数一条语句改一次,看不出多花时间。一行一条地写
--   就每条都改一次:一个事务里写十万行,2.3 秒变成 4.5 秒。
-- · 计数按表名记。表改了名,要用新名字重新 track_visible_rows 一次,旧名字的那几行计数自己删掉。
-- · 不支持分区表:往分区里写,父表上的触发器不会触发。track_visible_rows 遇到会报错。
-- · repeatable read / serializable 的写事务更容易报 40001:它开始之后,别人提交过的计数它不能再改。照常整个重试。仓储的写都是
--   默认的 read committed,没有这回事。

create table visible_row_counts (
    tenant_id  uuid   not null,
    table_name text   not null,
    -- 分片。同一行计数被两个事务改,后一个要等前一个提交(等它落盘),所以同时写的人各记各的一行(见 add_visible_rows)。
    shard      int    not null,
    -- 单独一片可以是负的(行在这片里加、在那片里减),同组织、同表的几片加起来才是行数。
    row_count  bigint not null,
    primary key (tenant_id, table_name, shard),
    constraint visible_row_counts_tenant_not_nil check (tenant_id <> '00000000-0000-0000-0000-000000000000')
) with (fillfactor = 50); -- 计数行反复改,每页留一半空位给新版本,不用动索引(HOT),表也不会越撑越大

alter table visible_row_counts enable row level security;
alter table visible_row_counts force row level security;
create policy tenant_isolation on visible_row_counts
    using      (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    with check (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- 下面的函数都带 `set search_path from current`:定死在建它时的 schema,别的账号(比如超级用户手工修数据)写表时也找得到计数表。

-- 给一个组织的计数加上 change(可以是负的)。
--
-- 每个写事务占一个号(事务级的 advisory lock,从 0 往上试,试到没人占的为止),只改这个号的那几片计数,所以从不等锁:不会排队,
-- 不会被别人的长事务挡住,也不会死锁。事务结束号就放掉了,后来的接着用,所以号不会越用越大:最大到整个库里同时在写的事务数的历史
-- 最高值,一个组织的一张表最多就有这么多片,通常个位数。
-- 别改成「for update skip locked 挑一片没人占着的」:skip locked 也会等。挑中的那片刚好有人提交了、新版本又马上被别人锁上时,
-- 它会顺着新版本一直等到那个事务结束(一个长事务加四个不停写的人,试几次就碰上一次)。
--
-- 同一个事务再写同一张表,就直接改上次改的那一行,不再按主键找:每改一次多一个旧版本,提交之前清不掉,按主键找要把它们全看一遍,
-- 一个事务里一条一条写十万行,光找就要一百多秒。
--
-- 占的号、上次改的位置(ctid)都记在事务级的设置里:事务结束就清空;回滚到保存点,设置、锁和那一行一起退回去,仍然对得上。
create function add_visible_rows(for_tenant uuid, for_table text, change bigint) returns void
language plpgsql set search_path from current as $$
declare
    my_shard int := nullif(current_setting('visible_rows.shard', true), '')::int;
    place_setting constant text := 'visible_rows_at.' || for_table;
    place tid := nullif(current_setting(place_setting, true), '')::tid;
begin
    if place is not null then
        -- 一个事务可能换着写几个组织,位置只记得最后一个的:不是这个组织的就当没有。
        update visible_row_counts set row_count = row_count + change
         where ctid = place and tenant_id = for_tenant and table_name = for_table
        returning ctid into place;
    end if;
    if place is null then
        if my_shard is null then
            my_shard := 0;
            while not pg_try_advisory_xact_lock('visible_row_counts'::regclass::int, my_shard) loop
                my_shard := my_shard + 1;
            end loop;
            perform set_config('visible_rows.shard', my_shard::text, true);
        end if;
        update visible_row_counts set row_count = row_count + change
         where tenant_id = for_tenant and table_name = for_table and shard = my_shard
        returning ctid into place;
        if place is null then
            insert into visible_row_counts (tenant_id, table_name, shard, row_count)
            values (for_tenant, for_table, my_shard, change)
            returning ctid into place;
        end if;
    end if;
    perform set_config(place_setting, place::text, true);
end $$;

-- 语句级触发器:这条语句动过的行在 new_rows / old_rows 里,按组织汇总成一个增减数。
create function count_visible_rows() returns trigger
language plpgsql set search_path from current as $$
begin
    case tg_op
        when 'INSERT' then
            perform add_visible_rows(tenant_id, tg_table_name, count(*))
               from new_rows where deleted_at is null group by tenant_id;
        when 'DELETE' then
            perform add_visible_rows(tenant_id, tg_table_name, -count(*))
               from old_rows where deleted_at is null group by tenant_id;
        when 'UPDATE' then
            -- 改之前活着的减、改之后活着的加:软删、恢复、换组织都在这里;不增不减的不写。
            perform add_visible_rows(tenant_id, tg_table_name, sum(change))
               from (select tenant_id, 1 as change from new_rows where deleted_at is null
                     union all
                     select tenant_id, -1 from old_rows where deleted_at is null) as changes
              group by tenant_id having sum(change) <> 0;
        when 'TRUNCATE' then
            delete from visible_row_counts where table_name = tg_table_name;
    end case;
    return null;
end $$;

-- 开始给一张表计数:挡住写入 → 现数一遍 → 挂触发器,三步在同一个事务里,中间写进来的行不会漏数、也不会数两遍。
-- 可以重复调用,等于重新数一遍。挡住写入直到事务提交,读不受影响。怀疑计数不对时手工跑;**只导数据进来之后一定要跑**
-- (`pg_restore --data-only`:触发器数了一遍,计数表自己的行又导进来,变成两倍,而且不报错;加 --disable-triggers 就没有这回事)。
create function track_visible_rows(target regclass) returns void
language plpgsql set search_path from current as $$
declare
    target_name text := (select relname from pg_class where oid = target);
begin
    if exists (select 1 from pg_class where oid = target and (relkind <> 'r' or relispartition)) then
        raise exception '%: 只能给普通的表计数,分区表和分区不行', target;
    end if;
    execute format('lock table %s in share row exclusive mode', target);
    delete from visible_row_counts where table_name = target_name;
    execute format(
        'insert into visible_row_counts (tenant_id, table_name, shard, row_count)
         select tenant_id, %L, 0, count(*) from %s where deleted_at is null group by tenant_id',
        target_name, target);
    execute format(
        'create or replace trigger visible_rows_insert after insert on %s
             referencing new table as new_rows
             for each statement execute function count_visible_rows()', target);
    execute format(
        'create or replace trigger visible_rows_update after update on %s
             referencing old table as old_rows new table as new_rows
             for each statement execute function count_visible_rows()', target);
    execute format(
        'create or replace trigger visible_rows_delete after delete on %s
             referencing old table as old_rows
             for each statement execute function count_visible_rows()', target);
    execute format(
        'create or replace trigger visible_rows_truncate after truncate on %s
             for each statement execute function count_visible_rows()', target);
end $$;

-- 等锁最多 5 秒,等不到就整个回滚,再跑一次就行。
set local lock_timeout = '5s';
select track_visible_rows('widgets');
