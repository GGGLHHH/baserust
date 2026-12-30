-- 看得见的账号数 / 各组织看得见的成员数,由触发器随写入一起维护。
--
-- 后台列表每翻一页都带精确总数,原来是 count(*):组织有 40 万成员时,打开成员列表一次 0.6 秒,几乎都花在数数上。
-- 换成读一行。计数在同一个事务里改,读到的总数和列表同样新;触发器在库里,哪条写入路径(投影器、rebuild_search、
-- 手工修数据)都不会漏。
--
-- 语句级触发器(transition table):一条语句写多少行都只改一次计数;没有行变得看得见 / 看不见时一行都不碰 —— 改用户名、
-- 改显示名这些常见写入不会去争计数行的锁。
-- 函数带 `set search_path from current`:定死在建它时的 schema,别的账号(超级用户手工修数据)写表时也找得到计数表。

create table account_index_tally (
    -- 恒为 true:全表只有一行。
    singleton boolean primary key default true check (singleton),
    visible   bigint not null
);

create table admin_user_index_tally (
    tenant_id uuid   primary key check (tenant_id <> '00000000-0000-0000-0000-000000000000'),
    visible   bigint not null
);
alter table admin_user_index_tally enable row level security;
alter table admin_user_index_tally force row level security;
create policy tenant_isolation on admin_user_index_tally
    using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    with check (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- 计数只由触发器改,而触发器以写入方的身份跑:能写原表的只有 search_system,运行时账号对计数表也只读。
-- 运行时账号名可配(SEARCH_DB_USER),不写死:收回「除 owner 外、非 BYPASSRLS 账号」的写权限(同 0003)。
do $$
declare r record;
begin
    for r in select ro.rolname, t.tbl
               from pg_roles ro
              cross join (values ('account_index_tally'), ('admin_user_index_tally')) as t (tbl)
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

create function account_index_tally_change() returns trigger language plpgsql set search_path from current as $$
declare
    change bigint := 0;
begin
    if tg_op = 'TRUNCATE' then
        delete from account_index_tally;
        return null;
    end if;
    -- 每个分支只碰本次触发真有的那张 transition table。
    if tg_op in ('INSERT', 'UPDATE') then
        change := change + (select count(*) from new_rows where username is not null and not deleted);
    end if;
    if tg_op in ('UPDATE', 'DELETE') then
        change := change - (select count(*) from old_rows where username is not null and not deleted);
    end if;
    if change <> 0 then
        insert into account_index_tally as tally (visible) values (change)
        on conflict (singleton) do update set visible = tally.visible + excluded.visible;
    end if;
    return null;
end $$;

create function admin_user_index_tally_change() returns trigger language plpgsql set search_path from current as $$
begin
    if tg_op = 'TRUNCATE' then
        delete from admin_user_index_tally;
        return null;
    end if;
    -- 按 tenant_id 排好再写:两个事务同时改几个组织时,拿锁的先后一致,不会互相等死。
    if tg_op = 'INSERT' then
        insert into admin_user_index_tally as tally (tenant_id, visible)
        select tenant_id, count(*) from new_rows
        where username is not null and not deleted and not removed
        group by tenant_id order by tenant_id
        on conflict (tenant_id) do update set visible = tally.visible + excluded.visible;
    elsif tg_op = 'DELETE' then
        insert into admin_user_index_tally as tally (tenant_id, visible)
        select tenant_id, -count(*) from old_rows
        where username is not null and not deleted and not removed
        group by tenant_id order by tenant_id
        on conflict (tenant_id) do update set visible = tally.visible + excluded.visible;
    else
        insert into admin_user_index_tally as tally (tenant_id, visible)
        select tenant_id, sum(change) from (
            select tenant_id, 1 as change from new_rows
            where username is not null and not deleted and not removed
            union all
            select tenant_id, -1 from old_rows
            where username is not null and not deleted and not removed
        ) changes
        group by tenant_id having sum(change) <> 0 order by tenant_id
        on conflict (tenant_id) do update set visible = tally.visible + excluded.visible;
    end if;
    return null;
end $$;

-- 重新数一遍。挡住写入直到事务提交,读不受影响;怀疑计数不对时可以随时手工跑。
--
-- **只导数据进来之后一定要跑**(`pg_restore --data-only`,自己换库、只挪一个 schema 时会这么做):导入原表时触发器已经数了一遍,
-- 计数表自己的行又原样导进来,变成两倍(先导哪张看表名,有的会报主键重复,有的一声不吭)。导的时候加 `--disable-triggers`
-- (要超级用户)就没有这回事;结构和数据一起恢复的(部署脚本的 restore.sh)也没有。
-- 同样要重算的还有 recount_auth_events(0010)、ops 的 recount_day_rollups / recount_log_hours、app 的 track_visible_rows(每张
-- 登记过的表一次)。
--
-- 要用看得见所有组织的账号跑(表的属主、超级用户):受行级安全约束的账号一行成员都看不见,会数成 0,所以直接拦下。
create function recount_account_tallies() returns void language plpgsql set search_path from current as $$
begin
    if row_security_active('admin_user_index') then
        raise exception 'recount_account_tallies: % 受行级安全约束,看不见全部成员;换表的属主来跑', current_user;
    end if;
    lock table account_index, admin_user_index in share row exclusive mode;
    delete from account_index_tally;
    insert into account_index_tally (visible)
    select count(*) from account_index where username is not null and not deleted;
    delete from admin_user_index_tally;
    insert into admin_user_index_tally (tenant_id, visible)
    select tenant_id, count(*) from admin_user_index
    where username is not null and not deleted and not removed
    group by tenant_id;
end $$;

-- 先挡住写入再回填、再挂触发器,在同一个事务里:中间写进来的行不会漏数、也不会数两遍。
select recount_account_tallies();

create trigger account_index_tally_insert after insert on account_index
    referencing new table as new_rows for each statement execute function account_index_tally_change();
create trigger account_index_tally_update after update on account_index
    referencing old table as old_rows new table as new_rows for each statement execute function account_index_tally_change();
create trigger account_index_tally_delete after delete on account_index
    referencing old table as old_rows for each statement execute function account_index_tally_change();

create trigger account_index_tally_truncate after truncate on account_index
    for each statement execute function account_index_tally_change();

create trigger admin_user_index_tally_insert after insert on admin_user_index
    referencing new table as new_rows for each statement execute function admin_user_index_tally_change();
create trigger admin_user_index_tally_update after update on admin_user_index
    referencing old table as old_rows new table as new_rows for each statement execute function admin_user_index_tally_change();
create trigger admin_user_index_tally_delete after delete on admin_user_index
    referencing old table as old_rows for each statement execute function admin_user_index_tally_change();
create trigger admin_user_index_tally_truncate after truncate on admin_user_index
    for each statement execute function admin_user_index_tally_change();
