-- 压测数据:往一个**专用的空库**里灌百万级的账号、成员、登录日志、widget 和监控历史。
--
-- 小库上什么写法都快,列表 / 搜索 / 统计有没有走索引、有没有退回去整表数,只有数据多了才看得出来。
-- 用法见 scripts/bench/README.md(`just bench-seed`)。以超级用户跑;要先跑完全部迁移、起过一次服务(写好 seed.toml 的账号)。
--
-- 量由变量定:users(账号,也是 widget 和会话的数量)、events(登录日志)、logs(监控日志)。
-- 分布照真实的样子造:一个大组织占四成账号、其余散在 999 个小组织;登录日志按会话成串(同一个 ip 每 3 分钟续期一次),
-- 另有约 14% 是散乱来源的登录失败。固定的时间基准,重复灌出来的数据一样。
\set ON_ERROR_STOP on
\timing on
set synchronous_commit = off;
set maintenance_work_mem = '512MB';
set work_mem = '256MB';
-- 触发器照常跑:计数表和汇总表跟着一起写。

do $$
begin
    if (select count(*) from idm.users) > 1000 then
        raise exception '这个库里已经有 % 个账号:压测数据只许灌进专用的空库', (select count(*) from idm.users);
    end if;
end $$;

create schema bench;
create function bench.id(moment timestamptz, number bigint) returns uuid
language sql immutable parallel safe as $$
    select (lpad(to_hex((extract(epoch from moment) * 1000)::bigint), 12, '0') || '7' || substr(digest, 1, 3)
            || substr('89ab', 1 + (number % 4)::int, 1) || substr(digest, 4, 15))::uuid
    from (select md5(number::text) as digest) hashed
$$;

create unlogged table bench.tenants as
select number, case when number = 0 then '00000000-0000-0000-0000-000000000001'::uuid
                    else bench.id(timestamptz '2025-11-01' + number * interval '1 hour', 90000000 + number) end as id
from generate_series(0, 999) number;

create unlogged table bench.accounts as
select number, bench.id(moment, number) as id,
       first.names[1 + number % 20] || '.' || last.names[1 + number / 20 % 25] || number as username,
       case when number % 3 = 0 then initcap(first.names[1 + number % 20]) || ' ' || initcap(last.names[1 + number / 20 % 25])
            else surname.names[1 + number % 25] || given.names[1 + number / 25 % 20] end as display_name,
       case when number % 10 < 7 then first.names[1 + number % 20] || number || '@example' || number % 5 || '.com' end as email,
       moment as created_at, number % 100 = 99 as deleted,
       case when number % 10 < 4 then 0 else 1 + (number * 7919::bigint % 999)::int end as tenant
from generate_series(1, :users) number
cross join lateral (select timestamptz '2026-12-30' - interval '365 days' + number * (interval '365 days' / :users) as moment) m
cross join (select array['james','mary','john','linda','robert','susan','michael','karen','william','lisa','david','nancy','richard',
                         'betty','joseph','helen','thomas','sandra','charles','donna'] as names) first
cross join (select array['smith','johnson','williams','brown','jones','garcia','miller','davis','wilson','moore','taylor','anderson',
                         'jackson','white','harris','martin','thompson','young','king','wright','lopez','hill','scott','green','adams'] as names) last
cross join (select array['王','李','张','刘','陈','杨','黄','赵','周','吴','徐','孙','胡','朱','高','林','何','郭','马','罗','梁','宋','郑','谢','韩'] as names) surname
cross join (select array['伟','芳','娜','敏','静','丽','强','磊','军','洋','勇','艳','杰','娟','涛','明','秀英','建国','志强','浩然'] as names) given;
alter table bench.accounts add primary key (number);

insert into idm.tenants (id, slug, name, status, created_at, updated_at)
select id, 'bench-' || number, '组织 ' || number, 'active', now(), now() from bench.tenants where number > 0;
insert into idm.users (id, username, email, email_verified, created_at, updated_at, deleted_at, quick_signup, username_changes)
select id, username, email, false, created_at, created_at, case when deleted then created_at end, false, 0 from bench.accounts;
insert into idm.tenant_members (tenant_id, user_id, status, added_at)
select tenants.id, accounts.id, 'active', accounts.created_at
from bench.accounts join bench.tenants on tenants.number = accounts.tenant;
insert into idm.member_roles (tenant_id, user_id, role_id, granted_at)
select tenants.id, accounts.id, roles.id, accounts.created_at
from bench.accounts join bench.tenants on tenants.number = accounts.tenant join idm.roles on roles.name = 'user';

insert into app.profiles (user_id, display_name, created_at, updated_at)
select id, display_name, created_at, created_at from bench.accounts;
insert into app.widgets (id, name, created_by, created_at, updated_at, deleted_at, tenant_id)
select bench.id(accounts.created_at, 30000000 + accounts.number), 'widget-' || lpad(accounts.number::text, 8, '0'), owners.id::text,
       accounts.created_at, accounts.created_at, case when accounts.number % 33 = 5 then now() end, tenants.id
from bench.accounts
join bench.tenants on tenants.number = case when accounts.number % 2 = 0 then 0 else 1 + accounts.number % 999 end
join bench.accounts owners on owners.number = 1 + accounts.number * 31::bigint % least(50000, :users);

insert into search.account_index
    (user_id, username, email, email_verified, display_name, roles, created_at, account_updated_at, deleted, idm_seq, profile_seq)
select id, username, email, false, display_name, '{}', created_at, created_at, deleted, number, number from bench.accounts;
insert into search.admin_user_index
    (tenant_id, user_id, username, email, email_verified, display_name, created_at, deleted, idm_seq, profile_seq, roles, status,
     removed, member_seq, added_at)
select tenants.id, accounts.id, username, email, false, display_name, created_at, deleted, accounts.number, accounts.number,
       '{user}', 'active', false, accounts.number, created_at
from bench.accounts join bench.tenants on tenants.number = accounts.tenant;

insert into search.auth_event
    (id, event_type, occurred_at, channel, auth_method, user_id, identifier_attempted, actor, outcome, failure_reason, ip,
     request_id, event_seq, tenant_id)
select bench.id(moment, 40000000 + event),
       case when noise then 'auth.login_failed' when event % 40 = 0 then 'auth.login_succeeded'
            when event % 40 = 39 then 'auth.logged_out' else 'auth.refreshed' end,
       moment, 'public', 'password', case when noise and event % 3 = 0 then null else accounts.id end,
       case when noise or event % 40 = 0 then accounts.username end, accounts.username,
       case when noise then 'failure' else 'success' end, case when noise then 'bad_password' end,
       case when noise then ('45.' || event % 30 || '.' || event % 100 || '.7')::inet
            else ('10.' || accounts.number % 200 || '.' || accounts.number / 200 % 250 || '.' || 1 + accounts.number / 50000 % 250)::inet end,
       'bench-' || event, -event, tenants.id
from generate_series(1, :events) event
cross join lateral (select event / 40 as session, event % 7 = 0 as noise) shape
cross join lateral (
    select timestamptz '2026-12-30' - interval '89 days' + session * (interval '89 days' / (:events / 40))
           + event % 40 * interval '3 minutes' + event % 60000 * interval '1 millisecond' as moment) m
join bench.accounts on accounts.number = 1 + session * 7919::bigint % :users
join bench.tenants on tenants.number = accounts.tenant;

insert into ops.metric_minute
select instance, date_trunc('minute', now()) - number * interval '1 minute', 600, 10, 1, buckets, 1200, buckets, 5, 0, 5, 0, 8, 4, 10, 3, 0,
       200000000, 20
from generate_series(1, 21600) number, (values ('app'), ('idm')) instances (instance),
     (select array_agg(slot * 7::bigint) as buckets from generate_series(1, 14) slot) histogram;
insert into ops.metric_hour
select instance, date_trunc('hour', now()) - number * interval '1 hour', 36000, 600, 60, buckets, 72000, buckets, 300, 0, 300, 0, 8, 4, 10, 3,
       0, 200000000, 20
from generate_series(1, 9490) number, (values ('app'), ('idm')) instances (instance),
     (select array_agg(slot * 400::bigint) as buckets from generate_series(1, 14) slot) histogram;
insert into ops.route_hour
select instance, date_trunc('hour', now()) - number * interval '1 hour', 'GET', '/api/v1/r' || route, 600, 10, 1, buckets
from generate_series(1, 719) number, generate_series(1, 60) route, (values ('app'), ('idm')) instances (instance),
     (select array_agg(slot * 7::bigint) as buckets from generate_series(1, 14) slot) histogram;
insert into ops.db_op_hour
select instance, date_trunc('hour', now()) - number * interval '1 hour', 'pg.t.op' || operation, 600, buckets
from generate_series(1, 719) number, generate_series(1, 80) operation, (values ('app'), ('idm')) instances (instance),
     (select array_agg(slot * 7::bigint) as buckets from generate_series(1, 14) slot) histogram;
insert into ops.log_record (ts, instance, severity, target, body, request_id, method, route, status, duration_ms, attributes, service)
select now() - number * interval '2.5 seconds', case when number % 2 = 0 then 'app' else 'idm' end,
       case when number % 5 = 0 then 'ERROR' else 'WARN' end, 'baserust::http', 'slow request ' || md5(number::text), 'bench-' || number,
       'GET', '/api/v1/r' || number % 60, 200, 800 + number % 1000, '{}', case when number % 10 = 0 then 'web' else 'app' end
from generate_series(1, :logs) number;

drop schema bench cascade;
vacuum analyze;
