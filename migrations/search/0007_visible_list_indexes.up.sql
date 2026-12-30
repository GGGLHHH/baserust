-- 列表索引换成「只收看得见的行」的部分索引,并补齐各排序键的两个方向。
--
-- 列表和 count 的起手条件都是「username is not null and not deleted」(成员再加 not removed),原来的索引不带它:
-- 每读一条索引都要回表看一眼这行算不算数,翻到第几万页、数总数时等于把整张宽表读一遍。带上条件之后,翻页只在索引里走
-- (index-only),取到这一页的主键再回表取整行。
--
-- 方向:查询恒为 NULLS LAST(升降序都是),可空列的升序和降序不互为倒序,要各建一个;username 在看得见的行里恒非空,
-- 查询对它不写 NULLS LAST(见 pg_search_index_repo.rs 的 sort_key),一个索引正反两用。
-- 0004 / 0005 曾经只建默认方向(「升序不是默认视图」);数据量上来后点一次表头就是把全部账号排一遍
-- (100 万账号 0.2~0.5 秒),所以这里补上。字符串列用 "C" 排序规则,和查询一致。

drop index account_index_created_idx;
drop index account_index_account_updated_idx;
create index account_index_created_desc_idx on account_index (created_at desc nulls last, user_id desc)
    where username is not null and not deleted;
create index account_index_created_asc_idx on account_index (created_at, user_id)
    where username is not null and not deleted;
create index account_index_account_updated_desc_idx on account_index (account_updated_at desc nulls last, user_id desc)
    where username is not null and not deleted;
create index account_index_account_updated_asc_idx on account_index (account_updated_at, user_id)
    where username is not null and not deleted;
create index account_index_username_idx on account_index (username collate "C", user_id)
    where username is not null and not deleted;
create index account_index_email_desc_idx on account_index (email collate "C" desc nulls last, user_id desc)
    where username is not null and not deleted;
create index account_index_email_asc_idx on account_index (email collate "C", user_id)
    where username is not null and not deleted;
create index account_index_display_name_desc_idx on account_index (display_name collate "C" desc nulls last, user_id desc)
    where username is not null and not deleted;
create index account_index_display_name_asc_idx on account_index (display_name collate "C", user_id)
    where username is not null and not deleted;

drop index admin_user_index_tenant_created_idx;
drop index admin_user_index_tenant_added_idx;
create index admin_user_index_tenant_created_desc_idx on admin_user_index (tenant_id, created_at desc nulls last, user_id desc)
    where username is not null and not deleted and not removed;
create index admin_user_index_tenant_created_asc_idx on admin_user_index (tenant_id, created_at, user_id)
    where username is not null and not deleted and not removed;
create index admin_user_index_tenant_added_desc_idx on admin_user_index (tenant_id, added_at desc nulls last, user_id desc)
    where username is not null and not deleted and not removed;
create index admin_user_index_tenant_added_asc_idx on admin_user_index (tenant_id, added_at, user_id)
    where username is not null and not deleted and not removed;

-- 没有查询用得上:成员索引开了 RLS,数组重叠 && 不是 leakproof,规划器不会拿它当索引条件;
-- 平台角色的过滤都在 account_index 上(account_index_roles_idx 留着)。
drop index admin_user_index_roles_idx;

analyze account_index;
analyze admin_user_index;
