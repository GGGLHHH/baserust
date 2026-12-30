-- 成员索引的列表索引,和 0007 的账号目录同一套做法(部分索引、两个方向)。
--
-- **和 0007 分成两个文件**(各自一个事务):一个事务先后独占两张表,而旧版本的程序还在跑时,成员列表和投影器拿这两张表的先后
-- 正好相反,会互相等死、迁移失败。

drop index admin_user_index_tenant_created_idx;
drop index admin_user_index_tenant_added_idx;
-- 默认列表用的这一个另外带上用户名和显示名:搜成员时在索引里就能逐行判,不回表。成员表开了 RLS,`@>` / ILIKE 不是 leakproof,
-- 规划器不会拿它们当索引条件,所以账号目录那种二字组索引在这张表上用不上;组织再大也只是在索引里走一遍本组织。
create index admin_user_index_tenant_created_desc_idx on admin_user_index (tenant_id, created_at desc nulls last, user_id desc)
    include (username, display_name)
    where username is not null and not deleted and not removed;
create index admin_user_index_tenant_created_asc_idx on admin_user_index (tenant_id, created_at, user_id)
    where username is not null and not deleted and not removed;
create index admin_user_index_tenant_added_desc_idx on admin_user_index (tenant_id, added_at desc nulls last, user_id desc)
    where username is not null and not deleted and not removed;
create index admin_user_index_tenant_added_asc_idx on admin_user_index (tenant_id, added_at, user_id)
    where username is not null and not deleted and not removed;

-- 没有查询用得上(数组重叠 && 也不是 leakproof);平台角色的过滤都在 account_index 上(account_index_roles_idx 留着)。
drop index admin_user_index_roles_idx;

analyze admin_user_index;
