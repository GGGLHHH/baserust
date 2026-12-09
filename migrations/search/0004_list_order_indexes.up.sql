-- 账号目录 / 成员索引的默认列表是 ORDER BY created_at DESC NULLS LAST, user_id DESC。原来的索引是 (created_at) 升序,
-- 倒着扫出来是 NULLS FIRST,和查询要的顺序对不上 → 每一页都要把全部行排一遍。换成和查询同形状的。
-- (升序列表 created_at ASC NULLS LAST 是普通 btree 正着扫的顺序,和 DESC NULLS LAST 不是互为倒序,用不上这个索引;
--  它不是默认视图,不为它再建一个。)
drop index account_index_created_at_idx;
create index account_index_created_idx on account_index (created_at desc nulls last, user_id desc);

drop index admin_user_index_tenant_created_idx;
create index admin_user_index_tenant_created_idx
    on admin_user_index (tenant_id, created_at desc nulls last, user_id desc);

-- 和主键重复(btree 正反都能扫),白白让每次写入多维护一个索引。
drop index auth_event_id_idx;
