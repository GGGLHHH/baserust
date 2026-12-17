-- 后台列表按时间排序:平台账号列表按**账号更新时间**排,组织成员列表按**加入时间**排(idm 0.11 起事件带这两个时刻)。
--
-- 1) account_index.account_updated_at:账号最后一次被改的时刻(idm users.updated_at:用户名 / 邮箱等账号行上的字段;
--    改密码、改角色不算)。**不复用表上原有的 updated_at** —— 那一列是投影写入时刻(任何事件落库都会刷新它,
--    含改平台角色、改显示名),语义不同。投影器:user.created 写建号时刻,user.updated 写 payload 的 updated_at
--    (老事件没有就用事件时间);rebuild_search 写 idm 的 updated_at。
-- 2) admin_user_index.added_at:加入该租户的时刻(idm tenant_members.added_at;停用 / 恢复、改角色不动它,
--    移出后再加回算新的加入)。投影器:tenant.member_added 写 payload 的 added_at(老事件没有就用事件时间);
--    rebuild_search 写 idm 的 Membership.added_at。成员行不存账号更新时间(成员列表不按它排)。
--
-- **回填**:两个时刻的源头都在 idm 库(跨 schema,迁移读不到),这里没法回填,存量行两列先是空的(列表上显示空、
-- 排序时排在最后)。升级后跑一次 rebuild_search(本地 `cargo run --bin rebuild_search`;生产用 docker-compose.prod.yml
-- 的 rebuild-search 服务)把它们补上;之后由投影器按事件维护。

alter table account_index add column account_updated_at timestamptz;
alter table admin_user_index add column added_at timestamptz;

-- 排序索引,和 0004 同形状:默认方向 DESC NULLS LAST + user_id 兜底(keyset 的「列 + user_id」越过锚点也走它)。
-- 升序列表 ASC NULLS LAST 不是它的倒序,用不上;不是默认视图,不为它再建一个(同 0004 的取舍)。
create index account_index_account_updated_idx
    on account_index (account_updated_at desc nulls last, user_id desc);
create index admin_user_index_tenant_added_idx
    on admin_user_index (tenant_id, added_at desc nulls last, user_id desc);
