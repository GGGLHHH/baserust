-- 没有 read:all 的用户只能看自己创建的:WHERE tenant_id = $1 AND created_by = $2 AND deleted_at IS NULL ORDER BY id。
-- 只有 (tenant_id, id) 时要顺着整个租户的行逐条过滤 created_by,计数更是扫完全租户。
create index widgets_alive_owner_id_idx
    on widgets (tenant_id, created_by, id desc) where deleted_at is null;
