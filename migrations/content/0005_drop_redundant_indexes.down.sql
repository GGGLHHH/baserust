-- 原样建回(定义同 0001 / 0003)。
create index content_alive_id_idx on content (id desc) where deleted_at is null;
create index object_content_alive_idx on object (content_id) where deleted_at is null;
create index content_metadata_tenant_idx on content_metadata (tenant_id, content_id);
create index object_metadata_tenant_idx on object_metadata (tenant_id, object_id);
