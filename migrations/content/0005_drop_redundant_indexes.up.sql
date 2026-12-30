-- 删掉 4 个多余的索引:每次上传少写 4 条索引项(11 → 7)。
--
-- 它们不是没人用 —— 规划器在代价相同的几个索引里会挑到它们 —— 而是**每个都有等价的替代**:删掉后同一批查询改走右边那个,
-- 估算代价和读的块数都一样(30 万行实测)。
--
--   content_alive_id_idx         content (id desc) where 存活               → content_pkey (id)
--   object_content_alive_idx     object (content_id) where 存活             → object_tenant_content_alive_idx (tenant_id, content_id)
--   content_metadata_tenant_idx  content_metadata (tenant_id, content_id)   → content_metadata_pkey (content_id)
--   object_metadata_tenant_idx   object_metadata (tenant_id, object_id)     → object_metadata_pkey (object_id)
--
-- 前提是查询**既带作用域条件**(tenant_id = … / tenant_id is null)**又带 id**,仓储里原来走这 4 个索引的 SQL 都是。
-- 应用自己写的 SQL 缺一样就会变成全表扫:
--
--   不带租户条件,直接按 object.content_id 查存活对象:原来走 object_content_alive_idx。给它补上作用域条件。
--   只带租户条件、不带 id(按租户统计、导出、清理元数据):原来走 content_metadata_tenant_idx / object_metadata_tenant_idx,
--   删掉后没有替代。写这份迁移时各仓库都没有这种 SQL;要加的话先把对应的索引建回来。
drop index if exists content_alive_id_idx;
drop index if exists object_content_alive_idx;
drop index if exists content_metadata_tenant_idx;
drop index if exists object_metadata_tenant_idx;
