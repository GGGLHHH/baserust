-- 系统所有者(owner,2026-12-17):运维(ops:read,后台「系统监控」)从 superadmin 收回,改为系统所有者独占。
-- 角色的默认权限由启动时的 seed 按 ON CONFLICT DO NOTHING 补进 role_permissions(只补不删),所以已有部署里
-- superadmin → ops:read 这行要在这里删掉;owner → ops:read 由 seed 补上。
delete from role_permissions
 where role_name = 'superadmin'
   and permission = 'ops:read';
