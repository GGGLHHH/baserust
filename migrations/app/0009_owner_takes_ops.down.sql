-- 回滚到没有系统所有者的版本:旧版不认识 platform:superadmins(载入 role_permissions 遇到未知权限串会拒绝启动),
-- 也不认识 owner —— 但旧版的 Policy 按角色名原样载入映射,owner 的行留着会让所有者账号在旧版里照样拿到全部平台权限,
-- 成了旧版「superadmin 只有一个」检查看不到的隐形超管。所以一并删掉,再把运维权限还给 superadmin(旧版的默认映射)。
-- idm.user_roles 里的 owner 授予留着:没有映射就不给任何权限;要连同后台列表里的角色标签一起清掉,见 scripts/prod/README.md。
delete from role_permissions
 where role_name = 'owner'
    or permission = 'platform:superadmins';

delete from permissions
 where key = 'platform:superadmins';

insert into role_permissions (role_name, permission, granted_by)
values ('superadmin', 'ops:read', 'system')
on conflict do nothing;
