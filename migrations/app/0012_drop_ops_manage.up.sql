-- 批量建站移到了单独的运维项目(#35),权限 ops:manage 跟着没了。旧版启动时把它写进过这两张表(seed 只补不删),
-- 新版载入 role_permissions 遇到不认识的权限会拒绝启动,所以在这里删掉。先删引用它的,再删它。
-- 自己还在用这个权限的派生项目不受影响:启动时的 seed 会按默认映射补回来。
delete from role_permissions
 where permission = 'ops:manage';

delete from permissions
 where key = 'ops:manage';
