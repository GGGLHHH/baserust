-- 旧头像修复(baserust 的 app::avatar_repair)修到哪了。有这一行 = 全量修过一遍,之后启动只看 checked_at 之后改过的资料,
-- 不再每次把全部头像读出来核对。
--
-- 放在 content、和要修的行同一个库,标记才可靠:
--   · 和修复同一个事务提交,不会「标了没修」;
--   · 跟着同一份备份恢复:恢复到修复之前的备份,标记也没有,会重新全量修;
--   · 回退多租户(0003)之前要先退掉这一条(sqlx 从编号最大的退起):0003 的 down / up 会把头像放回默认租户,标记那时已经不在。
--
-- 编号 09xx:这是 baserust 自己加的,和从 rust-content 拷来的 000x 错开,也不占项目的 1000 起(同 idm/0901)。
create table avatar_repair (
    -- 恒为 true:全表只有一行。
    singleton  boolean     primary key default true check (singleton),
    -- app 库的时钟(profiles.updated_at 用的那个):在它之前改过的资料都核对过了。
    checked_at timestamptz not null
);
