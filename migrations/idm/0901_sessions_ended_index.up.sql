-- 会话的保留期清理(infra::table_retention,每小时一次)按失效时刻找过期行。没有索引时,过期的不够一批就要扫完整张表;
-- 每次续期都加一行,表会很大。
-- 编号 09xx:这是 baserust 自己加的,和从 rust-idm 拷来的 000x 错开,也不占项目的 1000 起。
-- if not exists:有的项目先自己加了同名索引(drama 的 idm/1001),同步过来时跳过。
-- 回滚注意:sqlx revert 从编号最大的退起。以后 rust-idm 加了 0006、只想退 0006 时,先退掉的是这一条。

-- 建索引期间登录和续期要等它建完(锁等待上限管不到这段)。会话表很大时先看行数,挑人少的时候部署。
-- 等锁最多 5 秒:建索引期间挡住登录和续期的写入,等不到就整个失败、全部回滚,再跑一次就行。
set local lock_timeout = '5s';

create index if not exists sessions_ended_idx on sessions (least(revoked_at, expires_at));
