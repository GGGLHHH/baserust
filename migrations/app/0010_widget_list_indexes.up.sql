-- widget 列表的每一种看法都有一条同形状的索引:两个排序字段 × 看全组织 / 只看自己建的。升序降序共用一条,倒着扫就是。
--
-- 默认列表按 created_at 排,原来没有一条索引带它(0006 注释里说 widgets_alive_id_idx 也服务 offset,其实只有 cursor
-- 按 id 排):每翻一页都把本组织的行全取出来排一遍再扔掉,50 万行时单独跑 40 毫秒,几个人同时翻就是几百毫秒。
--
-- 形状的规矩,照抄时别打乱:等值条件(tenant_id、created_by)在前,排序键在中,id 兜底在后,方向与它一致;谓词和查询里的
-- deleted_at is null 一字不差(查询里写字面量,绑定成参数就用不上部分索引)。这样只取 id 时整条查询都在索引里完成
-- (index-only),深翻页靠的就是它。
--
-- 代价:100 万行多占 50 ~ 110 MB 一条;一次写一行多花几微秒,看不出来,一次写几万行的批量任务会慢到 1.5 ~ 2 倍,主要是后两条
-- (落点按人分散)。换来的是一个人名下有几万行时,TA 自己的列表从几十毫秒到不足 0.1 毫秒。没有「只看自己建的」这种看法、
-- 或者每人只会有几百行的模块,不用抄后两条。
--
-- 建索引期间挡住 widgets 的写入(100 万行约 2 秒),读不受影响。等锁最多 5 秒,等不到就整个回滚,再跑一次就行。
set local lock_timeout = '5s';

create index widgets_alive_created_id_idx
    on widgets (tenant_id, created_at desc, id desc) where deleted_at is null;
create index widgets_alive_owner_created_id_idx
    on widgets (tenant_id, created_by, created_at desc, id desc) where deleted_at is null;
create index widgets_alive_owner_name_id_idx
    on widgets (tenant_id, created_by, name collate "C", id) where deleted_at is null;
