-- 子串搜索(后台账号列表 / 成员列表 / 登录日志的 q)的索引。
--
-- 查询是大小写不敏感的「包含」:`列 ILIKE '%词%'`。btree 帮不上忙,每次搜索都要把整张表读一遍,而且列表一遍、count 又一遍:
-- 100 万账号实测一次 0.6~1.7 秒,300 万条登录日志 3~4 秒。
--
-- 做法:把每行要搜的列切成「二字组」(相邻两个字符)存进 GIN。一行要包含这个词,就一定包含词里的每个二字组 ——
-- 先用 GIN 找出候选行,再用原来的 ILIKE 逐行复核,所以**结果和原来逐行一致**,索引只负责少读行。
--
-- 不用 pg_trgm:它按三个字符切,两个字的词(中文名多半是两个字)走不了索引;它又是扩展,迁移账号不一定装得上。
-- 单个字的词:非 ASCII 字符(汉字)另存单字,照样走索引;单个 ASCII 字符(「a」)几乎每行都有,不值得存,查询也不加候选条件。

-- 各列的二字组 + 非 ASCII 单字(小写;null 列跳过)。和 ILIKE 用同一个 lower(),候选集不会漏。
-- 会有重复元素:GIN 建索引时自己去重,这里不排。
-- cost 500:一次几微秒,是内置运算符的几百倍。如实告诉规划器,它才不会放着索引不用、逐行去算。
create function search_grams(variadic fields text[]) returns text[]
language plpgsql immutable parallel safe cost 500 as $$
declare
    field text;
    chars text[];
    grams text[] := '{}';
    n int := 0;
begin
    foreach field in array fields loop
        chars := string_to_array(lower(field), null);
        for i in 1..coalesce(cardinality(chars), 0) loop
            if i < cardinality(chars) then
                n := n + 1;
                grams[n] := chars[i] || chars[i + 1];
            end if;
            if octet_length(chars[i]) > 1 then
                n := n + 1;
                grams[n] := chars[i];
            end if;
        end loop;
    end loop;
    return grams;
end $$;

-- 不做成部分索引(「看得见的行」):规划器不采用部分索引上的表达式统计,搜很常见的词时会把命中数估低,选错计划。
-- 成员索引(admin_user_index)开了 RLS,`@>` / ILIKE 不是 leakproof,在它上面建了也用不上:成员搜索先在这里找出候选账号,
-- 再按主键取成员行。
create index account_index_grams_idx on account_index
    using gin (search_grams(username, display_name));

-- 登录日志的 q 搜 actor / identifier_attempted / ip(文本,含掩码,和查询里的 `ip::text` 一致)。
create index auth_event_grams_idx on auth_event
    using gin (search_grams(actor, identifier_attempted, ip::text));

-- 表达式的统计要等 analyze 才有;不等 autovacuum,建完就收集。
analyze account_index;
analyze auth_event;
