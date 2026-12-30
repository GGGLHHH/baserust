# 大数据量压测

小库上什么写法都快。列表、搜索、统计有没有走索引、有没有退回去整表数,数据多了才看得出来;这里是复测用的一套:
`seed.sql` 灌数据,`run.sh` 把后台各接口跑一遍、一行一个。改了列表 / 搜索 / 统计的查询,或者怀疑哪里变慢,就跑一次改前、一次改后。

平时防退化靠 `tests/read_amplification.rs`(`just test-pg` 里):它不量时间,只看翻一页读了多少行,CI 上也稳。

## 用法

**只用专用的空库**(脚本发现库里已有上千个账号会拒绝)。下面用开发环境的 Postgres 容器另建一个库:

```bash
export POSTGRES_DB=bench            # 以下几条都对着它,不碰开发库
psql "postgres://baserust:baserust@localhost:5821/postgres" -c 'create database bench'
docker compose exec -e POSTGRES_DB=bench pg bash /docker-entrypoint-initdb.d/00-roles-schemas.sh
docker compose exec -e POSTGRES_DB=bench pg bash /docker-entrypoint-initdb.d/10-tenancy-roles.sh
just migrate
# 起一次服务写好 seed.toml 的账号(五个 *_DB_DATABASE 都指到 bench),另一个终端:
just bench-seed bench               # 100 万账号、300 万登录日志、50 万监控日志,约 5 分钟;要小一点:just bench-seed bench 100000 300000 50000
just bench                          # 默认 http://127.0.0.1:8137、并发 8、每项 3 秒
just bench http://127.0.0.1:8137 8 3 登录   # 只跑名字里带「登录」的
```

服务要用 release 构建(`cargo run --release`)、`RATE_LIMIT_ENABLED=false`。数字只在同一台机器、同样的数据和并发下可比;
机器上别同时跑别的重活。
