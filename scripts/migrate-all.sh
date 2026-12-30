#!/bin/sh
# migrate 容器入口:按 schema 迁移,各 schema 各自独立的 _sqlx_migrations(连接账号的 search_path 落到该 schema)。
# app / content / search 拆了账号(spec §4.4):迁移用 **<schema>_owner**(拥有表;运行时账号只有 DML、建不了表);
# idm / ops 不拆,仍用同名 role。只有 .gitkeep 的空 schema 自动跳过。账号名 / 密码由 compose 注入
# (owner 账号名缺省 = 运行时账号名 + _owner,和 scripts/initdb/10-tenancy-roles.sh 同一套缺省)。
# ponytail: 显式列 schema,加新 schema 加一行。
#
# 用法(compose 里:`docker compose run --rm migrate [子命令] [schema] [sqlx 选项…]`):
#   run(缺省)        应用待执行的迁移;不指名 schema = 全部 schema(容器随栈启动时就是这个)
#   info              列出迁移及各自是否已应用,不应用迁移;不指名 schema = 全部 schema
#                     (全新库上会建出空的台账表 _sqlx_migrations,别的什么都不建)
#   revert <schema>   回滚这一个 schema 最近的一条迁移;必须指名 schema,不会一次回滚全部
# 子命令就是 `sqlx migrate` 的同名子命令,schema 之后的参数原样交给它(如 `--dry-run`、`--target-version <版本>`)。
# 别的子命令、不认识的 schema 都报错退出(退出码 2),不会当成 run 去跑。本地开发另有 `just migrate-<schema>-info` / `-revert`。
set -eu
host="${PG_HOST:-pg}"
port="${PG_PORT:-5432}"
db="${POSTGRES_DB:-baserust}"

# PG_MIGRATE_MEM(可选):建索引能用的内存,只管迁移自己的连接(sqlx 会读 PGOPTIONS)。不设 = 按数据库的设置来。
# 连接参数压得过数据库的启动参数,所以 PG_EXTRA_ARGS 里已经写了的那一项不带。
if [ -n "${PG_MIGRATE_MEM:-}" ]; then
  configured="$(printf '%s' "${PG_EXTRA_ARGS:-}" | tr - _)"   # --maintenance-work-mem=… 是另一种写法
  for option in "maintenance_work_mem=$PG_MIGRATE_MEM" max_parallel_maintenance_workers=4; do
    case "$configured" in *"${option%%=*}"*) ;; *) export PGOPTIONS="${PGOPTIONS:-} -c $option" ;; esac
  done
fi

usage() {
  echo "用法: migrate-all.sh [run|info|revert] [schema] [sqlx 选项…]" >&2
  echo "  run(缺省)/ info 不指名 schema = 全部 schema;revert 必须指名 schema" >&2
}

action="${1:-run}"
if [ "$#" -gt 0 ]; then
  shift
fi
case "$action" in
  run | info | revert) ;;
  *)
    echo "不认识的子命令 '$action'" >&2
    usage
    exit 2
    ;;
esac

# 可选的 schema:子命令后第一个不以 - 开头的参数;再往后的原样交给 sqlx。
only=""
case "${1:-}" in
  "" | -*) ;;
  *)
    only="$1"
    shift
    ;;
esac
if [ "$action" = revert ] && [ -z "$only" ]; then
  echo "revert 必须指名 schema(只回滚这一个 schema 最近的一条迁移)" >&2
  usage
  exit 2
fi

known=""
matched=0
migrate_schema() { # $1=schema目录 $2=role $3=password;其余 = 交给 sqlx 的选项
  schema="$1"
  role="$2"
  password="$3"
  shift 3
  known="$known $schema"
  if [ -n "$only" ] && [ "$only" != "$schema" ]; then
    return 0
  fi
  matched=1
  if ! ls "migrations/$schema"/*.sql >/dev/null 2>&1; then
    echo "schema '$schema': 无迁移,跳过"
    return 0
  fi
  echo "schema '$schema': 以 role '$role' 执行 sqlx migrate $action"
  sqlx migrate "$action" --source "migrations/$schema" \
    --database-url "postgres://$role:$password@$host:$port/$db?sslmode=disable" "$@"
}

migrate_schema app "${APP_DB_OWNER_USER:-${APP_DB_USER:-app}_owner}" "${APP_DB_OWNER_PASSWORD:-pwd}" "$@"
migrate_schema idm "${IDM_DB_USER:-idm}" "${IDM_DB_PASSWORD:-pwd}" "$@"
migrate_schema content "${CONTENT_DB_OWNER_USER:-${CONTENT_DB_USER:-content}_owner}" "${CONTENT_DB_OWNER_PASSWORD:-pwd}" "$@"
migrate_schema search "${SEARCH_DB_OWNER_USER:-${SEARCH_DB_USER:-search}_owner}" "${SEARCH_DB_OWNER_PASSWORD:-pwd}" "$@"
migrate_schema ops "${OPS_DB_USER:-ops}" "${OPS_DB_PASSWORD:-pwd}" "$@"

if [ "$matched" = 0 ]; then
  echo "不认识的 schema '$only'(可选:$known)" >&2
  usage
  exit 2
fi
