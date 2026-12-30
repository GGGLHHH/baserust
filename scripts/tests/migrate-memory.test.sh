#!/usr/bin/env bash
# migrate-all.sh 的 PG_MIGRATE_MEM:设了才给迁移的连接带内存参数;PG_EXTRA_ARGS 里已经写了的那一项不带(连接参数会压过它)。
#   bash scripts/tests/migrate-memory.test.sh        sqlx 换成桩(把收到的 PGOPTIONS 打出来),不连数据库
set -euo pipefail
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/migrate-all.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/migrations/app"
touch "$WORK/migrations/app/0001_x.up.sql"
printf '#!/bin/sh\necho "options:${PGOPTIONS-没有}"\n' >"$WORK/bin/sqlx"
chmod +x "$WORK/bin/sqlx"
cd "$WORK"

fails=0
check() { # $1=说明 $2=期望的 PGOPTIONS 其余=环境变量 K=V
  local name="$1" want="$2" got
  shift 2
  got="$(env -u PGOPTIONS PATH="$WORK/bin:$PATH" "$@" sh "$SCRIPT" run app | sed -n 's/^options://p')"
  if [ "$want" = "$got" ]; then echo "  ok   $name"; else echo "  FAIL $name:期望 [$want],实际 [$got]"; fails=$((fails + 1)); fi
}
check "都没设:什么都不带" 没有 A=1
check "设成空的:同没设" 没有 PG_MIGRATE_MEM=
check "只设 PG_EXTRA_ARGS:不带" 没有 "PG_EXTRA_ARGS=-c maintenance_work_mem=1GB"
check "设了 PG_MIGRATE_MEM" " -c maintenance_work_mem=512MB -c max_parallel_maintenance_workers=4" PG_MIGRATE_MEM=512MB
check "PG_EXTRA_ARGS 里是别的参数:照带" " -c maintenance_work_mem=512MB -c max_parallel_maintenance_workers=4" \
  PG_MIGRATE_MEM=512MB "PG_EXTRA_ARGS=-c work_mem=16MB"
check "PG_EXTRA_ARGS 里有其中一项:只带另一项" " -c max_parallel_maintenance_workers=4" \
  PG_MIGRATE_MEM=512MB "PG_EXTRA_ARGS=-c work_mem=16MB -c maintenance_work_mem=1GB"
check "另一种写法(--maintenance-work-mem)也认" " -c max_parallel_maintenance_workers=4" \
  PG_MIGRATE_MEM=512MB "PG_EXTRA_ARGS=--maintenance-work-mem=1GB"
check "两项都有:什么都不带" 没有 \
  PG_MIGRATE_MEM=512MB "PG_EXTRA_ARGS=-c maintenance_work_mem=1GB -c max_parallel_maintenance_workers=8"

if [ "$fails" -gt 0 ]; then echo "❌ $fails 项不通过"; exit 1; fi
echo "✅ 全部通过"
