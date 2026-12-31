#!/usr/bin/env bash
# 后台各列表 / 搜索 / 统计在大数据量下的耗时,一行一个接口。先灌数据(scripts/bench/README.md)。
# 用法:scripts/bench/run.sh [服务地址] [并发] [每项秒数] [只跑名字匹配这个正则的]
set -euo pipefail
base="${1:-http://127.0.0.1:8137}" concurrency="${2:-8}" seconds="${3:-3}" only="${4:-.}"
cd "$(dirname "$0")/../.."
cargo build --quiet --release --example loadgen
loadgen="${CARGO_TARGET_DIR:-target}/release/examples/loadgen"

# 名字 | 账号 | 路径
scenarios() {
  local admin=/api/v1/admin auth=/api/v1/admin/auth/auth-events
  cat <<EOF
账号列表 第一页|superadmin|$admin/auth/users?page=1&size=20
账号列表 中间页|superadmin|$admin/auth/users?page=25000&size=20
账号列表 按显示名|superadmin|$admin/auth/users?page=1&size=20&sort_by=display_name&order=asc
账号搜索 少见的词|superadmin|$admin/auth/users?page=1&size=20&q=wilson4321
账号搜索 两个字的中文名|superadmin|$admin/auth/users?page=1&size=20&q=%E7%8E%8B%E8%8A%B3
账号搜索 常见的词|superadmin|$admin/auth/users?page=1&size=20&q=a
成员列表 第一页|admin|$admin/auth/members?page=1&size=20
成员列表 中间页|admin|$admin/auth/members?page=10000&size=20
成员搜索|admin|$admin/auth/members?page=1&size=20&q=smith
登录日志 第一页|superadmin|$auth?page=1&size=20
登录日志 中间页|superadmin|$auth?page=50000&size=20
登录日志 只看失败|superadmin|$auth?page=1&size=20&outcome=failure
登录日志 搜索|superadmin|$auth?page=1&size=20&q=wilson4321
登录统计 7 天|superadmin|$auth/stats?from=2026-12-22T00:00:00Z&to=2026-12-29T00:00:00Z
登录统计 89 天|superadmin|$auth/stats?from=2026-10-02T00:00:00Z&to=2026-12-29T00:00:00Z
widget 列表 第一页|admin|$admin/widgets?page=1&size=20
widget 列表 最后一页|admin|$admin/widgets?page=24000&size=20
监控历史 7 天|owner|$admin/monitoring/history?range=7d
监控历史 30 天|owner|$admin/monitoring/history?range=30d
监控日志 第一页|owner|$admin/monitoring/logs?page=1&size=20
监控日志 搜索|owner|$admin/monitoring/logs?page=1&size=20&q=abcdef
EOF
}

printf '%-10s %-10s %-10s %s\n' 'p50(ms)' 'p95(ms)' '次/秒' 接口
scenarios | grep -E -- "$only" | while IFS='|' read -r name account path; do
  output="$("$loadgen" --base "$base" --scenario get --path "$path" --username "$account" --concurrency "$concurrency" --seconds "$seconds" </dev/null)" || {
    echo "$name 失败" >&2
    continue
  }
  p50="$(sed -n 's/.*p50=\([0-9.]*\).*/\1/p' <<<"$output")"
  p95="$(sed -n 's/.*p95=\([0-9.]*\).*/\1/p' <<<"$output")"
  rate="$(sed -n 's/.*throughput=\([0-9]*\).*/\1/p' <<<"$output")"
  printf '%-10s %-10s %-10s %s\n' "$p50" "$p95" "$rate" "$name"
done
