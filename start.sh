#!/bin/sh
# llm-rate-limit-proxy 手动启动脚本（杀旧实例 → 按配置启动）
# 用法:  ./start.sh                       # 按 ~/.llm-rate-limit-proxy/.env 启动
#        PORT=9000 ./start.sh             # 命令行覆盖（优先级最高）
#
# ⚠️ 已安装 launchd 常驻服务（com.ziwukun.llm-rate-limit-proxy）后请勿用本脚本：
#    launchd 的 KeepAlive 会和你抢进程。改用:
#      重启: ./restart.sh
#      停止: launchctl bootout gui/$(id -u)/com.ziwukun.llm-rate-limit-proxy
cd "$(dirname "$0")" || exit 1
. ./env.sh

pkill -f "target/release/llm-rate-limit-proxy" 2>/dev/null
sleep 1

PORT="$PORT" HOST="$HOST" DATA_DIR="$DATA_DIR" \
  nohup ./target/release/llm-rate-limit-proxy >> "$DATA_DIR/server.log" 2>&1 &
NEWPID=$!
sleep 2
if kill -0 "$NEWPID" 2>/dev/null && curl -fsS "http://$HOST:$PORT/health" >/dev/null 2>&1; then
  echo "✅ 已启动: http://$HOST:$PORT (pid $NEWPID, DATA_DIR=$DATA_DIR)"
else
  echo "❌ 启动失败，查看日志: tail -20 $DATA_DIR/server.log"
  exit 1
fi
