#!/bin/sh
# 重启 llm-rate-limit-proxy（launchd 常驻模式）并等待健康检查通过。
# 用法: ./restart.sh
#
# 配置只在启动时读一次，改了 config.json / .env 后必须重启才生效——本脚本就是干这个的。
# 非 launchd 的手动模式请用 ./start.sh。
set -eu

SERVICE="com.ziwukun.llm-rate-limit-proxy"
cd "$(dirname "$0")" || exit 1
. ./env.sh
CONFIG="$DATA_DIR/config.json"
URL="http://$HOST:$PORT"

# 预检：手改的 config.json 若有 JSON 语法错误，重启会让服务起不来并进入
# KeepAlive 崩溃循环。先拦下来，把解析错误亮给改的人看。
if [ -f "$CONFIG" ] && command -v python3 >/dev/null 2>&1; then
  python3 -I -m json.tool "$CONFIG" >/dev/null 2>&1 || {
    echo "❌ $CONFIG 不是合法 JSON，已取消重启。错误位置:"
    python3 -I -m json.tool "$CONFIG" 2>&1 | tail -5
    exit 1
  }
fi

TARGET="gui/$(id -u)/$SERVICE"
if ! launchctl print "$TARGET" >/dev/null 2>&1; then
  echo "❌ 未找到 launchd 服务 $SERVICE（手动模式请改用: ./start.sh）"
  exit 1
fi

echo "⟳ 重启 $TARGET ..."
launchctl kickstart -k "$TARGET"

# 最多等 20s：正常几秒内就绪；起不来（如 config 校验失败）则超时并贴日志。
i=0
while [ "$i" -lt 20 ]; do
  sleep 1
  if curl -fsS "$URL/health" >/dev/null 2>&1; then
    NEWPID=$(pgrep -f "target/release/llm-rate-limit-proxy" | head -1)
    echo "✅ 已重启并就绪: $URL (pid ${NEWPID:-?}, DATA_DIR=$DATA_DIR)"
    exit 0
  fi
  i=$((i + 1))
done

echo "❌ 重启后 20s 内健康检查未通过，最近日志:"
tail -20 "$DATA_DIR/server.log"
exit 1
