#!/bin/sh
# launchd 入口：加载 .env 后 exec 二进制。
# 用 exec 让二进制替换当前 shell——launchd 直接跟踪真正的服务进程，KeepAlive 才生效。
# 注意：本脚本不带 pkill/nohup，那些是 start.sh（手动模式）的事。
cd "$(dirname "$0")" || exit 1
. ./env.sh
set -- env PORT="$PORT" HOST="$HOST" DATA_DIR="$DATA_DIR"
[ -n "${TRUST_PROXY+x}" ] && set -- "$@" TRUST_PROXY="$TRUST_PROXY"
exec "$@" ./target/release/llm-rate-limit-proxy
