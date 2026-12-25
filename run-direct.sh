#!/bin/sh
# launchd 入口：加载 .env 后 exec 二进制。
# exec 让二进制替换当前 shell——launchd 直接跟踪真正的服务进程，KeepAlive 才生效。
# 注意：本脚本不带 pkill/nohup，那些是 start.sh（手动模式）的事。
# credhub 接入变量（LLM_RATE_LIMIT_PROXY_*）经 env.sh 从 .env 读入后 export，
# 这里随 PATH 一起原样传给二进制。
cd "$(dirname "$0")" || exit 1
. ./env.sh
set -- env \
  PORT="$PORT" HOST="$HOST" DATA_DIR="$DATA_DIR" PATH="$PATH"
for k in \
  LLM_RATE_LIMIT_PROXY_OPERATOR_TOKEN \
  LLM_RATE_LIMIT_PROXY_CRED_CLI \
  LLM_RATE_LIMIT_PROXY_CREDHUB_APP \
  LLM_RATE_LIMIT_PROXY_CREDHUB_MODE \
  LLM_RATE_LIMIT_PROXY_CREDHUB_URL \
  LLM_RATE_LIMIT_PROXY_CREDHUB_POLL_MS \
  LLM_RATE_LIMIT_PROXY_CREDHUB_DISABLE \
  CREDHUB_APP_TOKEN CREDHUB_ENROLL_TOKEN
do
  eval "v=\${$k+x}"
  [ -n "$v" ] && set -- "$@" "$k=$(eval echo \${$k})"
done
exec "$@" ./target/release/llm-rate-limit-proxy
