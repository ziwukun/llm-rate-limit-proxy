#!/bin/sh
# 共享配置加载片段：被 start.sh / run-direct.sh source（不单独执行）
# 职责：定 DATA_DIR 默认 → 读 $DATA_DIR/.env（仅补齐未显式设置的键）→ 定 PORT/HOST 默认
# source 后可用: PORT HOST DATA_DIR 以及（如在 .env 设置）credhub 接入变量
# 优先级: 调用方已显式设置的 env > $DATA_DIR/.env > 内置默认(8000 / 127.0.0.1)

DATA_DIR="${DATA_DIR:-$HOME/.llm-rate-limit-proxy}"
mkdir -p "$DATA_DIR" 2>/dev/null

if [ -f "$DATA_DIR/.env" ]; then
  _cr=$(printf '\r')
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%"$_cr"}"
    line="${line#"${line%%[![:space:]]*}"}"   # 去行首空白
    case "$line" in ''|\#*) continue ;; esac
    case "$line" in
      PORT=*|HOST=*|DATA_DIR=*|\
      LLM_RATE_LIMIT_PROXY_OPERATOR_TOKEN=*|\
      LLM_RATE_LIMIT_PROXY_CRED_CLI=*|\
      LLM_RATE_LIMIT_PROXY_CREDHUB_APP=*|\
      LLM_RATE_LIMIT_PROXY_CREDHUB_MODE=*|\
      LLM_RATE_LIMIT_PROXY_CREDHUB_URL=*|\
      LLM_RATE_LIMIT_PROXY_CREDHUB_POLL_MS=*|\
      LLM_RATE_LIMIT_PROXY_CREDHUB_DISABLE=*|\
      CREDHUB_APP_TOKEN=*|CREDHUB_ENROLL_TOKEN=*)
        key="${line%%=*}"
        val="${line#*=}"
        case "$val" in
          \"*\") val="${val#\"}"; val="${val%\"}" ;;
          \'*\') val="${val#\'}"; val="${val%\'}" ;;
        esac
        case "$key" in
          PORT|HOST|DATA_DIR|\
          LLM_RATE_LIMIT_PROXY_OPERATOR_TOKEN|\
          LLM_RATE_LIMIT_PROXY_CRED_CLI|\
          LLM_RATE_LIMIT_PROXY_CREDHUB_APP|\
          LLM_RATE_LIMIT_PROXY_CREDHUB_MODE|\
          LLM_RATE_LIMIT_PROXY_CREDHUB_URL|\
          LLM_RATE_LIMIT_PROXY_CREDHUB_POLL_MS|\
          LLM_RATE_LIMIT_PROXY_CREDHUB_DISABLE|\
          CREDHUB_APP_TOKEN|CREDHUB_ENROLL_TOKEN)
            [ -z "$(eval echo \${$key+x})" ] && { eval "$key=\"\$val\""; export "$key"; } ;;
        esac ;;
    esac
  done < "$DATA_DIR/.env"
fi

PORT="${PORT:-8000}"
HOST="${HOST:-127.0.0.1}"
# cred CLI（credhub 消费端）要能被服务进程找到：launchd 不继承 shell PATH，
# Homebrew 的 bin 不在内。cred 是 node shebang，node 也得在同一路径上。
case ":$PATH:" in
  *:/opt/homebrew/bin:*) ;;
  *) [ -d /opt/homebrew/bin ] && PATH="/opt/homebrew/bin:$PATH" && export PATH ;;
esac
mkdir -p "$DATA_DIR" 2>/dev/null
