#!/bin/sh
# 共享配置加载片段：被 start.sh / run-direct.sh source（不单独执行）
# 职责：定 DATA_DIR 默认 → 读 $DATA_DIR/.env（仅补齐未显式设置的键）→ 定 PORT/HOST 默认
# source 后可用: PORT HOST DATA_DIR TRUST_PROXY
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
      PORT=*|HOST=*|DATA_DIR=*|TRUST_PROXY=*)
        key="${line%%=*}"
        val="${line#*=}"
        case "$val" in
          \"*\") val="${val#\"}"; val="${val%\"}" ;;
          \'*\') val="${val#\'}"; val="${val%\'}" ;;
        esac
        case "$key" in
          PORT)        [ -z "${PORT+x}" ]        && { PORT="$val";        export PORT; } ;;
          HOST)        [ -z "${HOST+x}" ]        && { HOST="$val";        export HOST; } ;;
          DATA_DIR)    [ -z "${DATA_DIR+x}" ]    && { DATA_DIR="$val";    export DATA_DIR; } ;;
          TRUST_PROXY) [ -z "${TRUST_PROXY+x}" ] && { TRUST_PROXY="$val"; export TRUST_PROXY; } ;;
        esac ;;
    esac
  done < "$DATA_DIR/.env"
fi

PORT="${PORT:-8000}"
HOST="${HOST:-127.0.0.1}"
mkdir -p "$DATA_DIR" 2>/dev/null
