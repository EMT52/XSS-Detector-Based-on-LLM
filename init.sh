#!/usr/bin/env bash
# Start the prepared environment, then open an ordinary interactive shell.
set -euo pipefail
project_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$project_root"
if ! command -v docker >/dev/null 2>&1; then
    printf '请先安装 Docker 和 Compose；Windows 请从启用了 Docker Desktop 集成的 WSL 终端运行。\n' >&2
    exit 1
fi
if [ "${1:-}" = '--pull' ]; then
    docker pull "${XSS_BASE_IMAGE:-ghcr.io/emt52/xss-detector-based-on-llm:latest}"
    docker compose build lab
    shift
fi
docker compose up -d --no-build --wait --wait-timeout 180 lab
printf '\n即将进入容器 Bash：代码目录 /workspace/XSS。\n'
printf '可直接使用 cd、python、php、java 等命令；exit 只退出终端，环境继续运行。\n\n'
compose_exec=(docker compose exec --user xss --workdir /workspace/XSS)
if command -v powershell.exe >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    exec python3 scripts/prepare_notification.py "${compose_exec[@]}" \
        --env XSS_PREPARE_NOTIFICATION_SOCKET lab bash "$@"
fi
exec "${compose_exec[@]}" lab bash "$@"
