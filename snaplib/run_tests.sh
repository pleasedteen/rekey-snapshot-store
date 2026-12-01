#!/usr/bin/env bash
# 一条命令运行全部自带测试（无需独立服务，80 秒内输出可读结果）。
# -I 隔离当前目录与用户站点包；测试文件内部显式指定自身路径，不依赖 cwd。
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -I tests/test_snaplib.py
