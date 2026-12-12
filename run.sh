#!/usr/bin/env bash
# 저장된 보고서로 대시보드를 시작한다.
set -e
cd "$(dirname "$0")"
if [[ $# -eq 0 ]]; then
  python3 pipeline.py --init-demo
elif [[ $# -eq 1 && $1 == --rebuild-demo ]]; then
  python3 scripts/generate_synthetic.py
  python3 pipeline.py
  python3 scripts/verify_demo.py
else
  echo "사용법: ./run.sh [--rebuild-demo]" >&2
  exit 2
fi
echo ""
echo "대시보드: http://127.0.0.1:8000  (Ctrl+C 로 종료)"
exec python3 -m uvicorn api.server:app --host 127.0.0.1 --port 8000
