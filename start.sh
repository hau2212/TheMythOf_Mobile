#!/usr/bin/env bash
# TheMythOf_Mobile - bản Linux. Chạy: ./start.sh  (menu)  hoặc  ./start.sh auto | setup | resume | check | learn ...
cd "$(dirname "$(readlink -f "$0")")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "Cần python3. Ubuntu/Debian: sudo apt install python3 python3-venv"
  exit 1
fi
exec python3 linux/mobile.py "$@"
