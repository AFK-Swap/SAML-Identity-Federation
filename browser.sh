#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ -f .lab/firefox/cert9.db ]] || { echo "Run bash setup.sh first." >&2; exit 1; }
target=https://sp.example.com/service1
if [[ ${1:-} == --blank ]]; then target=about:blank; fi
exec firefox-esr -no-remote -profile "$PWD/.lab/firefox" "$target"
