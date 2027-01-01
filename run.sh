#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
if [[ ! -x .venv/bin/python || ! -f .lab/ready ]]; then
    echo "Run bash setup.sh first." >&2
    exit 1
fi
echo "Open https://sp.example.com/service1 in the lab browser. Press Ctrl+C here to stop."
if (( $(cat /proc/sys/net/ipv4/ip_unprivileged_port_start) > 443 )); then
    echo "Kali needs sudo to open port 443. Both apps then run as your normal user."
    exec sudo /usr/bin/python3 -I -S scripts/launch.py
fi
exec /usr/bin/python3 -I -S scripts/launch.py
