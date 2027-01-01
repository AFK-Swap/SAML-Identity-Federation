#!/usr/bin/env bash
# Record only traffic for the local SSO demonstration.
set -euo pipefail
cd -- "$(dirname -- "$0")"
if ! command -v tcpdump >/dev/null; then
    echo "Install the capture tools with sudo apt-get install tcpdump wireshark" >&2
    exit 1
fi
umask 077
mkdir -p .lab/captures
file=".lab/captures/sso-$(date +%Y%m%d-%H%M%S).pcap"
echo "Start a fresh login, open the library, then press Ctrl+C here."
echo "Capture file is $file"
sudo tcpdump -i lo -s 0 -U -w - 'tcp port 443 and (host 127.0.0.10 or host 127.0.0.11)' >"$file"
