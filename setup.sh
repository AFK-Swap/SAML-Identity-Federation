#!/usr/bin/env bash
# Run from the Kali filesystem as your normal user.
set -euo pipefail
cd -- "$(dirname -- "$0")"
if (( EUID == 0 )); then echo "Run bash setup.sh without sudo." >&2; exit 1; fi
umask 077
packages=(python3 python3-venv xmlsec1 libnss3-tools firefox-esr ca-certificates)
missing=()
for pkg in "${packages[@]}"; do
    if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed'; then
        missing+=("$pkg")
    fi
done
if (( ${#missing[@]} )); then
    echo "Installing missing Kali packages: ${missing[*]}"
    sudo apt-get update
    sudo apt-get install -y "${missing[@]}"
fi
bash scripts/prepare.sh
echo "Checking local names. Only missing lab entries will be added."
for entry in '127.0.0.10 idp.example.com' '127.0.0.11 sp.example.com'; do
    read -r ip name <<< "$entry"
    current=$(awk -v n="$name" '{sub(/#.*/, ""); for(i=2;i<=NF;i++) if(tolower($i)==n) print $1}' /etc/hosts | sort -u)
    if [[ -z "$current" ]]; then
        printf '\n%s # CSE722-SSO\n' "$entry" | sudo tee -a /etc/hosts >/dev/null
    elif [[ "$current" != "$ip" ]]; then
        echo "Existing /etc/hosts entry for $name conflicts. See README.md." >&2
        exit 1
    fi
    resolved=$(getent ahostsv4 "$name" | awk 'NR==1 {print $1}')
    [[ "$resolved" == "$ip" ]] || { echo "Check /etc/hosts for $name" >&2; exit 1; }
done
echo "Ready. Run bash run.sh, then bash browser.sh in another terminal."
