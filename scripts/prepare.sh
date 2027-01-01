#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
umask 077
xmlsec1 --list-transforms 2>&1 | grep 'aes256-gcm' >/dev/null || {
    echo "xmlsec1 with AES-GCM support is required." >&2; exit 1;
}
python3 -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python provision.py
profile="$PWD/.lab/firefox"
mkdir -p "$profile"
if [[ ! -e "$profile/cert9.db" ]]; then
    certutil -N -d "sql:$profile" --empty-password
fi
if ! certutil -L -d "sql:$profile" -n 'Meridian SSO Lab CA' >/dev/null 2>&1; then
    certutil -A -d "sql:$profile" -n 'Meridian SSO Lab CA' -t 'C,,' -i .lab/ca.crt
fi
cat > "$profile/user.js" <<'EOF'
user_pref("network.trr.mode", 5);
user_pref("network.proxy.no_proxies_on", "idp.example.com, sp.example.com, localhost, 127.0.0.1");
user_pref("signon.rememberSignons", false);
user_pref("browser.shell.checkDefaultBrowser", false);
EOF
echo "The CA is trusted only by the dedicated Firefox profile."
