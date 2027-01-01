#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
echo "Testing signatures, encryption and SAML validation..."
.venv/bin/python -W "ignore:Implicitly cleaning up:ResourceWarning:tempfile" -m unittest discover -s tests -p 'test_protocol.py' -v
echo "Testing the running sites over HTTPS..."
.venv/bin/python -m unittest discover -s tests -p 'test_live.py' -v
