#!/bin/bash
# Start of a testbed OpenPLC PLC.
# Credentials of the web interface (port 8080, engineering workstation):
#   OPENPLC_USER / OPENPLC_PASSWORD (testbed .env file, never in Git).
set -euo pipefail
cd /workdir/webserver

python3 - <<'EOF'
import os, sqlite3
user = os.environ.get("OPENPLC_USER", "openplc")
pwd = os.environ.get("OPENPLC_PASSWORD", "openplc")
if pwd == "openplc":
    print("ATTENTION : mot de passe OpenPLC par défaut (définir OPENPLC_PASSWORD dans .env)")
db = sqlite3.connect("openplc.db")
with db:
    db.execute("UPDATE Users SET username = ?, password = ? WHERE user_id = "
               "(SELECT MIN(user_id) FROM Users)", (user, pwd))
db.close()
EOF

exec /workdir/.venv/bin/python3 webserver.py
