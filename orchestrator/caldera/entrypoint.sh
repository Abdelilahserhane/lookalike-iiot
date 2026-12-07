#!/bin/sh
# Entry point of the Caldera testbed image: derives the testbed configuration from the conf/default.yml of
# the image (all required fields already present) by overriding ONLY the keys, then starts
# Caldera HEADLESS. The API key comes from the environment (never written in the repository).
# Isolated testbed without Internet: fixed keys accepted (driven by the orchestrator).
set -eu
cd /usr/src/app

: "${CALDERA_API_KEY:?CALDERA_API_KEY manquant (à définir dans testbed/.env)}"

cp conf/default.yml conf/banc.yml
sed -i "s/^api_key_red:.*/api_key_red: ${CALDERA_API_KEY}/"      conf/banc.yml
sed -i "s/^api_key_blue:.*/api_key_blue: ${CALDERA_API_KEY}-b/"  conf/banc.yml
sed -i "s/^encryption_key:.*/encryption_key: ${CALDERA_API_KEY}/" conf/banc.yml
sed -i "s/^crypt_salt:.*/crypt_salt: iiot-banc-c9-sel/"          conf/banc.yml

# -E banc: loads conf/banc.yml; --fresh: empty object store for each campaign (reproducible).
exec python3 server.py -E banc --fresh
