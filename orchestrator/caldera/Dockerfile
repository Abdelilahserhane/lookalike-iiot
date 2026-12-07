# Testbed image of MITRE Caldera 5.3.0 (adversary emulation): campaign C9.
# FROM the FIXED Caldera base image, built by tools/vps/build-image-caldera.sh.
# HEADLESS start, driven only through the v2 API (no published port). The testbed configuration
# is derived at start (entrypoint) from the conf/default.yml of the image; the API key
# is read from the environment (never written in the repository).
#   curl       : query the API through `docker compose exec`
#   golang-go  : on-demand compilation of the sandcat agent
FROM iiot/caldera-base:5.3.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends golang-go curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /usr/src/app
# Warms the Go module cache: allows OFFLINE compilation of the sandcat agent
# on the server side (campaigns run in an internal zone without Internet).
RUN cd plugins/sandcat/gocat && go mod download 2>&1 | tail -3 || true
# ICS abilities + adversary profile of the testbed, loaded by stockpile when Caldera starts.
COPY stockpile/ plugins/stockpile/data/
# Runs an operation through the v2 API from the container (campaign C9).
COPY operation.py /banc/operation.py
COPY entrypoint.sh /banc/entrypoint.sh
RUN chmod +x /banc/entrypoint.sh
ENTRYPOINT ["/banc/entrypoint.sh"]
