#!/bin/bash
# Reruns the confirmatory evaluation of the paper from the dataset record alone and compares the
# outputs with the published results (results-rc1.zip). Runs on any Linux host with Docker, in the
# analysis image (no network, read-only inputs, unprivileged user).
#
#   RECORD=<folder of the downloaded record>  WORK=<empty work folder>  bash scripts/reproduce.sh <step>
#
#   unpack    checks SHA256SUMS of the record (missing pcap files ignored), extracts the four zips
#             into $WORK/record, checks each zip's own SHA256SUMS and every frozen model against the
#             freeze manifest                                                  (about 5-10 min)
#   check     inputs, model digests and columns of the batch against those of each model, no model
#             applied -> $WORK/check                                          (about 5 min)
#   evaluate  applies the frozen models to the cv3 batch, statistics and verdicts -> $WORK/results
#             (refused if the folder exists)                                  (about 15 min with 5 CPUs)
#   compare   every file of results-rc1 against $WORK/results, except journal.json (run times):
#             identical bytes, or identical values in another text form      (about 1 min)
#
# The image holds the code only: the frozen procedure (protocol/) and the partition of the normal pools
# (analysis/v3/partition-pools.json, read for the tails of H4) are mounted from this repository.
# Image: iiot/analyse-ml:public (bash scripts/build-image-analysis.sh), or IMAGE=<name>.
# CPUS (default 5) and MEM (default 12g) bound the container.
set -euo pipefail
export TZ=UTC
REPO="$(cd "$(dirname "$0")/.." && pwd)"
RECORD="${RECORD:?set RECORD to the folder of the downloaded dataset record}"
WORK="${WORK:?set WORK to a work folder}"
IMAGE="${IMAGE:-iiot/analyse-ml:public}"
CPUS="${CPUS:-5}"
MEM="${MEM:-12g}"
R="$WORK/record"
STEP="${1:-}"
stop() { echo "STOP: $*" >&2; exit 3; }
case "$STEP" in unpack|check|evaluate|compare) ;; *) sed -n '2,21p' "$0"; exit 2 ;; esac
command -v docker >/dev/null || stop "docker missing"
docker image inspect "$IMAGE" >/dev/null 2>&1 || stop "image $IMAGE missing (bash scripts/build-image-analysis.sh)"
mkdir -p "$WORK"

run() {   # run <output folder mounted on /out> <python arguments...>
  local O="$1"; shift
  docker run --rm --network none --read-only --tmpfs /tmp:size=4g --cap-drop ALL \
    --security-opt no-new-privileges:true --cpus "$CPUS" --memory "$MEM" --user "$(id -u):$(id -g)" \
    -v "$R:/record:ro" -v "$REPO/protocol:/protocol:ro" -v "$REPO/analysis/v3:/opt/analysis/v3:ro" \
    -v "$O:/out" "$IMAGE" "$@"
}
INPUTS=(--cv3 /record/lookalike-iiot-cv3 --freeze /record/models-methode-v1/models
        --prep /record/lookalike-iiot-cv3/evaluation-inputs --procedure /protocol/RC1-procedure.json --output /out)

case "$STEP" in
unpack)
  [[ -e $R ]] && stop "$R exists (remove it to unpack again)"
  ( cd "$RECORD" && sha256sum --quiet --ignore-missing -c SHA256SUMS ) || stop "record digests not compliant"
  mkdir -p "$R"
  for z in lookalike-iiot-v3-dev lookalike-iiot-cv3 models-methode-v1 results-rc1; do
    [[ -f $RECORD/$z.zip ]] || stop "missing: $RECORD/$z.zip"
    echo "== $z"
    python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$RECORD/$z.zip" "$R"
    [[ $z == models-methode-v1 ]] && continue
    ( cd "$R/$z" && sha256sum --quiet -c SHA256SUMS ) || stop "$z: digests not compliant"
  done
  # frozen models: every file listed in the freeze manifest, byte for byte
  ( cd "$R/models-methode-v1" && grep ' externe:modeles/' manifeste-v1.sha256 \
      | sed 's#  externe:modeles/#  models/#' | sha256sum --quiet -c - ) || stop "models differ from the freeze manifest"
  echo "models: $(grep -c ' externe:modeles/' "$R/models-methode-v1/manifeste-v1.sha256") files checked against the manifest"
  [[ -f $R/lookalike-iiot-cv3/evaluation-inputs/timeline.csv ]] || stop "evaluation-inputs/timeline.csv missing"
  echo "unpack: OK -> $R" ;;
check)
  [[ -d $R/lookalike-iiot-cv3 ]] || stop "run « unpack » first"
  mkdir -p "$WORK/check"
  run "$WORK/check" /opt/analysis/confirmatory_eval.py check "${INPUTS[@]}" ;;
evaluate)
  [[ -f $WORK/check/check.json ]] || stop "run « check » first"
  python3 -c 'import json, sys; sys.exit(1 if json.load(open(sys.argv[1]))["errors"] else 0)' "$WORK/check/check.json" \
    || stop "the check reported errors ($WORK/check/check.json)"
  [[ -e $WORK/results ]] && stop "$WORK/results exists: the models are applied once per folder"
  mkdir -p "$WORK/results"
  echo "== evaluate: start $(date -u +%FT%TZ)"
  run "$WORK/results" /opt/analysis/confirmatory_eval.py evaluate "${INPUTS[@]}" \
    --seed-freeze /record/models-methode-v1/graine-v1.json --dataset-dev /record/lookalike-iiot-v3-dev \
    --engine /record/lookalike-iiot-cv3/evaluation-inputs/timeline.csv --n-jobs "$CPUS"
  echo "== evaluate: end $(date -u +%FT%TZ)" ;;
compare)
  [[ -f $WORK/results/journal.json ]] || stop "run « evaluate » first"
  docker run --rm -i --network none --read-only --user "$(id -u):$(id -g)" -v "$R/results-rc1:/ref:ro" \
    -v "$WORK/results:/new:ro" --entrypoint python "$IMAGE" - <<'PY'
import csv, gzip, io, json, math, sys
from pathlib import Path
ref, new = Path("/ref"), Path("/new")
SKIP = {"SHA256SUMS", "journal.json"}

def text(p):
    b = p.read_bytes()
    return gzip.decompress(b).decode() if p.suffix == ".gz" else b.decode()

def value(x):
    try:
        v = float(x)
        return v if math.isfinite(v) else str(v)
    except (TypeError, ValueError):
        return x

def same(a, b):
    if isinstance(a, float) and isinstance(b, float):
        return a == b or abs(a - b) <= 1e-9 * max(abs(a), abs(b))
    return a == b

def walk(a, b, where, out):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            if k not in a or k not in b:
                out.append(f"{where}/{k}: only in {'results-rc1' if k in a else 'new results'}")
            else:
                walk(a[k], b[k], f"{where}/{k}", out)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"{where}: {len(a)} vs {len(b)} items")
        for i, (x, y) in enumerate(zip(a, b)):
            walk(x, y, f"{where}[{i}]", out)
    elif not same(value(a), value(b)):
        out.append(f"{where}: {a!r} vs {b!r}")

def load(p):
    if p.name.endswith((".csv", ".csv.gz")):
        rows = list(csv.reader(io.StringIO(text(p))))
        return [dict(zip(rows[0], r)) for r in rows[1:]] if rows else []
    if p.suffix == ".json":
        return json.loads(text(p))
    return text(p)

report = {"identical": [], "same_values": [], "different": {}, "missing": []}
for f in sorted(x for x in ref.iterdir() if x.is_file() and x.name not in SKIP):
    g = new / f.name
    if not g.exists():
        report["missing"].append(f.name)
    elif f.read_bytes() == g.read_bytes():
        report["identical"].append(f.name)
    else:
        out = []
        walk(load(f), load(g), f.name, out)
        (report["different"].__setitem__(f.name, out[:10]) if out else report["same_values"].append(f.name))
extra = sorted(x.name for x in new.iterdir() if x.is_file() and not (ref / x.name).exists() and x.name not in SKIP)
print(f"identical: {len(report['identical'])}, same values: {len(report['same_values'])}, "
      f"different: {len(report['different'])}, missing: {len(report['missing'])}")
for k in ("same_values", "missing"):
    if report[k]:
        print(f"{k}: {', '.join(report[k])}")
for k, v in report["different"].items():
    print(f"DIFFERENT {k}:", *v, sep="\n  ")
if extra:
    print(f"not in results-rc1 (not compared): {', '.join(extra)}")
sys.exit(1 if report["different"] or report["missing"] else 0)
PY
  ;;
esac
