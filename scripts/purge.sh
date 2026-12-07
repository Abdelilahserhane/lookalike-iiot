#!/bin/bash
# Deletes from the VPS the files that were archived AND verified (called by scripts/archive-nas.sh).
# Standard input: "sha256 <space> relative path", one line per file.
# Safeguards: only captures/pret/*, runs/truth/process_truth_* and runs/routeur/parefeu_*
# are accepted, and the
# file is deleted only if its current SHA-256 equals the one verified on the NAS.
set -euo pipefail
BASE="${BASE:-/srv/iiot}"
cd "$BASE"
n=0; refus=0
while read -r sha f; do
  sha="${sha%$'\r'}"; f="${f%$'\r'}"        # Windows line endings
  [[ -n "${f:-}" ]] || continue
  if [[ ! "$f" =~ ^(captures/pret/[A-Za-z0-9_.-]+\.(pcap|flows\.csv|zeek\.tar\.gz)|runs/truth/process_truth_[0-9]{8}T[0-9]{2}\.jsonl|runs/routeur/parefeu_[0-9]{8}\.jsonl)$ ]]; then
    echo "REFUSED (path): $f"; refus=$((refus+1)); continue
  fi
  [[ -e "$f" ]] || continue
  if [[ "$(sha256sum "$f" | cut -d' ' -f1)" != "$sha" ]]; then
    echo "REFUSED (digest): $f"; refus=$((refus+1)); continue
  fi
  rm -f -- "$f" "$f.sha256"
  n=$((n+1))
done
echo "purge: $n file(s) deleted, $refus refused"
