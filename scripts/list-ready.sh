#!/bin/bash
# Lists the files ready to be archived (called by scripts/archive-nas.sh).
# Output: sha256 <TAB> size <TAB> path relative to BASE, one line per file.
#   - captures/pret/*.pcap, *.flows.csv and *.zeek.tar.gz whose .sha256 exists (closed)
#   - runs/truth/process_truth_*.jsonl of past UTC hours (the current hour is still open)
#   - runs/routeur/parefeu_*.jsonl of past UTC days (firewall log)
set -euo pipefail
BASE="${BASE:-/srv/iiot}"
cd "$BASE"
for s in captures/pret/*.pcap.sha256 captures/pret/*.flows.csv.sha256 captures/pret/*.zeek.tar.gz.sha256; do
  [[ -e "$s" ]] || continue
  f="${s%.sha256}"
  [[ -e "$f" ]] || continue
  printf '%s\t%s\t%s\n' "$(cut -d' ' -f1 "$s")" "$(stat -c %s "$f")" "$f"
done
heure=$(date -u +%Y%m%dT%H)
for f in runs/truth/process_truth_*.jsonl; do
  [[ -e "$f" ]] || continue
  h="${f##*_}"; h="${h%.jsonl}"
  [[ "$h" < "$heure" ]] || continue
  printf '%s\t%s\t%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c %s "$f")" "$f"
done
jour=$(date -u +%Y%m%d)
for f in runs/routeur/parefeu_*.jsonl; do
  [[ -e "$f" ]] || continue
  j="${f##*_}"; j="${j%.jsonl}"
  [[ "$j" < "$jour" ]] || continue
  printf '%s\t%s\t%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c %s "$f")" "$f"
done
