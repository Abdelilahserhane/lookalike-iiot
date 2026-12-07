#!/usr/bin/env python3
"""Flow extraction (NFStream) of the closed pcap in /captures/pret.

For each <name>.pcap with its .sha256 (closed file) and no <name>.flows.csv yet: computes the
bidirectional flows and writes them next to the pcap.
"""
from __future__ import annotations

import hashlib
import os
import sys
import time
from pathlib import Path

from nfstream import NFStreamer

READY = Path(os.environ.get("CAPTURE_DIR", "/captures")) / "pret"
PERIOD = int(os.environ.get("FLOWS_PERIOD_S", "60"))


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def process_pcap(pcap: Path) -> None:
    out = pcap.with_suffix(".flows.csv")
    tmp = out.with_suffix(".csv.tmp")
    df = NFStreamer(source=str(pcap), statistical_analysis=True,
                    n_dissections=0, n_meters=1).to_pandas()
    df.insert(0, "capture_file", pcap.name)
    df.to_csv(tmp, index=False)
    tmp.rename(out)
    Path(f"{out}.sha256").write_text(f"{sha256(out)}  {out.name}\n")
    print(f"{pcap.name} : {len(df)} flows", flush=True)


def passage() -> int:
    n = 0
    for pcap in sorted(READY.glob("*.pcap")):
        if Path(f"{pcap}.sha256").exists() and not Path(f"{pcap.with_suffix('.flows.csv')}.sha256").exists():
            try:
                process_pcap(pcap)
                n += 1
            except Exception as e:
                print(f"ERROR {pcap.name} : {e}", file=sys.stderr, flush=True)
    return n


if __name__ == "__main__":
    if "--une-fois" in sys.argv:
        passage()
    else:
        print(f"flows: monitoring {READY} every {PERIOD} s", flush=True)
        while True:
            passage()
            time.sleep(PERIOD)
