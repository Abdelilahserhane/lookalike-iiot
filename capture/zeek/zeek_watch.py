#!/usr/bin/env python3
"""Zeek journals of the closed pcap in /captures/pret.

For each <name>.pcap with its .sha256 (closed file) and no Zeek archive yet: runs Zeek and stores
the journals as <name>.zeek.tar.gz.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

READY = Path(os.environ.get("CAPTURE_DIR", "/captures")) / "pret"
PERIOD = int(os.environ.get("ZEEK_PERIOD_S", "60"))
POLICY = os.environ.get("ZEEK_POLITIQUE", "/opt/iiot/iiot.zeek")


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def process_pcap(pcap: Path) -> None:
    base = pcap.name[: -len(".pcap")]
    out = READY / f"{base}.zeek.tar.gz"
    with tempfile.TemporaryDirectory(prefix="zeek-") as d:
        r = subprocess.run(["zeek", "-C", "-r", str(pcap), POLICY], cwd=d,
                           capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip()[-500:])
        logs = sorted(Path(d).glob("*.log"))
        tmp = out.with_suffix(".gz.tmp")
        with tarfile.open(tmp, "w:gz") as t:
            for log in logs:
                t.add(log, arcname=f"{base}/{log.name}")
        tmp.rename(out)
    Path(f"{out}.sha256").write_text(f"{sha256(out)}  {out.name}\n")
    print(f"{pcap.name} : {', '.join(l.stem for l in logs) or 'no journal'}", flush=True)


def passage() -> int:
    n = 0
    for pcap in sorted(READY.glob("*.pcap")):
        base = pcap.name[: -len(".pcap")]
        if Path(f"{pcap}.sha256").exists() and not (READY / f"{base}.zeek.tar.gz.sha256").exists():
            try:
                process_pcap(pcap)
                n += 1
            except Exception as e:
                print(f"ERROR {pcap.name} : {e}", file=sys.stderr, flush=True)
    return n


if __name__ == "__main__":
    v = subprocess.run(["zeek", "--version"], capture_output=True, text=True).stdout.strip()
    try:
        pk = Path("/opt/zkg-installes.txt").read_text().strip()
    except OSError:
        pk = ""
    print(f"{v}; packets: {pk.replace(chr(10), ' | ') or 'aucun'}", flush=True)
    if "--une-fois" in sys.argv:
        passage()
    else:
        print(f"zeek: watching {READY} every {PERIOD} s", flush=True)
        while True:
            passage()
            time.sleep(PERIOD)
