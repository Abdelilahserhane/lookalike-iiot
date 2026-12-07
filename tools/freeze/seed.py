#!/usr/bin/env python3
"""Seed of the confirmation collection (method freeze `methode-v1`).

    seed = SHA-256( manifest bytes || hexadecimal hash of Bitcoin block H+1 )

where H is the smallest block height attested by the OpenTimestamps timestamp of the manifest
(`ots info`, after `ots upgrade`). The block did not exist when the method was frozen, so the seed
could not be chosen.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

EXPLORERS = {
    "blockstream.info": "https://blockstream.info/api/block-height/{h}",
    "mempool.space": "https://mempool.space/api/block-height/{h}",
}
ATTESTATION = re.compile(r"BitcoinBlockHeaderAttestation\((\d+)\)")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def attested_height(info: str) -> int:
    """Smallest Bitcoin height attested in the output of `ots info`."""
    h = [int(x) for x in ATTESTATION.findall(info)]
    if not h:
        raise SystemExit("STOP: no Bitcoin attestation in the timestamp; run "
                         "“ots upgrade” later (confirmation within a few hours).")
    return min(h)


def read_url(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read().decode().strip()


def digest_block(h: int, read=read_url) -> tuple[str, dict]:
    seen = {n: read(u.format(h=h)).lower() for n, u in EXPLORERS.items()}
    if any(not HEX64.match(v) for v in seen.values()):
        raise SystemExit(f"STOP: unexpected answer from a block explorer: {seen}")
    if len(set(seen.values())) != 1:
        raise SystemExit(f"STOP: the block explorers disagree for block {h} : {seen}")
    return next(iter(seen.values())), seen


def seed(manifest: bytes, block_hex: str) -> str:
    return hashlib.sha256(manifest + block_hex.encode("ascii")).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--ots", type=Path, required=True)
    ap.add_argument("--ots-bin", default=str(Path.home() / "ots-venv/bin/ots"))
    ap.add_argument("--output", type=Path, required=True)
    o = ap.parse_args()
    bytes_ = o.manifest.read_bytes()
    info = subprocess.run([o.ots_bin, "info", str(o.ots)], capture_output=True, text=True, check=True).stdout
    m = re.search(r"File sha256 hash: ([0-9a-f]{64})", info)
    if not m or m.group(1) != hashlib.sha256(bytes_).hexdigest():
        raise SystemExit("STOP: the timestamp does not cover this manifest (different digests)")
    h = attested_height(info)
    block, seen = digest_block(h + 1)
    g = seed(bytes_, block)
    rec = {"version": "methode-v1", "manifeste_sha256": m.group(1), "hauteur_attestee": h,
           "bloc_suivant": {"hauteur": h + 1, "empreinte": block, "sources": seen},
           "formule": "sha256(octets du manifeste || empreinte hex du bloc H+1)", "graine": g,
           "calculee_le": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    o.output.write_text(json.dumps(rec, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"seed {g}\n  attestation block {h}, block {h + 1} = {block} (2 agreeing explorers)")


if __name__ == "__main__":
    main()
