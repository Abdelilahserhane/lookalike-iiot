#!/usr/bin/env python3
"""Partition of the normal pools into SELECTION and MEASUREMENT blocks.

Hourly blocks are assigned a role so that the blocks used to choose a feature set are never the
blocks used to measure false alarms.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import hashlib
import json
import random
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
BLOCK_MS = 3_600_000
SEGMENT = 6
PART = 0.25
SEED = 2026111305
RULE = """(decided on 2026-11-13), computed from the period files of the repository only
(plans/fenetre-P4.1.json, plans/fenetre-P6.0-normal.json), without reading any data:
  - block = UTC hour (start_ms // 3 600 000, as ids_data.BLOCK_MS);
  - segments of 6 blocks aligned on 0, 6, 12, 18 h UTC; only the segments ENTIRELY inside the
    period [effective start, actual end[ (exclusions removed) are candidates;
  - per pool, round(25 % of the candidate segments) drawn for selection, at least one per quarter
    of the day while possible (quarters drawn at random if fewer than 4 segments are drawn);
  - buffer: the block before and the block after a selection segment (excluded from both uses);
  - all other blocks of the period: measurement.
Fixed seed (SEED); the file produced is committed BEFORE any selection computation."""
POOLS = {"pool-P4.1": "plans/fenetre-P4.1.json", "pool-P6.0": "plans/fenetre-P6.0-normal.json"}


def ms(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000)


def iso(block: int) -> str:
    return datetime.fromtimestamp(block * BLOCK_MS / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def blocks_of(period: dict) -> list[int]:
    """Hourly blocks covering the effective period (exclusions removed)."""
    d, f = ms(period["effective_start_utc"]), ms(period["actual_end_utc"])
    excl = [(ms(e["start_utc"]), ms(e["end_utc"])) for e in period.get("exclusions", [])]
    out = []
    for b in range(d // BLOCK_MS, (f - 1) // BLOCK_MS + 1):
        a, z = max(b * BLOCK_MS, d), min((b + 1) * BLOCK_MS, f)
        if z > a and not any(ea <= a and z <= ez for ea, ez in excl):
            out.append(b)
    return out


def partition(blocks: list[int], period: dict, rng: random.Random) -> dict[int, str]:
    d, f = ms(period["effective_start_utc"]), ms(period["actual_end_utc"])
    segs = sorted({b // SEGMENT for b in blocks})
    complete = [s for s in segs if s * SEGMENT * BLOCK_MS >= d and (s + 1) * SEGMENT * BLOCK_MS <= f]
    n = round(PART * len(complete))
    by_quarter: dict[int, list[int]] = {}
    for s in complete:
        by_quarter.setdefault(s % 4, []).append(s)
    quarters = sorted(by_quarter)
    rng.shuffle(quarters)
    chosen: list[int] = []
    for q in quarters[:n]:
        chosen.append(rng.choice(by_quarter[q]))
    rest = [s for s in complete if s not in chosen]
    rng.shuffle(rest)
    chosen += rest[: n - len(chosen)]
    sel = {b for s in chosen for b in range(s * SEGMENT, (s + 1) * SEGMENT)}
    roles = {}
    for b in blocks:
        if b in sel:
            roles[b] = "selection"
        elif b - 1 in sel or b + 1 in sel:
            roles[b] = "buffer"
        else:
            roles[b] = "measure"
    return roles


def build(repo: Path) -> dict:
    rng = random.Random(SEED)
    out = {"version": 1, "task": "RA.5", "seed": SEED, "block_ms": BLOCK_MS, "segment_blocks": SEGMENT,
           "part_selection": PART, "rule": RULE,
           "pools": {}}
    for pool, f in POOLS.items():
        per = english(json.loads((repo / f).read_text(encoding="utf-8")))
        roles = partition(blocks_of(per), per, rng)
        count = {r: sum(1 for v in roles.values() if v == r) for r in ("selection", "buffer", "measure")}
        out["pools"][pool] = {"period": f, "effective_start_utc": per["effective_start_utc"],
                              "actual_end_utc": per["actual_end_utc"], "blocks": count,
                              "segments_selection": sorted({iso((b // SEGMENT) * SEGMENT)
                                                            for b, r in roles.items() if r == "selection"}),
                              "roles": {str(b): r for b, r in sorted(roles.items())}}
    return out


def load(f: Path) -> tuple[dict[str, dict[int, str]], str]:
    """pool -> {block: role}, and the SHA-256 digest of the file."""
    brut = f.read_bytes()
    p = english(json.loads(brut))
    return ({pool: {int(b): r for b, r in v["roles"].items()} for pool, v in p["pools"].items()},
            hashlib.sha256(brut).hexdigest())


def verify(f: Path, repo: Path) -> dict:
    roles, h = load(f)
    expected = build(repo)
    ok_regen = all({int(b): r for b, r in expected["pools"][p]["roles"].items()} == roles[p] for p in POOLS)
    common = {p: sorted(b for b, r in v.items() if r == "selection") for p, v in roles.items()}
    adj = {p: [b for b in common[p] if roles[p].get(b - 1) == "measure" or roles[p].get(b + 1) == "measure"]
           for p in roles}
    return {"sha256": h, "regenerable": ok_regen, "selection_adjacent_to_measure": adj,
            "compliant": ok_regen and not any(adj.values())}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--output", type=Path)
    ap.add_argument("--verify", type=Path)
    ap.add_argument("--repo", type=Path, default=HERE.parent)
    o = ap.parse_args()
    if o.verify:
        r = verify(o.verify, o.repo)
        print(json.dumps(r, ensure_ascii=False))
        raise SystemExit(0 if r["compliant"] else 1)
    p = build(o.repo)
    txt = json.dumps(p, ensure_ascii=False, indent=1) + "\n"
    if o.output:
        o.output.write_text(txt, encoding="utf-8")
    for pool, v in p["pools"].items():
        print(pool, v["blocks"], v["segments_selection"])


if __name__ == "__main__":
    main()
