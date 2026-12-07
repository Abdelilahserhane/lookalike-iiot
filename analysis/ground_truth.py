#!/usr/bin/env python3
"""Truth journals per batch and homonym audit.

Execution identifiers were reused from one collection to the next; journals are always read flat in
the folder of their batch.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

SUFFIX = ".truth.jsonl"
SUFFIX_TRANSITION = ".transition.truth.jsonl"
MARGIN_MS = 3_600_000


def ms(iso: str) -> float:
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000.0


def eid_of(f: Path) -> str | None:
    """Execution identifier of a journal; None for a transition journal."""
    if f.name.endswith(SUFFIX_TRANSITION) or not f.name.endswith(SUFFIX):
        return None
    return f.name[: -len(SUFFIX)]


def extent(f: Path) -> tuple[float, float] | None:
    """[first, last] timestamp of a journal (events and intervals), in ms."""
    t = []
    for line in f.read_text(encoding="utf-8").splitlines():
        try:
            r = english(json.loads(line))
        except ValueError:
            continue
        for k in ("ts", "t_start", "t_end"):
            if r.get(k):
                t.append(ms(r[k]))
    return (min(t), max(t)) if t else None


def ids_plan(plan: Path) -> list[str]:
    with plan.open(encoding="utf-8") as h:
        lines = [l for l in h if not l.startswith("#")]
    return [r["execution_id"] for r in map(english, csv.DictReader(lines))]


def logs_of_batch(dossier: Path, ids: set[str]) -> dict[str, Path]:
    """execution_id -> journal, read FLAT in the batch folder (never in subfolders)."""
    return {e: f for f in sorted(dossier.glob("*" + SUFFIX)) if (e := eid_of(f)) in ids}


def audit(orch: Path, batches: dict, base: Path) -> dict:
    """Audit: no time overlap between two journals of the same identifier, and each plan execution found in its batch folder."""
    all_ = defaultdict(list)
    for f in sorted(orch.rglob("*" + SUFFIX)):
        e = eid_of(f)
        if e is None:
            continue
        w = extent(f)
        if w:
            all_[e].append((str(f.parent.relative_to(orch)) or ".", w))
    homonyms = {e: v for e, v in all_.items() if len(v) > 1}
    overlaps = []
    for e, v in homonyms.items():
        for i in range(len(v)):
            for j in range(i + 1, len(v)):
                (da, (a0, a1)), (db, (b0, b1)) = v[i], v[j]
                if a0 <= b1 + MARGIN_MS and b0 <= a1 + MARGIN_MS:
                    overlaps.append(dict(execution=e, dirs=[da, db]))
    by_batch = {}
    for batch, c in batches.items():
        if "plan" not in c:
            continue
        ids = set(ids_plan(Path(c["plan"])))
        d = base / c["truth"]
        found = logs_of_batch(d, ids)
        spans = [w for e in found.values() if (w := extent(e))]
        p0, p1 = (min(s[0] for s in spans), max(s[1] for s in spans)) if spans else (0.0, 0.0)
        rel = str(d.relative_to(orch)) if d != orch else "."
        intruder = sorted(e for e in ids for (dd, (a, b)) in all_.get(e, ())
                        if dd != rel and a <= p1 + MARGIN_MS and p0 <= b + MARGIN_MS)
        by_batch[batch] = dict(dossier=rel, plan=len(ids), found=len(found),
                            missing=sorted(ids - set(found))[:20], homonyms_in_la_period=intruder[:20],
                            n_intruder=len(intruder))
    compliant = not overlaps and all(
        v["found"] == v["plan"] and v["n_intruder"] == 0 for v in by_batch.values())
    return dict(logs=sum(map(len, all_.values())), identifiers=len(all_), homonyms=len(homonyms),
                repartition=_count(homonyms), overlaps=overlaps, batches=by_batch, compliant=compliant)


def _count(homonyms: dict) -> dict:
    c = defaultdict(int)
    for v in homonyms.values():
        c["+".join(sorted(d for d, _ in v))] += 1
    return dict(c)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit")
    a.add_argument("--engine", type=Path, required=True)
    a.add_argument("--batches", type=Path, required=True, help="analysis/v3/batches.json")
    a.add_argument("--base", type=Path, required=True, help="root of the lots.json paths (/srv/iiot)")
    a.add_argument("--repo", type=Path, help="repository root (plans/); default: parent of analysis/")
    a.add_argument("--output", type=Path)
    o = ap.parse_args()
    batches = english(json.loads(o.batches.read_text(encoding="utf-8")))
    repo = o.repo or Path(__file__).resolve().parent.parent
    batches = {k: dict(v, plan=str(repo / v["plan"])) if "plan" in v else v for k, v in batches.items()}
    r = audit(o.engine, batches, o.base)
    txt = json.dumps(r, ensure_ascii=False, indent=1)
    if o.output:
        o.output.write_text(txt + "\n", encoding="utf-8")
    print(txt)
    sys.exit(0 if r["compliant"] else 1)


if __name__ == "__main__":
    main()
