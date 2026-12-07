#!/usr/bin/env python3
"""Relabelling of Zeek windows: straddling windows and transitions, without rereading Zeek."""
from __future__ import annotations

import argparse
import bisect
import csv
import gzip
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import label_flows as E

PRIORITY = {"active": 3, "post": 2, "pre": 1}
OUTSIDE_EXPLOITATION = {"restore", "transition"}


def open_(p: Path, mode: str):
    return gzip.open(p, mode + "t", newline="", encoding="utf-8") if p.suffix == ".gz" \
        else p.open(mode, newline="", encoding="utf-8")


class Labeler:
    def __init__(self, intervals: list[dict], w_ms: float) -> None:
        self.w = w_ms
        self.buckets: dict[int, list[dict]] = defaultdict(list)
        by_eid: dict[str, list[float]] = {}
        for iv in intervals:
            for n in range(int(iv["_d"] // w_ms), int(iv["_f"] // w_ms) + 1):
                self.buckets[n].append(iv)
            eid = iv.get("execution_id") or ""
            if eid and iv.get("class") != "transition":
                a = by_eid.setdefault(eid, [iv["_d"], iv["_f"]])
                a[0], a[1] = min(a[0], iv["_d"]), max(a[1], iv["_f"])
        self.spans = sorted(tuple(v) for v in by_eid.values())
        self.starts = [a for a, _ in self.spans]

    def _transition(self, d: float, f: float) -> bool:
        i = bisect.bisect_right(self.starts, d) - 1
        return 0 <= i < len(self.spans) - 1 and d >= self.spans[i][1] and f <= self.spans[i + 1][0]

    def label_flows(self, r: dict) -> str:
        d, f = float(r["start_ms"]), float(r["end_ms"])
        ov = {id(iv): iv for n in range(int(d // self.w), int((f - 1) // self.w) + 1)
              for iv in self.buckets.get(n, []) if iv["_d"] < f and iv["_f"] > d}
        ov = list(ov.values())
        if not ov:
            if self._transition(d, f):
                return self._place(r, None, "transition", cls="transition")
            return self._place(r, None, "pool")
        containing = [iv for iv in ov if iv["_d"] <= d and iv["_f"] >= f]
        outside = {iv.get("class") for iv in ov} & OUTSIDE_EXPLOITATION
        if outside:
            if len(ov) == 1 and containing:
                return self._place(r, ov[0], "contained")
            return self._place(r, None, "discarded", cls="")
        if len({iv.get("execution_id") or "" for iv in ov}) > 1:
            return self._place(r, None, "discarded", cls="")
        if len(ov) == 1 and containing:
            return self._place(r, ov[0], "contained")
        chosen = max(ov, key=lambda iv: (PRIORITY.get(iv.get("phase") or "", 0), iv["_d"]))
        return self._place(r, chosen, "spans_execution")

    @staticmethod
    def _place(r: dict, iv: dict | None, rule: str, cls: str | None = None) -> str:
        if iv is not None:
            r.update(E.labels_of(iv))
            r["involves_actor"] = involved(iv, r)
        else:
            r.update(E.EMPTY)
            r["involves_actor"] = ""
            if cls is not None:
                r["class"] = cls
        r["spans_boundary"] = 0 if rule in ("contained", "pool", "transition") else 1
        r["label_rule"] = rule
        return rule


def involved(iv: dict, r: dict) -> str:
    """Same rule as the Zeek window extractor."""
    if iv.get("class") not in E.CHANGES:
        return ""
    actor, ip = iv.get("_actor"), iv.get("_ip")
    if not actor or not ip:
        return ""
    if ip not in (r.get("orig_h"), r.get("resp_h")):
        return "0"
    if actor != "hmi":
        return "1"
    try:
        return "1" if int(float(r.get("mb_writes") or 0)) > 0 else "0"
    except ValueError:
        return "0"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--truth", type=Path, required=True)
    ap.add_argument("--input-path", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    o = ap.parse_args()
    if o.input_path.resolve() == o.output.resolve():
        ap.error("--output must differ from --input-path (the raw extraction is kept)")

    with open_(o.input_path, "r") as fh:
        reader = csv.DictReader(fh)
        first_seen = next(reader, None)
        if first_seen is None:
            raise SystemExit("empty window file")
        w_ms = float(first_seen["end_ms"]) - float(first_seen["start_ms"])
    t0 = t1 = None
    with open_(o.input_path, "r") as fh:
        for r in csv.DictReader(fh):
            d, f = float(r["start_ms"]), float(r["end_ms"])
            t0, t1 = (d if t0 is None else min(t0, d)), (f if t1 is None else max(t1, f))
    marge = 3_600_000
    iv = [x for x in E.load_intervals(o.truth) if x["_f"] > t0 - marge and x["_d"] < t1 + marge]
    and_ = Labeler(iv, w_ms)

    before, after, rules, imp = Counter(), Counter(), Counter(), Counter()
    with open_(o.input_path, "r") as fh, open_(o.output, "w") as fo:
        reader = csv.DictReader(fh)
        cols = list(reader.fieldnames or [])
        cols += [c for c in ("label_rule",) if c not in cols]
        w = csv.DictWriter(fo, fieldnames=cols)
        w.writeheader()
        for r in reader:
            before[r.get("class") or "(empty)"] += 1
            rules[and_.label_flows(r)] += 1
            after[r.get("class") or "(empty)"] += 1
            if r["class"] in E.CHANGES:
                imp[(r["class"], r["involves_actor"] or "?")] += 1
            w.writerow(r)

    print(f"{o.output.name} : {sum(rules.values())} windows, {len(iv)} intervals, "
          f"{len(and_.spans)} executions.")
    print("  rules: " + ", ".join(f"{k}={v}" for k, v in sorted(rules.items())))
    print("  class         before    after")
    for c in sorted(set(before) | set(after)):
        print(f"  {c:16s}{before[c]:8d}  {after[c]:8d}")
    for c in sorted(E.CHANGES):
        n1, n0 = imp[(c, "1")], imp[(c, "0")]
        if n1 + n0:
            print(f"  involves_actor {c:17s} 1={n1} ({100 * n1 / (n1 + n0):.0f} %), 0={n0}")


if __name__ == "__main__":
    main()
