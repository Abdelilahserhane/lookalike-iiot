#!/usr/bin/env python3
"""Deterministic subsampling of the classes at assembly time.

Balances the labelled dataset without destroying anything from the raw files: reads the labelled
CSV files, frames them to the plan, then draws a reproducible sample per class and scenario.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import bisect
import csv
import json
import random
import statistics
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

CANONICAL = {"normal", "legit_change", "attack", "disguised_attack"}


def _ms(iso: str) -> float:
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000.0


def load_flows(flows_dir: Path, start_col: str) -> tuple[list[dict], dict[str, list[str]], int]:
    """Reads ALL *.labeled.csv files of the folder; returns (rows, headers per file, number of files)."""
    lines, headers = [], {}
    files = sorted(flows_dir.glob("*.labeled.csv"))
    for src in files:
        with src.open(encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            headers[src.name] = reader.fieldnames or []
            for i, row in enumerate(reader):
                row["_src"], row["_row"] = src.name, i
                try:
                    row["_ts"] = float(row.get(start_col, "") or "nan")
                except ValueError:
                    row["_ts"] = float("nan")
                lines.append(row)
    return lines, headers, len(files)


def ids_of_plan(plan_csv: Path | None, meta: dict | None) -> set[str]:
    """Expected execution_id set: from the plan CSV, otherwise rebuilt from the metadata."""
    if plan_csv and plan_csv.exists():
        lines = [l for l in plan_csv.read_text(encoding="utf-8").splitlines()
                  if l.strip() and not l.lstrip().startswith("#")]
        return {r["execution_id"] for r in map(english, csv.DictReader(lines))}
    if meta and meta.get("scenarios") and meta.get("n_par_scenario"):
        n = int(meta["n_par_scenario"])
        suffix = meta.get("suffix_id", "")
        return {f"{s}-{r:03d}{suffix}" for s in meta["scenarios"] for r in range(1, n + 1)}
    return set()


def window_since_truth(truth_dir: Path, plan_ids: set[str]) -> tuple[float, float] | None:
    """Window [min t_start, max t_end] (ms) of the truth intervals of the PLAN executions (authoritative)."""
    starts, ends = [], []
    for f in sorted(truth_dir.glob("*.truth.jsonl")):
        if plan_ids and f.name[:-len(".truth.jsonl")] not in plan_ids:
            continue
        for line in f.read_text(encoding="utf-8").splitlines():
            try:
                rec = english(json.loads(line))
            except ValueError:
                continue
            if rec.get("type") == "interval" and rec.get("t_start") and rec.get("t_end"):
                starts.append(_ms(rec["t_start"]))
                ends.append(_ms(rec["t_end"]))
    return (min(starts), max(ends)) if starts else None


def spans_since_truth(truth_dir: Path, plan_ids: set[str]) -> list[tuple[float, float]]:
    """[first t_start, last t_end] (ms) of each plan execution, sorted (restore included)."""
    spans = []
    for f in sorted(truth_dir.glob("*.truth.jsonl")):
        eid = f.name[:-len(".truth.jsonl")]
        if plan_ids and eid not in plan_ids:
            continue
        d, fi = [], []
        for line in f.read_text(encoding="utf-8").splitlines():
            try:
                rec = english(json.loads(line))
            except ValueError:
                continue
            if rec.get("type") == "interval" and rec.get("t_start") and rec.get("t_end"):
                d.append(_ms(rec["t_start"]))
                fi.append(_ms(rec["t_end"]))
        if d:
            spans.append((min(d), max(fi)))
    return sorted(spans)


def mark_transitions(lines: list[dict], spans: list[tuple[float, float]]) -> int:
    """Class `transition` for background outside every execution, between the first and the last one."""
    if not spans:
        return 0
    starts = [a for a, _ in spans]
    n = 0
    for r in lines:
        if r.get("execution_id") or r.get("class") != "normal" or r["_ts"] != r["_ts"]:
            continue
        t = r["_ts"]
        i = bisect.bisect_right(starts, t) - 1
        if i < 0 or i >= len(spans) - 1:
            continue
        if t > spans[i][1]:
            r["class"] = "transition"
            n += 1
    return n


def exploitable(r: dict) -> bool:
    return r.get("class") in CANONICAL and str(r.get("transit", "0")) == "0"


def frame(lines: list[dict], plan_ids: set[str], framing: bool,
           window_truth: tuple[float, float] | None) -> tuple[list[dict], dict]:
    """Restricts the rows to the plan scope; returns (rows in scope, diagnostics)."""
    if window_truth is not None:
        tmin, tmax = window_truth
        source, strict = "truth", True
    else:
        ts_plan = [r["_ts"] for r in lines
                   if r.get("execution_id") in plan_ids and r["_ts"] == r["_ts"]]
        tmin, tmax = (min(ts_plan), max(ts_plan)) if ts_plan else (None, None)
        source, strict = "flows_of_plan", False
    window_ok = framing and tmin is not None

    def in_(r):
        return r["_ts"] == r["_ts"] and tmin <= r["_ts"] <= tmax

    scope, outside_plan, hf_plan, hf_normal = [], 0, 0, 0
    for r in lines:
        eid = r.get("execution_id") or ""
        if eid:
            if plan_ids and eid not in plan_ids:
                outside_plan += 1
                continue
            if strict and window_ok and not in_(r):
                hf_plan += 1
                continue
            scope.append(r)
        else:
            if window_ok:
                if in_(r):
                    scope.append(r)
                else:
                    hf_normal += 1
            else:
                scope.append(r)
    diag = {"outside_plan": outside_plan, "outside_window_plan": hf_plan, "outside_window_normal": hf_normal,
            "window_source": source if window_ok else None,
            "window_ts": [tmin, tmax] if window_ok else None}
    return scope, diag


def targets_attack(lines: list[dict], dominant: str, cls: str = "attack") -> tuple[int, dict[str, int]]:
    counts = Counter(r["scenario"] for r in lines
                      if exploitable(r) and r["class"] == cls and r["scenario"])
    outside_dominant = [n for s, n in counts.items() if s != dominant]
    target = int(statistics.median(outside_dominant)) if outside_dominant else min(counts.values(), default=0)
    return target, dict(counts)


PRIORITY_ACTOR = True


def actor(r: dict) -> bool:
    return str(r.get("involves_actor", "")) == "1"


def keep(lines: list[dict], target: int, seed: int, selector) -> set[tuple[str, int]]:
    """Set of (src, row) KEPT for the group, capped at `target`; actor flows first by default."""
    cand = sorted(((r["execution_id"], r["_src"], r["_row"], PRIORITY_ACTOR and actor(r))
                   for r in lines if selector(r)))
    if len(cand) <= target:
        return {(s, l) for _, s, l, _ in cand}
    act = [i for i, c in enumerate(cand) if c[3]]
    if not act:
        chosen = random.Random(seed).sample(range(len(cand)), target)
    elif len(act) >= target:
        chosen = random.Random(seed).sample(act, target)
    else:
        rest = [i for i, c in enumerate(cand) if not c[3]]
        chosen = act + random.Random(seed).sample(rest, target - len(act))
    return {(cand[i][1], cand[i][2]) for i in chosen}



def link(r: dict) -> tuple:
    """Sampling stratum: a network link (the ephemeral source port is not part of it)."""
    return (r.get("zone", ""), r.get("protocol", ""), r.get("src_ip", ""), r.get("dst_ip", ""),
            r.get("dst_port", ""))


def shared_equitable(counts: dict, total: int, seed: int = 0) -> dict:
    """Quotas per stratum: min(count, level), with the level chosen so that the sum equals `total`."""
    if sum(counts.values()) <= total:
        return dict(counts)
    rand_key = lambda k: _hashing(seed, repr(k))
    keys = sorted(counts, key=lambda k: (counts[k], rand_key(k)))
    quotas, rest, n = {}, total, len(keys)
    for i, k in enumerate(keys):
        part = rest // (n - i)
        if counts[k] <= part:
            quotas[k] = counts[k]
            rest -= counts[k]
        else:
            remaining = keys[i:]
            base, extra = divmod(rest, len(remaining))
            for j, kk in enumerate(sorted(remaining, key=rand_key)):
                quotas[kk] = base + (1 if j < extra else 0)
            break
    return quotas


def _hashing(seed: int, text: str) -> int:
    import hashlib
    return int.from_bytes(hashlib.blake2b(f"{seed}|{text}".encode(), digest_size=8).digest(), "big")


def shared_nested(counts: dict[tuple, int], total: int, seed: int) -> dict[tuple, int]:
    """Two-level fair share over (execution, link) keys: first across executions, then within each execution."""
    by_exec: dict = defaultdict(dict)
    for (eid, l), n in counts.items():
        by_exec[eid][l] = n
    q_exec = shared_equitable({e: sum(d.values()) for e, d in by_exec.items()}, total, seed)
    quotas = {}
    for eid, d in by_exec.items():
        for l, q in shared_equitable(d, q_exec.get(eid, 0), seed).items():
            quotas[(eid, l)] = q
    return quotas


def digest(seed: int, src: str, line: int) -> int:
    import hashlib
    return int.from_bytes(hashlib.blake2b(f"{seed}|{src}|{line}".encode(), digest_size=8).digest(),
                          "big")


def counts_reference(fpath: Path) -> Counter:
    ref = Counter()
    with fpath.open(encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            if exploitable(r):
                ref[(r["class"], r.get("scenario", ""))] += 1
    return ref


MARGIN_FILE_MS = 3_600_000


def files_period(flows_dir: Path, tmin_ms: float, tmax_ms: float,
                     margin_ms: float = MARGIN_FILE_MS) -> list[Path]:
    """*.labeled.csv files whose name timestamp falls within the period (with margin); names without timestamp are kept."""
    import re
    from datetime import datetime, timezone
    guard = []
    for src in sorted(flows_dir.glob("*.labeled.csv")):
        m = re.search(r"_(\d{8}T\d{6}Z)\.labeled\.csv$", src.name)
        if m:
            t = datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc) \
                .timestamp() * 1000.0
            if t < tmin_ms - margin_ms or t > tmax_ms + margin_ms:
                continue
        guard.append(src)
    return guard


def header_commune(files: list[Path]) -> list[str]:
    """Ordered union of the headers; missing columns are written empty."""
    cols: list[str] = []
    for f in files:
        with f.open(encoding="utf-8", newline="") as fh:
            for c in next(csv.reader(fh), []):
                if c not in cols:
                    cols.append(c)
    return cols


def walk(flows_dir: Path, start_col: str, plan_ids: set[str], window, spans, transitions: bool):
    """Iterates (src, row, record) over the usable flows of the scope without loading everything."""
    tmin, tmax = window
    starts = [a for a, _ in spans]
    for src in files_period(flows_dir, tmin, tmax):
        with src.open(encoding="utf-8") as fh:
            for i, row in enumerate(csv.DictReader(fh)):
                try:
                    t = float(row.get(start_col, "") or "nan")
                except ValueError:
                    t = float("nan")
                if not (t == t and tmin <= t <= tmax):
                    continue
                eid = row.get("execution_id") or ""
                if eid and plan_ids and eid not in plan_ids:
                    continue
                if transitions and not eid and row.get("class") == "normal" and spans:
                    k = bisect.bisect_right(starts, t) - 1
                    if 0 <= k < len(spans) - 1 and t > spans[k][1]:
                        continue
                if exploitable(row):
                    yield src.name, i, row


def mode_reference(o, meta: dict | None, seed: int) -> None:
    import hashlib
    import heapq
    plan_ids = ids_of_plan(o.plan, meta)
    window = window_since_truth(o.truth, plan_ids)
    if window is None:
        raise SystemExit("no truth interval for the plan executions")
    spans = spans_since_truth(o.truth, plan_ids)
    trans = o.transitions == "exclude"
    ref = counts_reference(o.counts_ref)

    counts: dict[tuple, Counter] = defaultdict(Counter)
    eids = set()
    for _, _, r in walk(o.flow_rows, o.start_col, plan_ids, window, spans, trans):
        a = PRIORITY_ACTOR and actor(r)
        counts[(r["class"], r.get("scenario", ""))][(r.get("execution_id") or "", (link(r), a))] += 1
        if r.get("execution_id"):
            eids.add(r["execution_id"])
    quotas = {}
    for g, c in counts.items():
        c_act = {k: n for k, n in c.items() if k[1][1]}
        c_rou = {k: n for k, n in c.items() if not k[1][1]}
        total = ref.get(g, 0)
        q = shared_nested(c_act, total, seed) if c_act else {}
        q.update(shared_nested(c_rou, max(0, total - sum(q.values())), seed) if c_rou else {})
        quotas[g] = q

    heap: dict[tuple, list] = defaultdict(list)
    for src, i, r in walk(o.flow_rows, o.start_col, plan_ids, window, spans, trans):
        g = (r["class"], r.get("scenario", ""))
        key_stratum = (r.get("execution_id") or "", (link(r), PRIORITY_ACTOR and actor(r)))
        q = quotas[g].get(key_stratum, 0)
        if q <= 0:
            continue
        h, dkey = heap[(g, key_stratum)], (-digest(seed, src, i), src, i)
        if len(h) < q:
            heapq.heappush(h, dkey)
        elif dkey > h[0]:
            heapq.heapreplace(h, dkey)
    kept = defaultdict(set)
    for h in heap.values():
        for _, src, i in h:
            kept[src].add(i)
    del heap

    o.output.mkdir(parents=True, exist_ok=True)
    header = header_commune([o.flow_rows / src for src in sorted(kept)])
    for src, lines in sorted(kept.items()):
        with (o.flow_rows / src).open(encoding="utf-8") as fh, \
                (o.output / src.replace(".labeled.csv", ".balanced.csv")).open(
                    "w", encoding="utf-8", newline="") as fo:
            reader = csv.DictReader(fh)
            w = csv.DictWriter(fo, fieldnames=header, extrasaction="ignore", restval="",
                               lineterminator="\n")
            w.writeheader()
            for i, row in enumerate(reader):
                if i in lines:
                    w.writerow(row)

    before = Counter({g: sum(c.values()) for g, c in counts.items()})
    after = Counter({g: sum(q.values()) for g, q in quotas.items()})

    def by_cls(cnt: Counter) -> dict:
        out = Counter()
        for (c, _), n in cnt.items():
            out[c] += n
        return dict(sorted(out.items()))
    absent = sorted(f"{c}/{s}" for (c, s) in ref if (c, s) not in counts)
    deficits = {f"{c}/{s}": [after[(c, s)], ref[(c, s)]] for (c, s) in counts
                if after[(c, s)] < ref.get((c, s), 0)}
    sha = hashlib.sha256(o.counts_ref.read_bytes()).hexdigest()
    summary = {
        "mode": "counts_ref", "seed": seed, "transitions": o.transitions,
        "counts_ref": {"file": str(o.counts_ref), "sha256": sha,
                          "classes": by_cls(ref)},
        "classes_before": by_cls(before), "classes_after": by_cls(after),
        "groups_absent_of_batch": absent,
        "groups_sub_reference": deficits,
        "groups_outside_reference": sorted(f"{c}/{s}" for (c, s) in counts if (c, s) not in ref),
        "executions_par_group": {f"{c}/{s}": {
            "views": len({e for e, _ in counts[(c, s)]}),
            "representees": len({e for (e, _), q in quotas[(c, s)].items() if q > 0})}
            for (c, s) in sorted(counts)},
        "links_par_group": {f"{c}/{s}": {"links": len({k[1][0] for k in counts[(c, s)]}),
                                          "links_entiers": sum(1 for l, q in quotas[(c, s)].items()
                                                               if q == counts[(c, s)][l])}
                             for (c, s) in sorted(counts)},
        "flows_actor": {f"{c}/{s}": {"seen": sum(n for k, n in counts[(c, s)].items() if k[1][1]),
                                      "kept": sum(q for k, q in quotas[(c, s)].items() if k[1][1])}
                        for (c, s) in sorted(counts)},
        "priorite_actor": PRIORITY_ACTOR,
        "flows_kept": sum(len(v) for v in kept.values()),
        "scope": {"window_source": "truth", "window_ts": list(window),
                      "execution_ids_plan": len(plan_ids), "execution_ids_seen": len(eids)},
    }
    (o.output / "sub_echantillonnage.manifest.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("classes_before", "classes_after", "flows_kept",
                                             "groups_absent_of_batch", "groups_sub_reference")},
                     ensure_ascii=False))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--flow-rows", type=Path, required=True, help="dossier des *.labeled.csv")
    ap.add_argument("--output", type=Path, required=True, help="dossier des *.balanced.csv")
    ap.add_argument("--meta", type=Path, help="plan .meta.json (subsample_seed, dominant, scenarios)")
    ap.add_argument("--plan", type=Path, help="plan .csv (expected execution_id; otherwise via --meta)")
    ap.add_argument("--truth", type=Path, help="folder of *.truth.jsonl (authoritative window; recommended)")
    ap.add_argument("--seed", type=int, help="subsampling seed (otherwise via --meta)")
    ap.add_argument("--dominant", default=None, help="dominant attack scenario (default: via --meta or C6)")
    ap.add_argument("--cap", type=int, help="explicit target per attack scenario (otherwise median)")
    ap.add_argument("--start-col", default="bidirectional_first_seen_ms",
                    help="flow start timestamp column (time framing)")
    ap.add_argument("--no-framing", action="store_true", help="disables time framing")
    ap.add_argument("--transitions", choices=["exclude", "keep"], default="exclude",
                    help="background between two executions: excluded as class `transition` (default, requires --truth)")
    ap.add_argument("--cap-classes", default="attack,disguised_attack",
                    help="classes capped per scenario (default attack,disguised_attack)")
    ap.add_argument("--dominant-d", default=None,
                    help="dominant disguised_attack scenario (default: via --meta or D3)")
    ap.add_argument("--balance-classes", action="store_true",
                    help="also caps each class at the total of the smallest")
    ap.add_argument("--counts-ref", type=Path,
                    help="P6.0: reference dataset (e.g. flows-P4.csv); each group (class, "
                         "scenario) is brought back to its reference count, draw stratified by link")
    ap.add_argument("--without-priority-actor", action="store_true",
                    help="draw used before P6.1 (actor flows are not taken first)")
    o = ap.parse_args()
    global PRIORITY_ACTOR
    PRIORITY_ACTOR = not o.without_priority_actor

    meta = english(json.loads(o.meta.read_text(encoding="utf-8"))) if (o.meta and o.meta.exists()) else None
    seed, dominant, dominant_d = o.seed, o.dominant or "C6", o.dominant_d or "D3"
    if meta:
        eq = meta.get("equilibre", {})
        seed = seed if seed is not None else eq.get("subsample_seed")
        dominant = o.dominant or eq.get("dominant", dominant)
        dominant_d = o.dominant_d or eq.get("dominant_d", dominant_d)
    capped = [c.strip() for c in o.cap_classes.split(",") if c.strip()]
    if not set(capped) <= {"attack", "disguised_attack"}:
        ap.error("--cap-classes: attack and/or disguised_attack")
    if o.transitions == "exclude" and not o.truth:
        ap.error("--transitions exclure requires --truth (or --transitions garder)")
    if seed is None:
        ap.error("seed missing: provide --seed or --meta with equilibre.subsample_seed")

    if o.counts_ref:
        if not o.truth:
            ap.error("--counts-ref requires --truth (authoritative window)")
        if o.cap or o.balance_classes:
            ap.error("--counts-ref is incompatible with --cap and --balance-classes")
        mode_reference(o, meta, seed)
        return

    rows_raw, headers, n_files = load_flows(o.flow_rows, o.start_col)
    if not rows_raw:
        ap.error(f"no *.labeled.csv in {o.flow_rows}")

    plan_ids = ids_of_plan(o.plan, meta)
    win_truth = window_since_truth(o.truth, plan_ids) if o.truth else None
    lines, diag = frame(rows_raw, plan_ids, not o.no_framing, win_truth)
    diag["labeled_files_read"] = n_files
    diag["execution_ids_plan"] = len(plan_ids)
    diag["execution_ids_seen"] = len({r.get("execution_id") for r in lines if r.get("execution_id")})
    diag["transitions_excluded"] = (mark_transitions(lines, spans_since_truth(o.truth, plan_ids))
                                   if o.transitions == "exclude" else 0)

    target, counts_attack = (o.cap, None) if o.cap else targets_attack(lines, dominant)
    if counts_attack is None:
        _, counts_attack = targets_attack(lines, dominant)
    target_d, counts_d = targets_attack(lines, dominant_d, "disguised_attack")

    kept: set[tuple[str, int]] = set()
    for r in lines:
        if exploitable(r) and r["class"] not in capped:
            kept.add((r["_src"], r["_row"]))
    for cls, tgt, decal in (("attack", target, 0), ("disguised_attack", target_d, 500)):
        if cls not in capped:
            continue
        scenarios = sorted({r["scenario"] for r in lines
                            if exploitable(r) and r["class"] == cls and r["scenario"]})
        for i, scen in enumerate(scenarios):
            kept |= keep(lines, tgt, seed + decal + i,
                               lambda r, s=scen, c=cls: exploitable(r) and r["class"] == c
                               and r["scenario"] == s)

    if o.balance_classes:
        by_cls = defaultdict(list)
        for r in lines:
            if (r["_src"], r["_row"]) in kept:
                by_cls[r["class"]].append(r)
        floor = min(len(v) for v in by_cls.values())
        kept = set()
        for j, (cl, rs) in enumerate(sorted(by_cls.items())):
            kept |= keep(rs, floor, seed + 1000 + j, lambda r: True)

    o.output.mkdir(parents=True, exist_ok=True)
    guards_by_src = defaultdict(list)
    for r in lines:
        if (r["_src"], r["_row"]) in kept:
            guards_by_src[r["_src"]].append(r)
    for src, rows in guards_by_src.items():
        dst = o.output / src.replace(".labeled.csv", ".balanced.csv")
        with dst.open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=headers[src], extrasaction="ignore", lineterminator="\n")
            w.writeheader()
            for r in sorted(rows, key=lambda x: x["_row"]):
                w.writerow(r)

    before = Counter(r["class"] for r in lines if exploitable(r))
    after = Counter(r["class"] for r in lines if (r["_src"], r["_row"]) in kept)
    summary = {
        "seed": seed, "dominant": dominant,
        "target_par_scenario_attack": target,
        "counts_attack_before": counts_attack,
        "cap": capped, "transitions": o.transitions,
        "dominant_d": dominant_d,
        "target_par_scenario_disguised": target_d if "disguised_attack" in capped else None,
        "counts_disguised_before": counts_d,
        "classes_before": dict(before), "classes_after": dict(after),
        "balance_classes": o.balance_classes,
        "priorite_actor": PRIORITY_ACTOR,
        "flows_actor": {cl: {"seen": sum(1 for r in lines if exploitable(r) and r["class"] == cl and actor(r)),
                             "kept": sum(1 for r in lines if r["class"] == cl and actor(r)
                                            and (r["_src"], r["_row"]) in kept)}
                        for cl in sorted(CANONICAL - {"normal"})},
        "flows_kept": len(kept),
        "scope": diag,
    }
    (o.output / "sub_echantillonnage.manifest.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
