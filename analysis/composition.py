#!/usr/bin/env python3
"""Composition figures of the dataset (Datasheets for Datasets, "Composition" section).

Reads `dataset-v3-pub` (flows, J6 windows, folds) without writing into it and produces publishable
aggregates: rows per batch, class and scenario, executions, windows, folds and pool hours, plus
integrity checks (SHA256SUMS, removed columns, opaque identifiers, labels, aligned folds).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "orchestrator"))
csv.field_size_limit(1 << 24)

BATCHES = ("batch-P4", "batch-P6.0", "batch-P3.5", "pool-P4.1", "pool-P6.0")
BATCH_FILES = {"batch-P4": "flows-P4.csv", "batch-P6.0": "flows-P6.0.csv", "batch-P3.5": "flows-P3.5.csv",
                 "pool-P4.1": "flows-pool-P4.1.csv", "pool-P6.0": "flows-pool-P6.0.csv"}
WINDOWS = {"batch-P4": "windows-P4.csv.gz", "batch-P6.0": "windows-P6.0.csv.gz",
            "batch-P3.5": "windows-P3.5.csv.gz", "pool-P4.1": "windows-pool-P4.1.csv.gz",
            "pool-P6.0": "windows-pool-P6.0.csv.gz"}
FOLDS = {"batch-P4": "folds-P4.csv", "batch-P6.0": "folds-P6.0-paired.csv"}
POOLS = {"pool-P4.1": "pool-P4.1", "pool-P6.0": "pool-P6.0"}
REMOVED = ("execution_id", "ticket_id", "baseline_id", "capture_file", "id")
PUBLIC_ID = "execution_id"
CLASSES = ("normal", "legit_change", "attack", "disguised_attack")
CLASSES_WINDOWS = CLASSES + ("restore", "transition", "")
BLOCK_MS = 3_600_000
T_FLOWS = "bidirectional_first_seen_ms"


def open_(f: Path):
    return gzip.open(f, "rt", newline="", encoding="utf-8") if f.suffix == ".gz" else \
        f.open(newline="", encoding="utf-8")


def sha256(f: Path) -> str:
    h = hashlib.sha256()
    with f.open("rb") as x:
        for b in iter(lambda: x.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def iso(ms: float | None) -> str:
    return "" if ms is None else datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%MZ")


def quartiles(v: list[float]) -> dict:
    if not v:
        return {"n": 0}
    v = sorted(v)
    q = statistics.quantiles(v, n=4, method="inclusive") if len(v) > 1 else [v[0]] * 3
    return {"n": len(v), "min": v[0], "q1": q[0], "median": q[1], "q3": q[2], "max": v[-1]}


def opaque():
    try:
        import identifiers as ID
        return ID.is_opaque
    except ImportError:
        import re
        m = re.compile(r"^[a-z0-9]+(\.[0-9]+)?-[0-9a-f]{8}$")
        return lambda s: bool(m.match(s))


def flow_rows(f: Path, is_opaque) -> tuple[dict, dict]:
    n = Counter()
    per = {k: Counter() for k in ("class", "phase", "zone", "difficulty", "transit", "involves_actor")}
    scen = defaultdict(Counter)
    ex = defaultdict(set)
    t0 = t1 = None
    hours = set()
    ctrl = Counter()
    with open_(f) as h:
        r = csv.DictReader(h)
        cols = r.fieldnames or []
        for row in r:
            n["rows"] += 1
            for k, c in per.items():
                if k in row:
                    c[row[k]] += 1
            cl, sc, i = row.get("class", ""), row.get("scenario", ""), row.get("execution_id", "")
            scen[sc][cl] += 1
            if i:
                ex[sc].add(i)
                if not is_opaque(i):
                    ctrl["identifiers_non_opaques"] += 1
            if cl not in CLASSES:
                ctrl["classes_outside_vocabulaire"] += 1
            try:
                t = float(row.get(T_FLOWS) or "nan")
            except ValueError:
                t = float("nan")
            if t == t:
                t0 = t if t0 is None or t < t0 else t0
                t1 = t if t1 is None or t > t1 else t1
                hours.add(int(t // BLOCK_MS))
    out = {"file": f.name, "columns": len(cols), "rows": n["rows"],
           **{k: dict(sorted(c.items())) for k, c in per.items() if c},
           "scenarios": {s: {"rows": dict(sorted(c.items())), "executions": len(ex[s])}
                         for s, c in sorted(scen.items())},
           "executions": sum(len(v) for v in ex.values()),
           "start": iso(t0), "end": iso(t1), "hours_observees": len(hours)}
    ctrl["columns_removed_presentes"] = sum(c in cols for c in REMOVED if c != PUBLIC_ID)
    return out, {"columns": cols, **ctrl, "_hours": hours}


def windows(f: Path, is_opaque) -> tuple[dict, dict]:
    n = Counter()
    cl_n, rule, modbus = Counter(), Counter(), Counter()
    actor = defaultdict(lambda: defaultdict(int))
    executions = defaultdict(set)
    t0 = t1 = None
    blocks = Counter()
    ctrl = Counter()
    with open_(f) as h:
        r = csv.DictReader(h)
        cols = r.fieldnames or []
        for row in r:
            n["windows"] += 1
            cl, i = row.get("class", ""), row.get("execution_id", "")
            cl_n[cl] += 1
            rule[row.get("label_rule", "")] += 1
            if str(row.get("has_modbus", "")).lower() in ("1", "true"):
                modbus[cl] += 1
            if cl not in CLASSES_WINDOWS:
                ctrl["classes_outside_vocabulaire"] += 1
            if i:
                executions[cl].add(i)
                if not is_opaque(i):
                    ctrl["identifiers_non_opaques"] += 1
                if cl in CLASSES[1:] and row.get("involves_actor") == "1":
                    actor[cl][i] += 1
            try:
                t = float(row.get("start_ms") or "nan")
            except ValueError:
                t = float("nan")
            if t == t:
                t0 = t if t0 is None or t < t0 else t0
                t1 = t if t1 is None or t > t1 else t1
                blocks[int(t // BLOCK_MS)] += 1
    act = {}
    for cl in CLASSES[1:]:
        all_ = executions.get(cl, set())
        v = [actor[cl].get(i, 0) for i in sorted(all_)]
        act[cl] = {**quartiles(v), "without_window_actor": sum(x == 0 for x in v)}
    out = {"file": f.name, "columns": len(cols), "windows": n["windows"],
           "class": dict(sorted(cl_n.items())), "label_rule": dict(sorted(rule.items())),
           "part_modbus": {c: round(modbus[c] / cl_n[c], 4) for c in sorted(cl_n) if cl_n[c]},
           "windows_actor_par_execution": act, "start": iso(t0), "end": iso(t1),
           "hours_observees": len(blocks)}
    ctrl["columns_removed_presentes"] = sum(c in cols for c in REMOVED if c != PUBLIC_ID)
    return out, {**ctrl, "_blocks": blocks}


def folds(f: Path, rows_batch: int) -> tuple[dict, dict]:
    by_fold, groups = Counter(), defaultdict(set)
    k = 0
    aligned = True
    with open_(f) as h:
        for row in csv.DictReader(h):
            if int(row["row"]) != k:
                aligned = False
            k += 1
            by_fold[row["fold"]] += 1
            groups[row["fold"]].add(row["group"])
    return ({"file": f.name, "rows": dict(sorted(by_fold.items())),
             "groups": {p: len(g) for p, g in sorted(groups.items())},
             "groups_pool": {p: sum(x.startswith("pool-") for x in g) for p, g in sorted(groups.items())}},
            {"aligned": aligned and k == rows_batch, "rows": k})


def sums(d: Path) -> tuple[int, list[str]]:
    """Rereads SHA256SUMS: (files checked, anomalies)."""
    f = d / "SHA256SUMS"
    if not f.exists():
        return 0, ["SHA256SUMS absent"]
    n, err = 0, []
    lists = set()
    for l in f.read_text(encoding="utf-8").splitlines():
        if not l.strip():
            continue
        s, name = l.split(None, 1)
        name = name.strip().lstrip("*")
        lists.add(name)
        p = d / name
        if not p.exists():
            err.append(f"absent : {name}")
        elif sha256(p) != s:
            err.append(f"digest differs: {name}")
        else:
            n += 1
    outside = sorted(str(p.relative_to(d)) for p in d.rglob("*") if p.is_file()
                  and p.name not in ("SHA256SUMS", "publication.json") and str(p.relative_to(d)) not in lists)
    err += [f"not listed: {x}" for x in outside]
    return n, err


def composer(o) -> dict:
    d = o.dataset
    is_opaque = opaque()
    res = {"dataset": str(d), "batches": {}, "windows": {}, "folds": {}, "pools": {}}
    c = []
    def ctrl(name, value, expected, compliant):
        c.append(dict(check=name, value=value, expected=expected, compliant=bool(compliant)))
    n_ok, err = sums(d)
    ctrl("SHA256SUMS: files reread intact", n_ok, "all", not err)
    for e in err[:20]:
        ctrl("SHA256SUMS: anomaly", e, "", False)
    pub = d / "publication.json"
    if pub.exists():
        res["publication_json_sha256"] = sha256(pub)
    roles = {}
    if o.partition and o.partition.exists():
        from pool_partition import load
        roles, res["partition_sha256"] = load(o.partition)
    for batch in BATCHES:
        f = d / BATCH_FILES[batch]
        if not f.exists():
            ctrl(f"{batch}: flow file present", "absent", "present", False)
            continue
        r, k = flow_rows(f, is_opaque)
        res["batches"][batch] = r
        ctrl(f"{batch}: columns removed in v3 absent", k.get("columns_removed_presentes", 0), 0, k.get("columns_removed_presentes", 0) == 0)
        ctrl(f"{batch}: opaque identifiers", k.get("identifiers_non_opaques", 0), 0, k.get("identifiers_non_opaques", 0) == 0)
        ctrl(f"{batch}: classes in the vocabulary", k.get("classes_outside_vocabulaire", 0), 0, k.get("classes_outside_vocabulaire", 0) == 0)
        w = d / "windows" / WINDOWS[batch]
        if w.exists():
            rw, kw = windows(w, is_opaque)
            res["windows"][batch] = rw
            ctrl(f"{batch}: windows, removed columns absent", kw.get("columns_removed_presentes", 0), 0, kw.get("columns_removed_presentes", 0) == 0)
            ctrl(f"{batch}: windows, opaque identifiers", kw.get("identifiers_non_opaques", 0), 0, kw.get("identifiers_non_opaques", 0) == 0)
            inc = {k: v for k, v in rw["class"].items() if k not in CLASSES_WINDOWS}
            ctrl(f"{batch}: windows, classes within the vocabulary", kw.get("classes_outside_vocabulaire", 0) or "0",
                 0, kw.get("classes_outside_vocabulaire", 0) == 0)
            if inc:
                ctrl(f"{batch}: windows, unknown classes", " ".join(f"{k or 'empty'}:{v}" for k, v in sorted(inc.items())), "", False)
            empty = rw["class"].get("", 0)
            ctrl(f"{batch}: unlabelled windows = discarded windows", f"{empty} / {rw['label_rule'].get('discarded', 0)}",
                 "equal", empty == rw["label_rule"].get("discarded", 0))
            if batch in POOLS and roles:
                rl = roles.get(POOLS[batch], {})
                h_role = Counter(rl.get(b, "outside_partition") for b in kw["_blocks"])
                f_role = Counter()
                for b, x in kw["_blocks"].items():
                    f_role[rl.get(b, "outside_partition")] += x
                res["pools"][batch] = {"hours_par_role": dict(sorted(h_role.items())),
                                     "windows_par_role": dict(sorted(f_role.items())),
                                     "windows_par_day_measure": round(24 * f_role["measure"] / h_role["measure"], 1)
                                     if h_role["measure"] else None}
        else:
            ctrl(f"{batch}: window file present", "absent", "present", False)
        if batch in FOLDS:
            p = d / "folds" / FOLDS[batch]
            if p.exists():
                rp, kp = folds(p, r["rows"])
                res["folds"][batch] = rp
                ctrl(f"{batch}: folds aligned row by row with the batch", kp["rows"], r["rows"], kp["aligned"])
            else:
                ctrl(f"{batch}: fold file present", "absent", "present", False)
    return res, c


def table(res: dict) -> str:
    t = ["# Composition of dataset-v3-pub (aggregates, RA.11)", ""]
    t += ["## Flows (NFStream)", "", "| Batch | Rows | Columns | Executions | normal | legit_change | attack | disguised_attack | Start | End | Hours |",
          "|---|---:|---:|---:|---:|---:|---:|---:|---|---|---:|"]
    for batch, r in res["batches"].items():
        cl = r.get("class", {})
        t.append(f"| {batch} | {r['rows']} | {r['columns']} | {r['executions']} | " +
                 " | ".join(str(cl.get(x, 0)) for x in CLASSES) + f" | {r['start']} | {r['end']} | {r['hours_observees']} |")
    t += ["", "## Flows per scenario (rows, executions)", "", "| Batch | Scenario | Rows | Executions |", "|---|---|---:|---:|"]
    for batch, r in res["batches"].items():
        for s, x in r["scenarios"].items():
            if s:
                t.append(f"| {batch} | {s} | {sum(x['rows'].values())} | {x['executions']} |")
    t += ["", "## J6 windows (10 s per pair)", "",
          "| Batch | Windows | normal | legit_change | attack | disguised_attack | restore | transition | discarded | Share with Modbus (normal) | Hours |",
          "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for batch, r in res["windows"].items():
        cl = r["class"]
        t.append(f"| {batch} | {r['windows']} | " + " | ".join(str(cl.get(x, 0)) for x in CLASSES_WINDOWS) +
                 f" | {r['part_modbus'].get('normal', '')} | {r['hours_observees']} |")
    t += ["", "## Actor windows per execution (involves_actor = 1)", "",
          "| Batch | Class | Executions | Median | Q1–Q3 | Max | Without actor window |", "|---|---|---:|---:|---|---:|---:|"]
    for batch, r in res["windows"].items():
        for cl, q in r["windows_actor_par_execution"].items():
            if q.get("n"):
                t.append(f"| {batch} | {cl} | {q['n']} | {q['median']:g} | {q['q1']:g}–{q['q3']:g} | {q['max']:g} | {q['without_window_actor']} |")
    if res["pools"]:
        t += ["", "## Pools: hours per partition role (RA.5)", "", "| Pool | Hours per role | Windows per day (measured) |", "|---|---|---:|"]
        for p, x in res["pools"].items():
            t.append(f"| {p} | {', '.join(f'{k} {v}' for k, v in x['hours_par_role'].items())} | {x['windows_par_day_measure']} |")
    if res["folds"]:
        t += ["", "## Folds", "", "| Batch | Fold | Rows | Groups (including background blocks) |", "|---|---|---:|---|"]
        for batch, p in res["folds"].items():
            for k in p["rows"]:
                t.append(f"| {batch} | {k} | {p['rows'][k]} | {p['groups'][k]} ({p['groups_pool'][k]}) |")
    return "\n".join(t) + "\n"


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--partition", type=Path, default=HERE / "v3" / "partition-pools.json")
    ap.add_argument("--output", type=Path, required=True)
    o = ap.parse_args(argv)
    o.output.mkdir(parents=True, exist_ok=True)
    res, c = composer(o)
    (o.output / "composition.json").write_text(json.dumps(res, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    md = table(res)
    (o.output / "composition.md").write_text(md, encoding="utf-8")
    with (o.output / "checks.csv").open("w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=["check", "value", "expected", "compliant"])
        w.writeheader()
        w.writerows(c)
    for x in c:
        print(f"{'OK ' if x['compliant'] else 'KO '} {x['check']} : {x['value']} (expected {x['expected']})")
    print(md)
    if not all(x["compliant"] for x in c):
        sys.exit(1)


if __name__ == "__main__":
    main()
