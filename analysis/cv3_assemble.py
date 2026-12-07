#!/usr/bin/env python3
"""Confirmation batch (cv3): assembly, execution compliance check, EQ-01 to EQ-03 and publishable form.

The non-compliance rule is protocol/B13-controle.json, fixed before the data were assembled.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import bisect
import csv
import gzip
import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import quality_checks as CQ
import modbus_parser as M

csv.field_size_limit(1 << 24)
CANONICAL = {"normal", "legit_change", "attack", "disguised_attack"}
MOTIF_ID = re.compile(r"^[a-z0-9]{2,8}-[0-9a-f]{8}$")
PHASES = {"", "pre", "active", "post", "normal"}
ADDED = ["regime", "segment"]
REMOVED_PUB = ("ticket_id", "baseline_id", "capture_file", "id")


def sec(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def family(scenario: str) -> str:
    """Target class of a v3 scenario: normal, B, CE (disguised attack), C, D."""
    if scenario == "normal":
        return "normal"
    if scenario.startswith("CE") or scenario.startswith("D"):
        return "disguised_attack"
    return {"B": "legit_change", "C": "attack"}.get(scenario[:1], "?")


def open_(f: Path, mode: str = "r"):
    if str(f).endswith(".gz"):
        return gzip.open(f, mode + "t", newline="", encoding="utf-8")
    return f.open(mode, newline="", encoding="utf-8")


def sha256(f: Path) -> str:
    h = hashlib.sha256()
    with f.open("rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()



def read_plan(plan: Path) -> dict[str, dict]:
    lines = [l for l in plan.read_text(encoding="utf-8").splitlines() if l.strip() and not l.lstrip().startswith("#")]
    return {r["execution_id"]: r for r in map(english, csv.DictReader(lines)) if r.get("execution_id") and r.get("block") != "decoy"}


def read_process_truth(truth: Path) -> dict[str, dict]:
    """eid -> {intervals: {phase: (a, b)}, start, end, events, start_event} from execution and normal block journals."""
    out = {}
    for f in sorted(truth.glob("*.truth.jsonl")):
        if f.name.endswith(".transition.truth.jsonl"):
            continue
        eid = f.name[: -len(".truth.jsonl")]
        e = {"intervals": {}, "events": Counter(), "start_event": None, "end_ok": None, "start": None, "end": None}
        for line in f.read_text(encoding="utf-8").splitlines():
            try:
                r = english(json.loads(line))
            except ValueError:
                continue
            if r.get("type") == "interval":
                a, b = sec(r["t_start"]), sec(r["t_end"])
                e["intervals"].setdefault(r.get("phase"), (a, b))
                e["start"] = a if e["start"] is None else min(e["start"], a)
                e["end"] = b if e["end"] is None else max(e["end"], b)
            elif r.get("type") == "event":
                ev = r.get("event")
                e["events"][ev] += 1
                if ev == "execution_start":
                    e["start_event"] = r
                elif ev == "execution_end":
                    e["end_ok"] = bool(r.get("restauration_ok"))
        out[eid] = e
    return out


def read_progress(f: Path) -> dict[str, bool]:
    ok = {}
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            try:
                r = english(json.loads(line))
            except ValueError:
                continue
            if r.get("execution_id"):
                ok[r["execution_id"]] = ok.get(r["execution_id"], False) or bool(r.get("ok"))
    return ok


def non_compliance(eid: str, p: dict, v: dict | None, ok: dict, gaps: list, excluded: list,
                   actor_active: int, n4_without_object=()) -> list[str]:
    """Non-compliance reasons N1-N5 (protocol/B13-controle.json); [] if compliant."""
    r = []
    normal = p["block"] == "normal"
    if v is None or v["start"] is None:
        return ["N1: truth journal missing or without interval"]
    need = ("normal",) if normal else ("active", "post")
    lacking = [x for x in need if x not in v["intervals"]]
    if lacking:
        r.append(f"N1: interval(s) missing {lacking}")
    if not normal:
        for ev in ("abort", "action_error"):
            if v["events"][ev]:
                r.append(f"N1: event {ev}")
        if v["end_ok"] is None:
            r.append("N1: no execution_end")
        elif v["end_ok"] is False:
            r.append("N2: restoration not completed")
    if not ok.get(eid):
        r.append("N2: no ok line in plan.progress.jsonl")
    for z, a, b in gaps:
        if a < v["end"] and v["start"] < b:
            r.append(f"N3: pcap gap {z} of {b - a:.0f} s")
    for a, b, reason in excluded:
        if a < v["end"] and v["start"] < b:
            r.append(f"N5: window excluded ({reason})")
    if not normal and actor_active == 0 and p["scenario"] not in n4_without_object:
        r.append("N4: no actor flow in the active or post phase")
    return r


class Regime:
    """Regime and segment of the plan at a given time: those of the execution or normal block started last."""

    def __init__(self, plan: dict, process_truth: dict):
        spans = sorted((v["start"], plan[e]["regime"], plan[e]["segment"]) for e, v in process_truth.items()
                       if e in plan and v["start"] is not None)
        self.t = [s[0] for s in spans]
        self.v = [(s[1], s[2]) for s in spans]

    def __call__(self, t: float) -> tuple[str, str]:
        i = bisect.bisect_right(self.t, t) - 1
        return self.v[max(i, 0)] if self.v else ("", "")



def filter_(r: dict, t0_ms: float, t1_ms: float, col_ts: str) -> str | None:
    """Reason for discarding a flow row, or None."""
    if str(r.get("transit", "0")) not in ("0", ""):
        return "transit"
    if r.get("class") not in CANONICAL:
        return f"class {r.get('class') or '(empty)'}"
    try:
        t = float(r[col_ts])
    except (KeyError, ValueError):
        return "unreadable timestamp"
    if not t0_ms <= t <= t1_ms:
        return "outside window"
    return None


def assembler(o) -> dict:
    rule = english(json.loads(o.rule.read_text(encoding="utf-8")))
    seg = english(json.loads(o.segments.read_text(encoding="utf-8")))
    t0, t1 = seg["window_s"]
    t0_ms, t1_ms = t0 * 1000.0, t1 * 1000.0
    plan = read_plan(o.plan)
    process_truth = read_process_truth(o.truth)
    ok = read_progress(o.progress or o.truth / "plan.progress.jsonl")
    gaps = [(z, sec(a), sec(b)) for z, l in seg["gaps"].items() for a, b, _ in l]
    excluded = [(sec(x["start"]), sec(x["end"]), x["reason"]) for x in rule.get("windows_excluded", [])]
    regime = Regime(plan, process_truth)
    n4_phases = set(rule.get("n4_phases", ["active"]))
    n4_without_object = set(rule.get("n4_without_object", {}))
    files = sorted(o.extraction.glob("*.labeled.csv"))
    if not files:
        raise SystemExit(f"no *.labeled.csv in {o.extraction} (was the labelling step run?)")
    col_ts = "bidirectional_first_seen_ms"

    header, discarded = None, Counter()
    flows_exec, actor_active, outside_plan = Counter(), Counter(), Counter()
    for f in files:
        with open_(f) as h:
            read = csv.DictReader(h)
            if header is None:
                header = read.fieldnames
            elif read.fieldnames != header:
                raise SystemExit(f"different header: {f.name}")
            for r in read:
                reason = filter_(r, t0_ms, t1_ms, col_ts)
                if reason:
                    discarded[reason] += 1
                    continue
                eid = r.get("execution_id", "")
                if eid:
                    flows_exec[eid] += 1
                    if eid not in plan:
                        outside_plan[eid] += 1
                    if r.get("phase") in n4_phases and r.get("involves_actor") == "1":
                        actor_active[eid] += 1

    executions, removed = [], {}
    for eid, p in sorted(plan.items(), key=lambda x: int(x[1]["order"])):
        v = process_truth.get(eid)
        reasons = non_compliance(eid, p, v, ok, gaps, excluded, actor_active[eid], n4_without_object)
        if reasons:
            removed[eid] = reasons
        st = (v or {}).get("start_event") or {}
        executions.append({
            "execution_id": eid, "block": p["block"], "scenario": p["scenario"], "class": p["class"],
            "pair": p["pair"], "variant": p["variant"], "level": p["level"], "form": p["form"],
            "regime": p["regime"], "segment": p["segment"],
            "d6_n3b": int(p["scenario"] == "D6" and p["level"] == "n3" and p["form"] == "6b"),
            "actor": st.get("actor", ""), "start": v["start"] if v else "", "end": v["end"] if v else "",
            "flows": flows_exec[eid], "actor_active_flows": actor_active[eid],
            "compliant": int(not reasons), "reasons": " ; ".join(reasons)})

    o.output.mkdir(parents=True, exist_ok=True)
    output = o.output / "flows.csv"
    classes, by_regime, removed_flows = Counter(), Counter(), 0
    with (o.output / "flows.csv.part").open("w", newline="", encoding="utf-8") as fo:
        w = csv.DictWriter(fo, fieldnames=header + ADDED, lineterminator="\n")
        w.writeheader()
        for f in files:
            with open_(f) as h:
                for r in csv.DictReader(h):
                    if filter_(r, t0_ms, t1_ms, col_ts):
                        continue
                    if r.get("execution_id") in removed:
                        removed_flows += 1
                        continue
                    r["regime"], r["segment"] = regime(float(r[col_ts]) / 1000.0)
                    classes[r["class"]] += 1
                    by_regime[(r["regime"], r["class"])] += 1
                    w.writerow(r)
    (o.output / "flows.csv.part").replace(output)

    win = {"rows": 0}
    if o.windows:
        cf, ef = Counter(), Counter()
        with open_(o.windows) as h, gzip.open(o.output / "windows.csv.gz.part", "wt", newline="", encoding="utf-8") as fo:
            read = csv.DictReader(h)
            w = csv.DictWriter(fo, fieldnames=list(read.fieldnames) + ADDED, lineterminator="\n")
            w.writeheader()
            for r in read:
                if r.get("class") not in CANONICAL:
                    ef[f"class {r.get('class') or '(empty)'}"] += 1
                    continue
                if not (t0_ms <= float(r["start_ms"]) and float(r["end_ms"]) <= t1_ms):
                    ef["outside window"] += 1
                    continue
                if r.get("execution_id") in removed:
                    ef["non-compliant execution"] += 1
                    continue
                r["regime"], r["segment"] = regime(float(r["start_ms"]) / 1000.0)
                cf[r["class"]] += 1
                w.writerow(r)
        (o.output / "windows.csv.gz.part").replace(o.output / "windows.csv.gz")
        win = {"rows": sum(cf.values()), "classes": dict(cf), "discarded": dict(ef)}

    with (o.output / "executions.csv").open("w", newline="", encoding="utf-8") as fo:
        w = csv.DictWriter(fo, fieldnames=list(executions[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(executions)
    expected = Counter(p["block"] == "normal" for p in plan.values())
    report = {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "window": seg["window"], "rule": str(o.rule), "rule_version": rule.get("version"), "rule_sha256": sha256(o.rule),
        "plan": {"executions": expected[False], "blocks_normal": expected[True]},
        "truths": len(process_truth), "files_flows": len(files),
        "flows": {"kept": sum(classes.values()), "classes": dict(classes),
                 "par_regime": {f"{a}/{b}": n for (a, b), n in sorted(by_regime.items())},
                 "discarded": dict(discarded), "removed_non_conformes": removed_flows,
                 "execution_id_outside_plan": dict(outside_plan)},
        "windows": win,
        "non_conformes": removed,
        "executions_conformes": sum(e["compliant"] for e in executions if e["block"] != "normal"),
        "blocks_normal_conformes": sum(e["compliant"] for e in executions if e["block"] == "normal"),
        "d6_n3b": sum(e["d6_n3b"] for e in executions),
        "aveugle_X": rule["batch"]["aveugle_X"],
    }
    (o.output / "assemblage.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    return report



class Rule:
    def __init__(self, blocking: bool, caption: str):
        self.blocking, self.caption, self.n, self.examples = blocking, caption, 0, []

    def violates(self, line: int) -> None:
        self.n += 1
        if len(self.examples) < 5:
            self.examples.append(line)


def check(o) -> dict:
    plan = read_plan(o.plan)
    seg = english(json.loads(o.segments.read_text(encoding="utf-8")))
    t0_ms, t1_ms = seg["window_s"][0] * 1000.0, seg["window_s"][1] * 1000.0
    ass = english(json.loads((o.dataset / "assemblage.json").read_text(encoding="utf-8")))
    removed = set(ass["non_conformes"])
    R = {
        "class": Rule(True, "class outside the 4 classes"),
        "transit": Rule(True, "transit different from 0"),
        "phase": Rule(True, "phase outside {∅, pre, active, post, normal}"),
        "pool": Rule(True, "background (empty execution_id) not normal or with execution labels"),
        "format_id": Rule(True, "execution_id not opaque (<collection>-<8 hex>)"),
        "outside_plan": Rule(True, "execution_id absent du plan"),
        "scenario": Rule(True, "scenario different from the plan"),
        "family": Rule(True, "class or phase inconsistent with the scenario (B, C, CE, D, normal)"),
        "difficulty": Rule(True, "difficulty outside D/CE or different from the plan level"),
        "ticket": Rule(True, "ticket_id outside B, D-n3, CE (or missing on B, D-n3, CE in active phase)"),
        "window": Rule(True, "flow start outside the batch window"),
        "retiree": Rule(True, "flow of a non-compliant execution still present"),
        "regime": Rule(True, "regime empty or outside {P, R}"),
        "horodatage": Rule(True, "unreadable start timestamp"),
    }
    f = o.dataset / "flows.csv"
    seen, target = Counter(), Counter()
    classes = Counter()
    stats_num: dict[str, Counter] = {}
    tracking: dict[str, dict] = {}
    n = 0
    text = CQ.TEXT | set(ADDED)
    with f.open(newline="", encoding="utf-8") as h:
        read = csv.DictReader(h)
        cols = read.fieldnames
        numeric_cols = [c for c in cols if c not in text]
        stats_num = {c: Counter() for c in numeric_cols}
        features = [c for c in cols if c not in set(CQ.LABELS) | set(CQ.IDENTIFYING) | set(CQ.TIMESTAMPS)
                    | set(CQ.OPTIONAL) | set(ADDED)] + ["zone", "regime"]
        tracking = {c: defaultdict(Counter) for c in features}
        for line, r in enumerate(read):
            n += 1
            cl, eid, sc, ph = r["class"], r["execution_id"], r["scenario"], r["phase"]
            classes[cl] += 1
            if cl not in CANONICAL:
                R["class"].violates(line)
            if r["transit"] != "0":
                R["transit"].violates(line)
            if ph not in PHASES:
                R["phase"].violates(line)
            if r["regime"] not in ("P", "R"):
                R["regime"].violates(line)
            try:
                t = float(r["bidirectional_first_seen_ms"])
                if not t0_ms <= t <= t1_ms:
                    R["window"].violates(line)
            except ValueError:
                R["horodatage"].violates(line)
            if not eid:
                if cl != "normal" or any(r[c] for c in ("scenario", "phase", "difficulty", "ticket_id")):
                    R["pool"].violates(line)
            else:
                seen[eid] += 1
                if eid in removed:
                    R["retiree"].violates(line)
                if not MOTIF_ID.match(eid):
                    R["format_id"].violates(line)
                p = plan.get(eid)
                if p is None:
                    R["outside_plan"].violates(line)
                else:
                    if sc != p["scenario"]:
                        R["scenario"].violates(line)
                    fam = family(p["scenario"])
                    if fam == "normal":
                        bon = cl == "normal" and ph == "normal"
                    elif cl == "normal":
                        bon = ph in ("pre", "post") and (ph == "pre" or fam == "legit_change")
                    else:
                        bon = cl == fam and ph in (("active",) if fam == "legit_change" else ("active", "post"))
                    if not bon:
                        R["family"].violates(line)
                    if cl == fam and fam != "normal":
                        target[eid] += 1
                    dif = r["difficulty"]
                    if (dif and fam != "disguised_attack") or (fam == "disguised_attack" and dif != p["level"]):
                        R["difficulty"].violates(line)
                    a_ticket = p["scenario"][:1] == "B" or p["scenario"].startswith("CE") or \
                        (p["scenario"][:1] == "D" and p["level"] == "n3")
                    if (r["ticket_id"] and not a_ticket) or (a_ticket and ph == "active" and not r["ticket_id"]):
                        R["ticket"].violates(line)
            for c in numeric_cols:
                v = r[c]
                if v == "":
                    if c not in CQ.SEMANTIC:
                        stats_num[c]["empty"] += 1
                    continue
                try:
                    x = float(v)
                except ValueError:
                    stats_num[c]["non_numeric"] += 1
                    continue
                if not math.isfinite(x):
                    stats_num[c]["non_done"] += 1
                elif x < 0:
                    stats_num[c]["negatif"] += 1
            for c in list(tracking):
                d = tracking[c]
                d[r[c]][cl] += 1
                if len(d) > CQ.CARDINALITY_MAX_TRACKED:
                    del tracking[c]

    def keys():
        with f.open(newline="", encoding="utf-8") as h:
            for r in csv.DictReader(h):
                yield f"{r['capture_file']}\t{r['id']}"

    def lines():
        with f.open(encoding="utf-8") as h:
            next(h)
            for l in h:
                yield hashlib.blake2b(l.encode(), digest_size=16).hexdigest()
    keys_duplicates = M._duplicates_external(keys(), o.dataset)
    rows_duplicates = M._duplicates_external(lines(), o.dataset)

    expected = {e for e in plan if e not in removed}
    missing = sorted(expected - set(seen))
    without_target = sorted(e for e in expected if family(plan[e]["scenario"]) != "normal" and not target[e])
    hygiene = {c: dict(s) for c, s in stats_num.items() if any(k != "empty" for k in s)}

    base = max(classes.values()) / n if n else 0
    shortcuts, alerts = [], []
    for c, d in tracking.items():
        if len(d) > CQ.CARDINALITY_SHORTCUT or len(classes) < 2:
            continue
        purity = sum(max(cnt.values()) for cnt in d.values()) / n
        shortcuts.append({"column": c, "values_distinctes": len(d), "purity": round(purity, 4),
                           "gain_sur_majoritaire": round(purity - base, 4)})
    shortcuts.sort(key=lambda x: -x["gain_sur_majoritaire"])
    for x in shortcuts:
        if x["purity"] >= 0.95 and x["gain_sur_majoritaire"] >= 0.2:
            alerts.append(f"potential shortcut: {x['column']} ({x['values_distinctes']} values, purity {x['purity']:.3f})")
    if without_target:
        alerts.append(f"executions without flows of their target class: {len(without_target)} ({without_target[:10]})")

    remove = set(CQ.IDENTIFYING) | set(CQ.TIMESTAMPS)
    with f.open(newline="", encoding="utf-8") as h, \
            gzip.open(o.dataset / "flows.without-id.csv.gz.part", "wt", newline="", encoding="utf-8") as fo:
        read = csv.DictReader(h)
        guard = [c for c in read.fieldnames if c not in remove]
        w = csv.DictWriter(fo, fieldnames=guard, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in read:
            w.writerow(r)
    (o.dataset / "flows.without-id.csv.gz.part").replace(o.dataset / "flows.without-id.csv.gz")

    failures = [f"{x.caption} : {x.n} (rows {x.examples})" for x in R.values() if x.blocking and x.n]
    if keys_duplicates:
        failures.append(f"duplicate key (capture_file, id): {keys_duplicates}")
    if rows_duplicates:
        failures.append(f"fully duplicated rows: {rows_duplicates}")
    if missing:
        failures.append(f"plan executions without any flow: {len(missing)} ({missing[:10]})")
    if hygiene:
        failures.append(f"invalid numeric values: {hygiene}")
    res = {"flows": n, "classes": dict(classes), "rules": {k: {"caption": x.caption, "violations": x.n,
                                                             "examples": x.examples} for k, x in R.items()},
           "keys_doublees": keys_duplicates, "rows_doublees": rows_duplicates,
           "coverage": {"expected": len(expected), "seen": len(set(seen) & expected), "missing": missing,
                          "without_flows_target": without_target},
           "hygiene": hygiene, "eq01_shortcuts": shortcuts[:15], "eq01_columns_removed": sorted(remove),
           "alerts": alerts, "failures": failures, "compliant": not failures}
    (o.dataset / "quality.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    md = ["# Confirmation batch cv3: checks EQ-01 to 03 (B13)", "",
          f"Flows: {n} ; classes : {dict(classes)}", "", "| EQ-03 rule | Violations |", "|---|---:|"]
    md += [f"| {x.caption} | {x.n} |" for x in R.values()]
    md += ["", f"Duplicate keys: {keys_duplicates}; duplicate rows: {rows_duplicates}",
           f"Coverage: {len(set(seen) & expected)}/{len(expected)} plan identifiers (missing: {len(missing)})",
           "", "## Alerts (information)", ""] + [f"- {a}" for a in alerts or ["aucune"]]
    md += ["", f"**Verdict : {'Compliant' if not failures else 'NOT COMPLIANT'}**"] + [f"- {e}" for e in failures]
    (o.dataset / "quality.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return res



def publishable(o) -> dict:
    o.output.mkdir(parents=True, exist_ok=True)
    res = {"date": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
           "status": "public release", "removed_private_columns": list(REMOVED_PUB),
           "renamed": {"execution_id": "execution_id"}, "files": {}}
    for src, dst in (("flows.csv", "flows.csv.gz"), ("windows.csv.gz", "windows.csv.gz")):
        s = o.dataset / src
        if not s.exists():
            continue
        n = 0
        with open_(s) as h, gzip.open(o.output / f"{dst}.part", "wt", newline="", encoding="utf-8") as fo:
            read = csv.DictReader(h)
            cols = ["execution_id" if c == "execution_id" else c for c in read.fieldnames if c not in REMOVED_PUB]
            w = csv.DictWriter(fo, fieldnames=cols, lineterminator="\n")
            w.writeheader()
            for r in read:
                r["execution_id"] = r.pop("execution_id", "")
                w.writerow({c: r[c] for c in cols})
                n += 1
        (o.output / f"{dst}.part").replace(o.output / dst)
        res["files"][dst] = {"rows": n, "private_source_sha256": sha256(s)}
    for dst in list(res["files"]):
        res["files"][dst]["sha256"] = sha256(o.output / dst)
    (o.output / "publication.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    (o.output / "SHA256SUMS").write_text("".join(f"{v['sha256']}  {k}\n" for k, v in res["files"].items()))
    return res


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("assembler")
    a.add_argument("--extraction", type=Path, required=True)
    a.add_argument("--windows", type=Path)
    a.add_argument("--truth", type=Path, required=True)
    a.add_argument("--progress", type=Path)
    a.add_argument("--plan", type=Path, required=True)
    a.add_argument("--segments", type=Path, required=True)
    a.add_argument("--rule", type=Path, default=HERE.parent / "protocol" / "B13-controle.json")
    a.add_argument("--output", type=Path, required=True)
    c = sub.add_parser("check")
    c.add_argument("--dataset", type=Path, required=True)
    c.add_argument("--plan", type=Path, required=True)
    c.add_argument("--segments", type=Path, required=True)
    p = sub.add_parser("publishable")
    p.add_argument("--dataset", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    o = ap.parse_args()
    if o.cmd == "assembler":
        r = assembler(o)
        print(f"flows kept {r['flows']['kept']} {r['flows']['classes']}; discarded {r['flows']['discarded']}")
        print(f"compliant executions {r['executions_conformes']}/{r['plan']['executions']}, normal blocks "
              f"{r['blocks_normal_conformes']}/{r['plan']['blocks_normal']}; non-compliant: {len(r['non_conformes'])}")
        for e, rs in r["non_conformes"].items():
            print(f"  {e} : {' ; '.join(rs)}")
        print(f"windows: {r['windows'].get('rows')} ; D6-n3b : {r['d6_n3b']} ; X : {r['aveugle_X']}")
        if r["flows"]["execution_id_outside_plan"]:
            sys.exit(f"STOP: execution_id outside the plan: {list(r['flows']['execution_id_outside_plan'])[:5]}")
    elif o.cmd == "check":
        r = check(o)
        print(open(o.dataset / "quality.md", encoding="utf-8").read())
        sys.exit(0 if r["compliant"] else 1)
    else:
        r = publishable(o)
        print(json.dumps(r["files"], indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
