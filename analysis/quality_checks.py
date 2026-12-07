#!/usr/bin/env python3
"""Quality checks EQ-01 to EQ-03 of a labelled dataset.

Reads a labelled flow CSV without modifying it, checks its integrity and writes a JSON and Markdown
report, an identifier-free version and a grouped split into folds.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import hashlib
import json
import math
import random
import sys
from collections import Counter, defaultdict
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from subsample import _ms, window_since_truth, ids_of_plan

CANONICAL = {"normal", "legit_change", "attack", "disguised_attack"}
LABELS = ["class", "scenario", "execution_id", "phase", "baseline_id",
              "difficulty", "ticket_id", "zone", "transit"]
D_EXECUTION = ["scenario", "phase", "baseline_id", "difficulty", "ticket_id"]
SEMANTIC = {"scenario", "execution_id", "phase", "baseline_id", "difficulty", "ticket_id",
               "involves_actor"}
OPTIONAL = ["involves_actor"]
IDENTIFYING = ["capture_file", "id", "src_ip", "dst_ip", "src_mac", "dst_mac",
                 "src_oui", "dst_oui", "src_port", "dst_port"]
TIMESTAMPS = [f"{d}_{m}_seen_ms" for d in ("bidirectional", "src2dst", "dst2src")
               for m in ("first", "last")]
TEXT = {"capture_file", "src_ip", "dst_ip", "src_mac", "dst_mac", "src_oui", "dst_oui",
         "class", "scenario", "execution_id", "phase", "difficulty", "ticket_id", "zone"}
CONSTANTS_DATASHEET = {"expiration_id", "ip_version", "vlan_id", "tunnel_id", "transit"} | {
    f"{d}_{f}_packets" for d in ("bidirectional", "src2dst", "dst2src")
    for f in ("cwr", "ece", "urg")}
CLS_OF_LETTER = {"B": "legit_change", "C": "attack", "D": "disguised_attack"}
PHASES = {"", "pre", "active", "post"}
CARDINALITY_MAX_TRACKED = 2000
CARDINALITY_SHORTCUT = 50
EXAMPLES_MAX = 5


def load_window(fpath: Path) -> tuple[float, float, list[tuple[float, float]]]:
    """[effective start, real end] (ms) and exclusions of a plans/fenetre-*.json file."""
    f = english(json.loads(fpath.read_text(encoding="utf-8")))
    start = f.get("effective_start_utc") or f["start_capture_utc"]
    end = f.get("actual_end_utc") or f.get("end_target_utc")
    if not end:
        raise SystemExit(f"{fpath}: actual end time (UTC) missing")
    excl = [(_ms(e["start_utc"]), _ms(e["end_utc"])) for e in f.get("exclusions", [])]
    return _ms(start), _ms(end), excl


def iso(ms: float | None) -> str | None:
    if ms is None or ms != ms:
        return None
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Rule:
    """Counter of a rule with a few example row numbers."""

    def __init__(self, blocking: bool, caption: str):
        self.blocking, self.caption, self.n, self.examples = blocking, caption, 0, []

    def violates(self, line: int) -> None:
        self.n += 1
        if len(self.examples) < EXAMPLES_MAX:
            self.examples.append(line)


def distribute_folds(groups: dict[str, dict], k: int, seed: int) -> dict[str, int]:
    """Deterministic greedy stratified assignment of groups to k folds."""
    rng = random.Random(seed)
    by_stratum: dict[str, list[str]] = defaultdict(list)
    for g, info in groups.items():
        by_stratum[info["stratum"]].append(g)
    fold_of: dict[str, int] = {}
    rows_fold = [0] * k
    for stratum in sorted(by_stratum):
        gs = sorted(by_stratum[stratum])
        rng.shuffle(gs)
        gs.sort(key=lambda g: -groups[g]["n"])
        n_stratum = [0] * k
        for g in gs:
            p = min(range(k), key=lambda i: (n_stratum[i], rows_fold[i], i))
            fold_of[g] = p
            n_stratum[p] += 1
            rows_fold[p] += groups[g]["n"]
    return fold_of


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dataset", type=Path, required=True, help="labelled flow CSV files")
    ap.add_argument("--output", type=Path, required=True, help="folder of reports and variants")
    ap.add_argument("--plan", type=Path, help="plan .csv (execution_id attendus)")
    ap.add_argument("--meta", type=Path, help="plan .meta.json (seed, scenarios)")
    ap.add_argument("--truth", type=Path, help="folder of *.truth.jsonl (authoritative plan window)")
    ap.add_argument("--in-window", type=Path, help="fenetre-*.json: every row must fall inside")
    ap.add_argument("--outside-window", type=Path, help="fenetre-*.json: no row may fall inside")
    ap.add_argument("--min-rep", type=int, default=5, help="minimum executions per scenario")
    ap.add_argument("--folds", type=int, default=5, help="number of EQ-02 folds (0 = no split)")
    ap.add_argument("--block-pool-s", type=int, default=3600, help="size of background blocks (s)")
    ap.add_argument("--batch", help="batch name (prefix of background groups; default: file name)")
    ap.add_argument("--seed", type=int, help="fold seed (default: subsample_seed of --meta, otherwise 0)")
    ap.add_argument("--start-col", default="bidirectional_first_seen_ms")
    ap.add_argument("--without-variants", action="store_true", help="writes neither the id-free version nor the split")
    o = ap.parse_args()

    name = o.dataset.name.removesuffix(".csv")
    batch = o.batch or name
    meta = english(json.loads(o.meta.read_text(encoding="utf-8"))) if o.meta and o.meta.exists() else None
    seed = o.seed if o.seed is not None else int((meta or {}).get("equilibre", {}).get("subsample_seed", 0))
    plan_ids = ids_of_plan(o.plan, meta) if (o.plan or meta) else set()
    win_truth = window_since_truth(o.truth, plan_ids) if o.truth else None
    win_in = load_window(o.in_window) if o.in_window else None
    win_outside = load_window(o.outside_window) if o.outside_window else None
    block_ms = o.block_pool_s * 1000.0

    R = {
        "class": Rule(True, "class outside the 4 canonical classes"),
        "transit": Rule(True, "transit different from 0 (cross-zone duplicate)"),
        "phase": Rule(True, "phase outside {∅, pre, active, post}"),
        "pool": Rule(True, "background (empty execution_id) not normal or with execution labels"),
        "scenario": Rule(True, "execution_id without scenario or inconsistent prefix"),
        "letter": Rule(True, "class inconsistent with the scenario letter (B/C/D)"),
        "difficulty": Rule(True, "difficulty outside scenario D"),
        "ticket": Rule(True, "ticket_id outside scenario B/D"),
        "outside_plan": Rule(True, "execution_id absent du plan"),
        "horodatage": Rule(True, "unreadable start timestamp"),
        "win_truth": Rule(True, "flow outside the authoritative plan window (--truth)"),
        "win_in": Rule(True, "flow outside the expected window (--in-window)"),
        "win_outside": Rule(True, "flow inside a forbidden window (--outside-window)"),
        "key": Rule(True, "duplicate key (capture_file, id)"),
        "row": Rule(True, "fully duplicated row"),
        "contenu": Rule(False, "content duplicate (identical apart from capture_file/id)"),
    }

    with o.dataset.open(encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        col = {c: i for i, c in enumerate(header)}
        missing_cols = [c for c in LABELS + ["capture_file", "id", o.start_col] if c not in col]
        if missing_cols:
            raise SystemExit(f"missing columns: {missing_cols}")
        i_cl, i_eid, i_sc, i_ph = col["class"], col["execution_id"], col["scenario"], col["phase"]
        i_cf, i_id, i_ts = col["capture_file"], col["id"], col[o.start_col]
        i_tr, i_dif, i_tk = col["transit"], col["difficulty"], col["ticket_id"]
        i_zone = col["zone"]
        without_key = [i for c, i in col.items() if c not in ("capture_file", "id")]
        numeric_cols = [(c, i) for c, i in col.items() if c not in TEXT]
        stats_num = {c: Counter() for c, _ in numeric_cols}
        first_seen = {}
        varies = set()
        features_tracked = [c for c in header if c not in set(LABELS) | set(IDENTIFYING)
                            | set(TIMESTAMPS) | set(OPTIONAL)] + ["zone"]
        tracking = {c: defaultdict(Counter) for c in features_tracked}

        keys, rows_h, contents_h = set(), set(), set()
        classes, cls_phase, zone_cls = Counter(), Counter(), Counter()
        exec_by_scen: dict[str, set] = defaultdict(set)
        target_by_exec: Counter = Counter()
        rows_by_exec: Counter = Counter()
        groups: dict[str, dict] = {}
        group_of_row: list[str] = []
        classes_group: dict[str, Counter] = defaultdict(Counter)
        ts_min, ts_max, n = math.inf, -math.inf, 0

        for line, r in enumerate(reader):
            n += 1
            cl, eid, sc, ph = r[i_cl], r[i_eid], r[i_sc], r[i_ph]
            classes[cl] += 1
            cls_phase[(cl, ph or "∅")] += 1
            zone_cls[(r[i_zone], cl)] += 1

            if cl not in CANONICAL:
                R["class"].violates(line)
            if r[i_tr] != "0":
                R["transit"].violates(line)
            if ph not in PHASES:
                R["phase"].violates(line)
            if not eid:
                if cl != "normal" or any(r[col[c]] for c in D_EXECUTION):
                    R["pool"].violates(line)
            else:
                if not sc or not eid.startswith(sc + "-"):
                    R["scenario"].violates(line)
                if plan_ids and eid not in plan_ids:
                    R["outside_plan"].violates(line)
                exec_by_scen[sc].add(eid)
                rows_by_exec[eid] += 1
                expected = CLS_OF_LETTER.get(sc[:1])
                if cl != "normal" and cl != expected:
                    R["letter"].violates(line)
                if cl == expected:
                    target_by_exec[eid] += 1
            if r[i_dif] and not sc.startswith("D"):
                R["difficulty"].violates(line)
            if r[i_tk] and sc[:1] not in ("B", "D"):
                R["ticket"].violates(line)

            try:
                ts = float(r[i_ts])
                if not math.isfinite(ts):
                    raise ValueError
            except ValueError:
                R["horodatage"].violates(line)
                ts = float("nan")
            if ts == ts:
                ts_min, ts_max = min(ts_min, ts), max(ts_max, ts)
                if win_truth and not (win_truth[0] <= ts <= win_truth[1]):
                    R["win_truth"].violates(line)
                if win_in:
                    d, f, excl = win_in
                    if not (d <= ts <= f) or any(a <= ts <= b for a, b in excl):
                        R["win_in"].violates(line)
                if win_outside and win_outside[0] <= ts <= win_outside[1]:
                    R["win_outside"].violates(line)

            dkey = (r[i_cf], r[i_id])
            if dkey in keys:
                R["key"].violates(line)
            keys.add(dkey)
            h = hashlib.blake2b("\x1f".join(r).encode(), digest_size=16).digest()
            if h in rows_h:
                R["row"].violates(line)
            rows_h.add(h)
            hc = hashlib.blake2b("\x1f".join(r[i] for i in without_key).encode(), digest_size=16).digest()
            if hc in contents_h:
                R["contenu"].violates(line)
            contents_h.add(hc)

            for c, i in numeric_cols:
                v = r[i]
                if v == "":
                    if c not in SEMANTIC:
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
            for c, i in col.items():
                if c not in varies:
                    if c not in first_seen:
                        first_seen[c] = r[i]
                    elif r[i] != first_seen[c]:
                        varies.add(c)

            for c in list(tracking):
                d = tracking[c]
                d[r[col[c]]][cl] += 1
                if len(d) > CARDINALITY_MAX_TRACKED:
                    del tracking[c]

            if eid:
                g, stratum = eid, sc
            else:
                block = int(ts // block_ms) if ts == ts else -1
                start_block = iso(block * block_ms) if block >= 0 else "inconnu"
                g, stratum = f"pool-{batch}-{start_block}", "pool"
            info = groups.get(g)
            if info is None:
                info = groups[g] = {"stratum": stratum, "n": 0}
            info["n"] += 1
            classes_group[g][cl] += 1
            group_of_row.append(g)

    failures, alerts = [], []
    rules = {}
    for k, rg in R.items():
        rules[k] = {"caption": rg.caption, "blocking": rg.blocking, "n": rg.n,
                     "rows_examples": rg.examples}
        if rg.n:
            (failures if rg.blocking else alerts).append(f"{rg.caption} : {rg.n}")

    numeric = {c: dict(s) for c, s in stats_num.items() if s}
    for c, s in numeric.items():
        failures.append(f"column {c} : " + ", ".join(f"{k} {v}" for k, v in sorted(s.items())))

    constants = sorted(c for c in header if c not in varies)
    const_unexpected = sorted(set(constants) - CONSTANTS_DATASHEET - set(LABELS) - set(OPTIONAL)
                               - set(IDENTIFYING) - set(TIMESTAMPS))
    const_missing = sorted(CONSTANTS_DATASHEET & set(header) - set(constants))
    if const_unexpected:
        alerts.append(f"constant columns missing from the datasheet: {const_unexpected}")

    coverage = {}
    if plan_ids:
        seen = {e for s in exec_by_scen.values() for e in s}
        missing, extra = sorted(plan_ids - seen), sorted(seen - plan_ids)
        if missing:
            failures.append(f"plan execution_id without any flow: {len(missing)} ({missing[:10]})")
        scen_plan = sorted({e.split("-", 1)[0] for e in plan_ids})
        sub_rep = {s: len(exec_by_scen.get(s, ())) for s in scen_plan
                    if len(exec_by_scen.get(s, ())) < o.min_rep}
        if sub_rep:
            failures.append(f"scenarios under {o.min_rep} executions: {sub_rep}")
        without_target = sorted(e for e in seen if target_by_exec[e] == 0)
        if without_target:
            alerts.append(f"executions without flows of their target class: {len(without_target)} ({without_target[:10]})")
        coverage = {"execution_ids_plan": len(plan_ids), "execution_ids_seen": len(seen),
                      "missing": missing, "en_too": extra,
                      "executions_par_scenario": {s: len(v) for s, v in sorted(exec_by_scen.items())},
                      "executions_without_flows_target": without_target}

    base = max(classes.values()) / n if n else 0
    shortcuts = []
    if len(classes) > 1:
        for c, d in tracking.items():
            if len(d) > CARDINALITY_SHORTCUT:
                continue
            purity = sum(max(cnt.values()) for cnt in d.values()) / n
            shortcuts.append({"column": c, "values_distinctes": len(d),
                               "purity": round(purity, 4), "gain_sur_majoritaire": round(purity - base, 4)})
        shortcuts.sort(key=lambda x: -x["gain_sur_majoritaire"])
        for x in shortcuts:
            if x["purity"] >= 0.95 and x["gain_sur_majoritaire"] >= 0.2:
                alerts.append(f"potential shortcut: {x['column']} ({x['values_distinctes']} values, "
                               f"purity {x['purity']:.3f})")

    folds_report = None
    fold_of = {}
    if o.folds and o.folds > 1:
        fold_of = distribute_folds(groups, o.folds, seed)
        by_fold = [Counter() for _ in range(o.folds)]
        groups_fold = [0] * o.folds
        scen_fold: dict[str, set] = defaultdict(set)
        for g, p in fold_of.items():
            by_fold[p].update(classes_group[g])
            groups_fold[p] += 1
            scen_fold[groups[g]["stratum"]].add(p)
        absent = {s: sorted(set(range(o.folds)) - ps) for s, ps in scen_fold.items()
                   if s != "pool" and len(ps) < o.folds and len(exec_by_scen.get(s, ())) >= o.folds}
        if absent:
            failures.append(f"scenarios missing from some folds: {absent}")
        folds_report = {
            "k": o.folds, "seed": seed, "block_pool_s": o.block_pool_s,
            "groups": len(groups), "groups_execution": sum(1 for g in groups.values() if g["stratum"] != "pool"),
            "groups_pool": sum(1 for g in groups.values() if g["stratum"] == "pool"),
            "group_a_cheval": 0,
            "par_fold": [{"fold": p, "groups": groups_fold[p], "flows": sum(by_fold[p].values()),
                         "classes": dict(by_fold[p])} for p in range(o.folds)],
            "scenarios_absent_of_folds": absent,
        }

    o.output.mkdir(parents=True, exist_ok=True)
    files = {}
    if not o.without_variants:
        remove = set(IDENTIFYING) | set(TIMESTAMPS)
        keep = [i for i, c in enumerate(header) if c not in remove]
        f_sid = o.output / f"{name}.without-id.csv"
        f_split = o.output / f"{name}.split.csv"
        with ExitStack() as pile:
            lr = csv.reader(pile.enter_context(o.dataset.open(encoding="utf-8", newline="")))
            next(lr)
            ws = csv.writer(pile.enter_context(f_sid.open("w", encoding="utf-8", newline="")),
                            lineterminator="\n")
            ws.writerow([header[i] for i in keep])
            wp = None
            if fold_of:
                wp = csv.writer(pile.enter_context(f_split.open("w", encoding="utf-8", newline="")),
                                lineterminator="\n")
                wp.writerow(["row", "capture_file", "id", "group", "fold"])
            for line, r in enumerate(lr):
                ws.writerow([r[i] for i in keep])
                if wp:
                    g = group_of_row[line]
                    wp.writerow([line, r[i_cf], r[i_id], g, fold_of[g]])
        files["without_id"] = {"path": str(f_sid), "columns": len(keep),
                               "columns_removed": sorted(c for c in header if c in remove)}
        if fold_of:
            files["split"] = {"path": str(f_split)}

    verdict = "Compliant" if not failures else "NOT COMPLIANT"
    report = {
        "dataset": str(o.dataset), "batch": batch, "verdict": verdict,
        "failures": failures, "alerts": alerts,
        "volumes": {"flows": n, "columns": len(header), "classes": dict(classes),
                    "cls_x_phase": {f"{c}|{p}": v for (c, p), v in sorted(cls_phase.items())},
                    "zone_x_cls": {f"{z}|{c}": v for (z, c), v in sorted(zone_cls.items())},
                    "horodatage_min": iso(ts_min if ts_min != math.inf else None),
                    "horodatage_max": iso(ts_max if ts_max != -math.inf else None)},
        "windows": {"truth": [iso(x) for x in win_truth] if win_truth else None,
                     "in": [iso(win_in[0]), iso(win_in[1])] if win_in else None,
                     "outside": [iso(win_outside[0]), iso(win_outside[1])] if win_outside else None},
        "rules": rules,
        "values_numeric": numeric,
        "constants": {"list": constants, "absentes_of_la_fiche": const_unexpected,
                       "expected_mais_variables": const_missing},
        "eq03_coverage": coverage,
        "eq01_shortcuts_top10": shortcuts[:10],
        "eq02_folds": folds_report,
        "files": files,
    }
    (o.output / f"{name}.quality.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                                   encoding="utf-8")
    (o.output / f"{name}.quality.md").write_text(report_md(report), encoding="utf-8")
    print(f"{name} : {verdict} — {n} flows, {len(failures)} failure(s), {len(alerts)} warning(s)")
    for e in failures:
        print(f"  FAIL  {e}")
    for a in alerts:
        print(f"  warning {a}")
    sys.exit(0 if not failures else 1)


def report_md(r: dict) -> str:
    v = r["volumes"]
    l = [f"# Quality check — {r['batch']}", "",
         f"**Verdict : {r['verdict']}** — {v['flows']} flows, {v['columns']} columns, "
         f"from {v['horodatage_min']} to {v['horodatage_max']}.", ""]
    if r["failures"]:
        l += ["## Blocking failures", ""] + [f"- {e}" for e in r["failures"]] + [""]
    if r["alerts"]:
        l += ["## Alerts", ""] + [f"- {a}" for a in r["alerts"]] + [""]
    l += ["## Classes", "", "| Class | Flows | Share |", "|---|---:|---:|"]
    for c, k in sorted(v["classes"].items(), key=lambda x: -x[1]):
        l.append(f"| `{c}` | {k} | {100 * k / v['flows']:.1f} % |".replace(".", ","))
    l += ["", "## EQ-03 — labels", "", "| Rule | Blocking | Violations |", "|---|---|---:|"]
    for rg in r["rules"].values():
        l.append(f"| {rg['caption']} | {'oui' if rg['blocking'] else 'non'} | {rg['n']} |")
    cov = r["eq03_coverage"]
    if cov:
        l += ["", f"Executions: {cov['execution_ids_seen']} seen / {cov['execution_ids_plan']} in the plan; "
                  f"missing {len(cov['missing'])}, extra {len(cov['en_too'])}.",
              "", "Executions per scenario: " + ", ".join(f"{s} {k}" for s, k in
                                                          cov["executions_par_scenario"].items()) + "."]
    l += ["", "## Hygiene", "",
          f"- Abnormal numeric values: {r['values_numeric'] or 'aucune'}.",
          f"- Constant columns ({len(r['constants']['list'])}) : {', '.join(r['constants']['list'])}."]
    l += ["", "## EQ-01 — identifier-free version", ""]
    if "without_id" in r["files"]:
        f = r["files"]["without_id"]
        l.append(f"`{Path(f['path']).name}` : {f['columns']} columns; removed: "
                 f"{', '.join(f['columns_removed'])}.")
    if r["eq01_shortcuts_top10"]:
        l += ["", "| Column (low cardinality) | Values | Purity | Gain / majority |", "|---|---:|---:|---:|"]
        for x in r["eq01_shortcuts_top10"]:
            l.append(f"| `{x['column']}` | {x['values_distinctes']} | {x['purity']} | {x['gain_sur_majoritaire']} |")
    p = r["eq02_folds"]
    if p:
        l += ["", "## EQ-02 — group split", "",
              f"{p['k']} folds, seed {p['seed']} ; {p['groups_execution']} execution groups + "
              f"{p['groups_pool']} background blocks of {p['block_pool_s']} s; no group straddles folds.", "",
              "| Fold | Groups | Flows | normal | legit_change | attack | disguised_attack |",
              "|---:|---:|---:|---:|---:|---:|---:|"]
        for x in p["par_fold"]:
            c = x["classes"]
            l.append(f"| {x['fold']} | {x['groups']} | {x['flows']} | {c.get('normal', 0)} | "
                     f"{c.get('legit_change', 0)} | {c.get('attack', 0)} | {c.get('disguised_attack', 0)} |")
    return "\n".join(l) + "\n"


if __name__ == "__main__":
    main()
