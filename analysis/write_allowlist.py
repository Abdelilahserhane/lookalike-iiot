#!/usr/bin/env python3
"""Write allowlist baseline (Modbus whitelist).

Question: does the simplest rule of a control engineer, "a write never allowed raises an alert",
separate legitimate changes (B) from disguised attacks (D)? Three lists: L1 (normal only), L2 (+ actor
windows of B), L3 (L2 with value ranges).
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import gzip
import json
import math
import sys
import time
import zlib
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

WIN_MS = 10_000
BLOCK_MS = 3_600_000
K = 5
WRITES = {5, 6, 15, 16}
UNITS = {"P": "P4", "R": "P6.0", "pool-P": "pool-P4.1", "pool-R": "pool-P6.0"}
SPLITS = {"P4": "folds-P4.csv", "P6.0": "folds-P6.0-paired.csv"}
KEY_WIN = ["zone", "orig_h", "resp_h", "start_ms"]
KEY_INLET = ["zone", "orig_h", "resp_h", "fc", "address", "quantity"]
COL_WRITE = KEY_WIN + ["fc", "address", "quantity", "n", "v_min", "v_max"]
LISTS = ("L1", "L2", "L3")


def zone_ip(ip: str) -> str:
    import label_flows as E
    return E.zone_ip(ip)


def exclusions(f: Path | None) -> dict[str, set[str]]:
    out: dict[str, set[str]] = defaultdict(set)
    if f and f.exists():
        with gzip.open(f, "rt", newline="", encoding="utf-8") as h:
            for r in csv.DictReader(h):
                out[r["zone"]].add(r["cx"])
    return out


def extract_unit(dossier: Path, unite: str, instr: Path | None, output: Path) -> dict:
    """Writes (fc 5, 6, 15, 16) aggregated per (window, entry): count, smallest and largest written value; instrumentation connections discarded."""
    csv.field_size_limit(1 << 24)
    ex = exclusions(instr)
    agg: dict[tuple, list] = {}
    b = Counter()
    for f in sorted(dossier.glob("*.transactions.csv.gz")):
        zone = f.name.split(".")[0]
        ex_z = ex.get(zone, set())
        with gzip.open(f, "rt", newline="", encoding="utf-8") as h:
            for r in csv.DictReader(h):
                b["transactions"] += 1
                if r["fc"] == "" or int(r["fc"]) not in WRITES or r["status"] == "orpheline":
                    continue
                if ex_z and (r["cx"] in ex_z or r.get("rep_cx") in ex_z):
                    b["writes_instrumentation"] += 1
                    continue
                if zone_ip(r["orig_h"]) not in (zone, "autre"):
                    b["copies_outside_zone"] += 1
                    continue
                ts = float(r["ts_req"] or r["ts_rep"]) * 1000.0
                k = (zone, r["orig_h"], r["resp_h"], int(math.floor(ts / WIN_MS)) * WIN_MS,
                     int(r["fc"]), r["address"], r["quantity"])
                vs = [float(v) for v in r["values"].split(";") if v != ""]
                a = agg.get(k)
                lo, hi = (min(vs), max(vs)) if vs else (math.nan, math.nan)
                if a is None:
                    agg[k] = [1, lo, hi]
                else:
                    a[0] += 1
                    if vs:
                        a[1] = lo if math.isnan(a[1]) else min(a[1], lo)
                        a[2] = hi if math.isnan(a[2]) else max(a[2], hi)
                b["writes"] += 1
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_name(output.name + ".part")
    with gzip.open(tmp, "wt", newline="", encoding="utf-8") as h:
        w = csv.writer(h, lineterminator="\n")
        w.writerow(COL_WRITE)
        for k, (n, lo, hi) in sorted(agg.items()):
            w.writerow(list(k) + [n, "" if math.isnan(lo) else f"{lo:g}", "" if math.isnan(hi) else f"{hi:g}"])
    tmp.replace(output)
    tally = dict(unite=unite, rows=len(agg), **b)
    output.with_name(output.name.replace(".csv.gz", ".summary.json")).write_text(json.dumps(tally, indent=1))
    print(json.dumps(tally, ensure_ascii=False), flush=True)
    return tally


def extract(o) -> None:
    for u in o.units:
        extract_unit(o.modbus / u, u, o.instrumentation / f"{u}.connections.csv.gz", o.output / f"writes-{u}.csv.gz")


def load_windows(f: Path):
    """Published v3 windows: identity, labels, write counts."""
    import pandas as pd
    col = KEY_WIN + ["class", "execution_id", "scenario", "involves_actor", "label_rule", "mb_writes"]
    df = pd.read_csv(f, usecols=col, keep_default_na=False, low_memory=False,
                     dtype={c: str for c in ("zone", "orig_h", "resp_h", "class", "execution_id", "scenario",
                                             "involves_actor", "label_rule")})
    df["start_ms"] = pd.to_numeric(df.start_ms).round().astype("int64")
    df["mb_writes"] = pd.to_numeric(df.mb_writes, errors="coerce").fillna(0).astype(int)
    return df


def load_writes(f: Path):
    import pandas as pd
    df = pd.read_csv(f, keep_default_na=False, na_values=[""], dtype={"zone": str, "orig_h": str, "resp_h": str,
                                                                       "address": str, "quantity": str})
    df["address"] = df.address.fillna("")
    df["quantity"] = df.quantity.fillna("")
    df["start_ms"] = df.start_ms.astype("int64")
    return df


def prepare(o):
    """Judged windows with their fold and attached writes."""
    import numpy as np
    import pandas as pd
    import ids_data as D
    part = english(json.loads(o.partition.read_text(encoding="utf-8")))["pools"]
    win, write, ctl = [], [], []
    for name, unite in UNITS.items():
        F = load_windows(o.dataset / "windows" / f"windows-{unite}.csv.gz")
        W = load_writes(o.writes / f"writes-{unite}.csv.gz")
        nW = W.groupby(KEY_WIN).n.sum().rename("n_a8").reset_index()
        m = F[KEY_WIN + ["mb_writes"]].merge(nW, on=KEY_WIN, how="outer", indicator=True)
        in_ = m.start_ms.between(F.start_ms.min(), F.start_ms.max())
        ctl.append(dict(unite=unite, writes=int(W.n.sum()),
                        without_window=int(m[(m._merge == "right_only") & in_].n_a8.sum()),
                        outside_period=int(m[(m._merge == "right_only") & ~in_].n_a8.sum()),
                        mismatched_windows=int(((m._merge == "both") & (m.n_a8 != m.mb_writes)).sum()
                                           + ((m._merge == "left_only") & (m.mb_writes > 0)).sum())))
        F = F[F["class"].isin(D.CLASSES) & (F.label_rule != "discarded")].reset_index(drop=True)
        F["block"] = (F.start_ms // BLOCK_MS).astype(int)
        if name.startswith("pool"):
            roles = {int(b): r for b, r in part[unite]["roles"].items()}
            guard = np.array([roles.get(int(b)) == "measure" for b in F.block], dtype=bool)
            ctl[-1]["pool_windows_outside_measure_discarded"] = int((~guard).sum())
            F = F[guard].reset_index(drop=True)
            F["fold"] = (F.block % K).astype(int)
        else:
            f = next(p for p in (o.dataset / "folds" / SPLITS[unite], o.dataset / "quality" / SPLITS[unite]) if p.exists())
            by_group, by_block, _ = D._folds_split(f)
            fold = np.array([by_group.get(e, -2) if e else by_block.get(int(b), int(b) % K)
                            for e, b in zip(F.execution_id, F.block)])
            if (fold == -2).any():
                raise SystemExit(f"{unite}: executions missing from the split: {sorted(set(F.execution_id[fold == -2]))[:5]}")
            F["fold"] = fold
        F["unite"] = name
        F["fid"] = np.arange(len(F)) + (sum(len(x) for x in win))
        win.append(F)
        write.append(W.merge(F[KEY_WIN + ["fid"]], on=KEY_WIN, how="inner"))
    return pd.concat(win, ignore_index=True), pd.concat(write, ignore_index=True), pd.DataFrame(ctl)


def training(F, W, k: int, list_: str):
    """Allowed entries for model k: writes of the training windows (fold != k)."""
    tr = F.fold != k
    ok = tr & (F["class"] == "normal")
    if list_ in ("L2", "L3"):
        ok |= tr & (F["class"] == "legit_change") & (F.involves_actor == "1")
    w = W[W.fid.isin(F.fid[ok])]
    return w.groupby(KEY_INLET).agg(v_lo=("v_min", "min"), v_hi=("v_max", "max")).reset_index()


def judge(F, W, k: int, A, list_: str):
    """Windows of fold k in alert (1): a write outside the list, or (L3) outside the value range."""
    import numpy as np
    t = F[F.fold == k]
    w = W[W.fid.isin(t.fid)].merge(A, on=KEY_INLET, how="left", indicator=True)
    outside = (w._merge == "left_only").to_numpy()
    if list_ == "L3":
        outside |= ((w.v_min < w.v_lo) | (w.v_max > w.v_hi)).fillna(False).to_numpy()
    al = set(w.fid[outside])
    return t.assign(alert=np.isin(t.fid, list(al)).astype(float)), w[outside]


def metrics(e, rep: int, seed: int, target: str):
    """Share of actor windows in alert per class, D - B and AUC D/B, with bootstrap per execution stratified by scenario."""
    import numpy as np
    import pandas as pd
    from stats import auc_weighted, ci, weights, ratio
    rng = np.random.default_rng([seed, zlib.crc32(target.encode())])
    W = weights(pd.factorize(e.scenario)[0], rep, rng)
    un = np.ones((1, len(e)))
    fa_, nf = e.windows_alert.to_numpy(float), e.n_windows.to_numpy(float)
    r = {"target": target, "n_executions": len(e)}
    msk = {k: (e["class"] == c).to_numpy(float) for k, c in (("B", "legit_change"), ("C", "attack"), ("D", "disguised_attack"))}
    for k, m in msk.items():
        r[f"n_{k}"] = int(m.sum())
        r[f"{k}_part"] = float(ratio(un, fa_ * m, nf * m)[0])
        r[f"{k}_part_ci_low"], r[f"{k}_part_ci_high"] = ci(ratio(W, fa_ * m, nf * m))
        r[f"{k}_exec"] = float(ratio(un, (fa_ > 0) * m, m)[0])
    mB, mD = msk["B"], msk["D"]
    r["D_minus_B"] = r["D_part"] - r["B_part"]
    r["D_minus_B_ci_low"], r["D_minus_B_ci_high"] = ci(ratio(W, fa_ * mD, nf * mD) - ratio(W, fa_ * mB, nf * mB))
    s = (fa_ / nf)
    jD, jB = np.flatnonzero(mD), np.flatnonzero(mB)
    r["AUC_DB"] = float(auc_weighted(s[jD], s[jB], np.ones((1, len(jD))), np.ones((1, len(jB))))[0])
    r["AUC_DB_ci_low"], r["AUC_DB_ci_high"] = ci(auc_weighted(s[jD], s[jB], W[:, jD], W[:, jB]))
    return r


def _p(x, d=1):
    return "—" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{100 * x:.{d}f}".replace(".", ",")


def evaluate(o) -> None:
    import numpy as np
    import pandas as pd
    import false_alarms as A6
    t0 = time.time()
    o.output.mkdir(parents=True, exist_ok=True)
    F, W, ctl = prepare(o)
    ctl.to_csv(o.output / "rattachement.csv", index=False)
    print(ctl.to_string(index=False), flush=True)
    summary, txt = [], ["# A8 — write allowlist (P+R, P6 folds, 10 s windows per pair)", "",
                       "Share of actor windows alerted (as in P6.4); “exec.” = executions with at least one "
                       "window alerted (no chance level here: no threshold, a normal window alerts only on a new write).", ""]
    for list_ in LISTS:
        d = o.output / list_
        d.mkdir(exist_ok=True)
        jug, outside, sizes = [], [], []
        for k in o.folds:
            A = training(F, W, k, list_)
            sizes.append(dict(fold=k, inputs=len(A)))
            t, h = judge(F, W, k, A, list_)
            jug.append(t)
            outside.append(h.assign(fold=k))
        S = pd.concat(jug, ignore_index=True)
        H = pd.concat(outside, ignore_index=True)
        act = S[(S.execution_id != "") & (S["class"] != "normal") & (S.involves_actor == "1") & S.unite.isin(["P", "R"])]
        g = act.groupby(["unite", "execution_id"]).agg(scenario=("scenario", "first"), cls=("class", "first"),
                                                       n_windows=("alert", "size"),
                                                       windows_alert=("alert", "sum")).reset_index().rename(columns={"cls": "class"})
        g.to_csv(d / "executions.csv", index=False)
        met = []
        for u in ("P", "R"):
            r = metrics(g[g.unite == u].reset_index(drop=True), o.rep, o.seed_bootstrap, u)
            r["fa_normal_batch"] = float(S[(S.unite == u) & (S["class"] == "normal")].alert.mean())
            r["list"] = list_
            r["inputs_moy"] = float(np.mean([x["inputs"] for x in sizes]))
            met.append(r)
        met = pd.DataFrame(met)
        met.to_csv(d / "metrics.csv", index=False)
        summary.append(met)
        ps = g.assign(share=g.windows_alert / g.n_windows).groupby(["unite", "scenario"]).agg(
            n=("share", "size"), share=("share", "mean"), exec=("windows_alert", lambda x: float((x > 0).mean()))).reset_index()
        ps.to_csv(d / "par-scenario.csv", index=False)
        H = H.merge(S[["fid", "class", "involves_actor", "unite"]], on="fid")
        top = H.groupby(["class", "zone", "orig_h", "resp_h", "fc", "address", "quantity"]).n.sum() \
               .reset_index().sort_values(["class", "n"], ascending=[True, False]).groupby("class").head(5)
        top.to_csv(d / "inputs-en-alert.csv", index=False)
        n = S[S["class"] == "normal"].copy()
        n["target"] = n.unite.map({"pool-P": "pool-P", "pool-R": "pool-R", "P": "batch-P", "R": "batch-R"})
        d6 = d / "fa-day"
        d6.mkdir(exist_ok=True)
        fb = n.groupby(["target", "fold", "block"]).agg(n=("alert", "size"), alerts=("alert", "sum")).reset_index()
        fb["alerts_drawn"] = fb.alerts
        fb.assign(model="list", dataset=list_, domain="all")[A6.COLS_BLOCKS].to_csv(d6 / "fa-blocks.csv", index=False)
        n[n.alert > 0].assign(model="list", dataset=list_, domain="all", t_ms=lambda x: x.start_ms)[
            ["model", "dataset", "target", "domain", "t_ms"]].to_csv(d6 / "alerts.csv.gz", index=False)
        lb = []
        for c in sorted(set(fb.target)):
            if c.startswith("pool"):
                hp = A6.hours_partition(o.partition, o.plans, UNITS[c])
                lb += [dict(target=c, block=b, hours=x) for b, x in hp.items() if b % K in o.folds]
            else:
                lb += [dict(target=c, block=int(b), hours=1.0) for b in sorted(set(fb.block[fb.target == c]))]
        pd.DataFrame(lb).to_csv(d6 / "blocks.csv", index=False)
        fj = A6.summarise(argparse.Namespace(output=d6, rep=o.rep, seed_bootstrap=o.seed_bootstrap))
        txt += [f"## {list_}" + (" (main)" if list_ == "L2" else ""), "",
                "| Target | B [CI] | D [CI] | D − B [CI] | C [CI] | AUC D/B [CI] | exec. B / D / C | normal FA (batches) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|"]
        for _, r in met.iterrows():
            txt.append(f"| {r.target} | {_p(r.B_part)} % [{_p(r.B_part_ci_low)} ; {_p(r.B_part_ci_high)}] | "
                       f"{_p(r.D_part)} % [{_p(r.D_part_ci_low)} ; {_p(r.D_part_ci_high)}] | "
                       f"{_p(r.D_minus_B)} [{_p(r.D_minus_B_ci_low)} ; {_p(r.D_minus_B_ci_high)}] | "
                       f"{_p(r.C_part)} % [{_p(r.C_part_ci_low)} ; {_p(r.C_part_ci_high)}] | "
                       f"{r.AUC_DB:.3f} [{r.AUC_DB_ci_low:.3f} ; {r.AUC_DB_ci_high:.3f}] | "
                       f"{_p(r.B_exec, 0)} / {_p(r.D_exec, 0)} / {_p(r.C_exec, 0)} % | {_p(r.fa_normal_batch, 3)} % |")
        txt += ["", "| Target (normal) | Windows/day | Rate | Alerts/day [CI] | Episodes/day [CI] |", "|---|---:|---:|---:|---:|"]
        for _, r in fj.iterrows():
            txt.append(f"| {r.target} | {r.rows_day:.0f} | {_p(r.rate, 3)} % | {r.alerts_day:.1f} [{r.alerts_day_ci_low:.1f} ; "
                       f"{r.alerts_day_ci_high:.1f}] | {r.episodes_day:.1f} [{r.episodes_day_ci_low:.1f} ; {r.episodes_day_ci_high:.1f}] |")
        txt += ["", "| Target | Scenario | n | Actor windows alerted | Executions with alert |", "|---|---|---:|---:|---:|"]
        txt += [f"| {r.unite} | {r.scenario} | {r.n} | {_p(r.share)} % | {_p(r.exec, 0)} % |"
                for _, r in ps.sort_values(["unite", "scenario"]).iterrows()]
        txt += ["", "Most frequent entries outside the list, per window class:", "",
                "| Class | Zone | Source | Destination | fc | Address | Quantity | Writes |", "|---|---|---|---|---:|---:|---:|---:|"]
        txt += [f"| {r['class']} | {r.zone} | {r.orig_h} | {r.resp_h} | {r.fc} | {r.address} | {r.quantity} | {r.n} |"
                for _, r in top.iterrows()]
        txt.append("")
    C = [dict(check=f"attachment {r.unite}: writes without a published window (within the period)", value=r.without_window,
              expected="0", compliant=r.without_window == 0) for _, r in ctl.iterrows()]
    C += [dict(check=f"attachment {r.unite}: windows whose count differs from mb_ecritures", value=r.mismatched_windows,
               expected="0", compliant=r.mismatched_windows == 0) for _, r in ctl.iterrows()]
    for u in UNITS.values():
        b = english(json.loads((o.writes / f"writes-{u}.summary.json").read_text()))
        C.append(dict(check=f"information : {u}, instrumentation writes discarded", value=b.get("writes_instrumentation", 0),
                      expected="information", compliant=True))
    pools = F[F.unite.str.startswith("pool")]
    roles = {u: {int(b): r for b, r in english(json.loads(o.partition.read_text(encoding="utf-8")))["pools"][u]["roles"].items()}
             for u in ("pool-P4.1", "pool-P6.0")}
    outside = sum(roles[UNITS[u]].get(int(b)) != "measure" for u, b in zip(pools.unite, pools.block))
    C.append(dict(check="partition: pool windows judged outside the measurement", value=int(outside), expected="0", compliant=outside == 0))
    C = pd.DataFrame(C)
    C.to_csv(o.output / "checks.csv", index=False)
    txt += ["## Checks", "", "| Check | Value | Expected | Compliant |", "|---|---:|---|---|"]
    txt += [f"| {r.check} | {r.value} | {r.expected} | {r.compliant} |" for _, r in C.iterrows()]
    pd.concat(summary).to_csv(o.output / "metrics.csv", index=False)
    (o.output / "table-a8.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    (o.output / "config.json").write_text(json.dumps(dict(lists=list(LISTS), main="L2", folds=o.folds, rep=o.rep,
                                                          duration_s=round(time.time() - t0, 1)), indent=1), encoding="utf-8")
    print("\n".join(txt))
    if not C.compliant.all():
        print("CHECK NOT COMPLIANT", file=sys.stderr)
        sys.exit(1)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="command", required=True)
    x = sp.add_parser("extract")
    x.add_argument("--modbus", type=Path, default=Path("/srv/iiot/captures/modbus-v3"))
    x.add_argument("--instrumentation", type=Path, default=Path("/srv/iiot/captures/private/instrumentation-v3"))
    x.add_argument("--units", nargs="*", default=list(UNITS.values()))
    x.add_argument("--output", type=Path, required=True)
    e = sp.add_parser("evaluate")
    e.add_argument("--dataset", type=Path, required=True, help="dataset-v3-pub (windows/, folds/)")
    e.add_argument("--writes", type=Path, required=True)
    e.add_argument("--partition", type=Path, default=HERE / "v3" / "partition-pools.json")
    e.add_argument("--plans", type=Path, default=HERE.parent / "plans")
    e.add_argument("--folds", default="0,1,2,3,4")
    e.add_argument("--rep", type=int, default=10_000)
    e.add_argument("--seed-bootstrap", type=int, default=20261109)
    e.add_argument("--output", type=Path, required=True)
    o = ap.parse_args(argv)
    if o.command == "evaluate":
        o.folds = [int(p) for p in o.folds.split(",")]
    {"extract": extract, "evaluate": evaluate}[o.command](o)


if __name__ == "__main__":
    main()
