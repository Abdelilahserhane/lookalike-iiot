#!/usr/bin/env python3
"""False alarms PER DAY on normal traffic, complete flows, 7 models.

Rates (share of normal in alert) are turned into what an operator counts: alerts and alert episodes
per day, with bootstrap confidence intervals over hourly blocks.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import hashlib
import json
import os
import sys
import time
import warnings
import zlib
from argparse import Namespace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

BLOCK_MS = 3_600_000
EPISODE_MS = 300_000
RATE = 0.01
SOURCE = "P+R"
K = 5
MODELS = [("lgbm", "J1"), ("lgbm", "J6"), ("ae", "J1"), ("ae", "J6"), ("if", "J6"), ("lof", "J6"),
           ("ocsvm", "J6")]
POOL_PARTITION = {"pool-P": "pool-P4.1", "pool-R": "pool-P6.0", "pool-R-scale": "pool-P6.0",
                  "pool-R-complete": "pool-P6.0"}
COLS_BLOCKS = ["model", "dataset", "target", "domain", "fold", "block", "n", "alerts", "alerts_drawn"]


def pool_complete(o) -> dict:
    """Copy of the complete pool without orchestrator instrumentation flows (standard library only)."""
    import instrumentation as INS
    csv.field_size_limit(1 << 24)
    win = INS.read_windows(o.instrumentation / "windows-instrumentation.csv")
    cx = INS.read_connections(o.instrumentation / f"{o.unite}.connections.csv.gz")
    corr = INS.Mapping(cx, win)
    n = {"source_rows": 0, "rows_gardees": 0, "instrumentation_connection": 0, "instrumentation_temps": 0}
    o.output.parent.mkdir(parents=True, exist_ok=True)
    tmp = o.output.with_suffix(o.output.suffix + ".part")
    with o.complete.open(encoding="utf-8", newline="") as h, tmp.open("w", encoding="utf-8", newline="") as s:
        r = csv.DictReader(h)
        w = csv.DictWriter(s, fieldnames=r.fieldnames, lineterminator="\n")
        w.writeheader()
        for row in r:
            n["source_rows"] += 1
            nat = corr.nature(row)
            if nat:
                n[f"instrumentation_{nat}"] += 1
                continue
            w.writerow(row)
            n["rows_gardees"] += 1
    tmp.replace(o.output)
    hsh = hashlib.sha256()
    with o.output.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            hsh.update(b)
    tally = dict(n, source=str(o.complete), output=str(o.output), sha256=hsh.hexdigest(),
                 connections_instrumentation_unite=len(cx))
    o.output.with_suffix(".summary.json").write_text(json.dumps(tally, indent=2), encoding="utf-8")
    print(json.dumps(tally, ensure_ascii=False))
    return tally


def hours_partition(partition: Path, plans: Path, pool: str) -> dict[int, float]:
    """MEASUREMENT blocks of a pool and their effective duration (h), partial edge blocks included."""
    import pool_partition as PA
    p = english(json.loads(partition.read_text(encoding="utf-8")))["pools"][pool]
    per = english(json.loads((plans / Path(p["period"]).name).read_text(encoding="utf-8")))
    d, f = PA.ms(per["effective_start_utc"]), PA.ms(per["actual_end_utc"])
    excl = [(PA.ms(e["start_utc"]), PA.ms(e["end_utc"])) for e in per.get("exclusions", [])]
    out = {}
    for b, role in p["roles"].items():
        if role != "measure":
            continue
        b = int(b)
        a, z = max(b * BLOCK_MS, d), min((b + 1) * BLOCK_MS, f)
        dur = max(0, z - a) - sum(max(0, min(z, ez) - max(a, ea)) for ea, ez in excl)
        out[b] = dur / BLOCK_MS
    return out


_CACHE: dict = {}


def load_pool_complete(f: Path, roles: dict | None, chunk: int = 200_000):
    """Complete pool (about 1.5 M flows) loaded in bounded memory: chunked reading, J1 variables as float32, normal without transit, MEASUREMENT blocks only."""
    import numpy as np
    import pandas as pd
    import ids_data as D
    feats = D.J1
    num = sorted(set(feats + ["bidirectional_duration_ms", "bidirectional_packets", "bidirectional_first_seen_ms",
                              "bidirectional_last_seen_ms"]))
    header = pd.read_csv(f, nrows=0).columns
    missing = [c for c in num + ["class", "transit"] if c not in header]
    if missing:
        raise SystemExit(f"{f.name}: missing columns {missing[:5]}")
    dt = {c: "float32" for c in num if not c.endswith("_seen_ms")}
    dt.update({c: "float64" for c in num if c.endswith("_seen_ms")}, **{"class": str, "transit": str})
    X, t0, t1, of, pq, read, gap = [], [], [], [], [], 0, 0
    for m in pd.read_csv(f, usecols=num + ["class", "transit"], dtype=dt, keep_default_na=False,
                         na_values=[""], chunksize=chunk):
        read += len(m)
        m = m[(m["class"] == "normal") & m["transit"].isin(["0", ""])]
        b = (m["bidirectional_first_seen_ms"].to_numpy() // D.BLOCK_MS).astype(np.int64)
        if roles is not None:
            g = np.array([roles.get(int(x)) == "measure" for x in b], dtype=bool)
            gap += int((~g).sum())
            m = m[g]
        X.append(m[feats].fillna(D.MISSING).to_numpy(dtype=np.float32))
        t0.append(m["bidirectional_first_seen_ms"].to_numpy())
        t1.append(m["bidirectional_last_seen_ms"].to_numpy())
        of.append(m["bidirectional_duration_ms"].to_numpy())
        pq.append(m["bidirectional_packets"].to_numpy())
    X = np.concatenate(X) if X else np.zeros((0, len(feats)), np.float32)
    start = np.concatenate(t0) if t0 else np.zeros(0)
    n = len(X)
    group = np.char.add("pool-", (start // D.BLOCK_MS).astype(np.int64).astype(str)).astype(object)
    empty = np.full(n, "", dtype=object)
    block = D.Block("pool-R-complete", "R", pd.DataFrame(X, columns=feats), np.full(n, "normal", dtype=object),
                  group, np.full(n, -1, dtype=int), empty, empty.copy(), empty.copy(),
                  {"source": str(f), "dataset": "J1", "level": "flows", "v3": False},
                  {"duration_ms": np.concatenate(of) if of else np.zeros(0), "packets": np.concatenate(pq) if pq else np.zeros(0),
                   "t_start_ms": start, "t_end_ms": np.concatenate(t1) if t1 else np.zeros(0)})
    return block, read, gap


def _data(dset: str, o):
    """Batches of the dataset (pools filtered by the partition) and, for J1, the complete R pool (measurement blocks)."""
    import ids_data as D
    if dset in _CACHE:
        return _CACHE[dset]
    _CACHE.clear()
    src = D.Sources(o.dataset, o.windows, o.quality or o.dataset / "quality")
    batches = src.batches(dset)
    info = {"blocks_read": {k: list(v) for k, v in src.blocks_read.items()}, "v3": src.v3,
            "partition_sha256": src.partition_sha256}
    if dset == "J1" and o.pool_r_complete:
        c, read, gap = load_pool_complete(o.pool_r_complete, src.roles["pool-P6.0"] if src.v3 else None)
        info["pool_r_complete"] = {"rows_lues": read, "discarded_partition": gap, "gardees": len(c)}
        batches["pool-R-complete"] = c
    _CACHE[dset] = (batches, info)
    return _CACHE[dset]


def _targets(dset: str, batches: dict, fold: int):
    """(target name, Block) judged by the fold model: pool blocks with block mod 5 = fold, and normal rows of the batches in the fold."""
    import ids_data as D
    out = []
    for name in ("pool-P", "pool-R", "pool-R-complete"):
        if name not in batches:
            continue
        b = batches[name]
        b = b.sub((D.block_of_group(b.group) % K) == fold)
        out.append(("pool-R-scale" if (name == "pool-R" and dset == "J1") else name, b))
    for r in ("P", "R"):
        if dset == "J1" and r == "R":
            continue
        b = batches[r]
        out.append((f"batch-{r}", b.sub((b.fold == fold) & (b.y == "normal"))))
    return out


def _domains(b, dset: str):
    import numpy as np
    yield "all", np.ones(len(b), bool)
    if "has_modbus" in b.brut:
        yield "j6m", np.asarray(b.brut["has_modbus"], bool)


def _aggregate(model, dset, target, fold, b, weights, seed):
    """Counts per block (n, expected alerts, drawn alerts) and timestamps of the drawn alerts."""
    import numpy as np
    import pandas as pd
    t = np.asarray(b.brut["t_start_ms"], dtype=float)
    block = (t // BLOCK_MS).astype(np.int64)
    rng = np.random.default_rng([seed, zlib.crc32(f"{model}|{dset}|{target}|{fold}".encode())])
    tire = rng.random(len(weights)) < weights
    lines, alerts = [], []
    for dom, m in _domains(b, dset):
        x = pd.DataFrame({"block": block[m], "a": weights[m], "t": tire[m]})
        g = x.groupby("block").agg(n=("a", "size"), alerts=("a", "sum"), alerts_drawn=("t", "sum")).reset_index()
        lines.append(g.assign(model=model, dataset=dset, target=target, domain=dom, fold=fold))
        alerts.append(pd.DataFrame({"model": model, "dataset": dset, "target": target, "domain": dom,
                                     "t_ms": t[m & tire].astype(np.int64)}))
    return lines, alerts


def job(model: str, dset: str, fold: int, o) -> dict:
    import numpy as np
    import pandas as pd
    import ids_data as D
    warnings.simplefilter("ignore")
    t0 = time.time()
    batches, info = _data(dset, o)
    repro = []
    if model == "lgbm":
        from feature_contributions import learn_p61
        o61 = Namespace(seed=o.seed_p61, n_trees=o.n_trees, n_trees_windows=o.n_trees_windows,
                        n_trees_setting=o.n_trees_setting, cap_windows=o.cap_windows)
        s, cols, n_app = learn_p61(dset, SOURCE, fold, batches, o61)
        cls = lambda b: np.array(D.CLASSES)[s.probas(b.X[cols].to_numpy())["lgbm"].argmax(1)]
        weights_of = lambda b: np.isin(cls(b), list(D.ALERT)).astype(float)
        for r in ("P", "R"):
            idx = np.flatnonzero(batches[r].fold == fold)
            repro.append(("predictions", pd.DataFrame({"target": r, "fold": str(fold), "idx": idx,
                                                       "pred_a6": cls(batches[r].sub(batches[r].fold == fold))})))
        for name in ("pool-P", "pool-R"):
            b = batches[name].sub((D.block_of_group(batches[name].group) % K) == fold)
            p = cls(b)
            g = pd.DataFrame({"cluster": b.group, "ev": p != "normal", "al": np.isin(p, list(D.ALERT))}) \
                .groupby("cluster").agg(n=("ev", "size"), events=("ev", "sum"), alerts=("al", "sum")).reset_index()
            repro.append(("clusters", g.assign(dataset=dset, fold=str(fold), pool=name)))
        threshold_info = {}
    else:
        import anomaly_detectors as P62
        g62 = o.seed_p62 + 1 + fold
        dec = P62.split(batches, "A", SOURCE, fold, g62)
        app = dec.app
        if o.cap_app and len(app) > o.cap_app:
            guard = np.zeros(len(app), bool)
            guard[np.random.default_rng(g62).choice(len(app), o.cap_app, replace=False)] = True
            app = app.sub(guard)
        m = P62.Detector(model, g62).fit(P62._X(app, model))
        v, q, p_eg = P62.threshold(m.score(P62._X(dec.calib["batches"], model)), RATE)
        weights_of = lambda b: P62.alert(m.score(P62._X(b, model)), v, q)
        n_app = len(app)
        threshold_info = {"threshold": v, "q_equality": q, "part_equality": p_eg}
        for name in ("pool-P", "pool-R"):
            b = dec.targets[name][0]
            repro.append(("pools", pd.DataFrame([{"detector": model, "dataset": dset, "fold": str(fold), "target": name,
                                                  "n": len(b), "fa_a6": float(weights_of(b).mean()) if len(b) else np.nan}])))
    blocks, alerts = [], []
    for target, b in _targets(dset, batches, fold):
        if not len(b):
            continue
        l, a = _aggregate(model, dset, target, fold, b, weights_of(b), o.seed_draw)
        blocks += l
        alerts += a
    return {"blocks": pd.concat(blocks, ignore_index=True) if blocks else None,
            "alerts": pd.concat(alerts, ignore_index=True) if alerts else None, "repro": repro,
            "info": info, "summary": dict(model=model, dataset=dset, fold=fold, n_app=n_app, **threshold_info,
                                         duration_s=round(time.time() - t0, 1))}


def checks(res: list[dict], o):
    import numpy as np
    import pandas as pd
    out = []
    def lst(name):
        return [x for r in res for k, x in r["repro"] if k == name]
    ref = o.ref_a4
    pools = lst("pools")
    if pools and ref and (ref / "p6.2" / "eval" / "pools.csv").exists():
        a = pd.concat(pools)
        p = pd.read_csv(ref / "p6.2" / "eval" / "pools.csv", dtype={"fold": str})
        p = p[(p.variant == "A") & (p.source == SOURCE) & (p.calibration == "batches") & np.isclose(p.rate, RATE)]
        x = a.merge(p[["detector", "dataset", "fold", "target", "n", "fa"]], on=["detector", "dataset", "fold", "target"],
                    how="left", suffixes=("", "_ref"))
        for (d, j), g in x.groupby(["detector", "dataset"]):
            out.append(dict(check="anomalies = pools.csv de P6.2 (A4 g0)", model=d, dataset=j,
                            value=float((g.fa_a6 - g.fa).abs().max()), expected="<= 1e-9",
                            compliant=bool(g.fa.notna().all() and (g.n == g.n_ref).all()
                                          and (g.fa_a6 - g.fa).abs().max() <= 1e-9)))
    preds = lst("predictions")
    f = ref / "p6.1" / "eval" / "predictions.csv.gz" if ref else None
    if preds and f and f.exists():
        chunks = pd.read_csv(f, dtype={"fold": str}, keep_default_na=False, chunksize=500_000,
                               usecols=["experience", "schema", "model", "source", "fold", "target", "idx", "pred"])
        r = pd.concat([m[(m.schema == "etages") & (m.model == "lgbm") & (m.source == SOURCE)
                         & m.experience.isin(["J1", "J6"])] for m in chunks], ignore_index=True)
        for dset in ("J1", "J6"):
            a = [p.assign(dataset=dset) for rr in res if rr["summary"]["model"] == "lgbm" and rr["summary"]["dataset"] == dset
                 for k, p in rr["repro"] if k == "predictions"]
            if not a:
                continue
            x = pd.concat(a).merge(r[r.experience == dset], on=["target", "fold", "idx"], how="left")
            out.append(dict(check="LightGBM = P6.1 predictions.csv.gz (folds of the batches)", model="lgbm", dataset=dset,
                            value=float((x.pred == x.pred_a6).mean()), expected="1",
                            compliant=bool(x.pred.notna().all() and (x.pred == x.pred_a6).all())))
    clusters = lst("clusters")
    f = ref / "p6.4" / "pools" / "pools-clusters.csv" if ref else None
    if clusters and f and f.exists():
        r = pd.read_csv(f, dtype={"fold": str, "cluster": str})
        r = r[r.source == SOURCE]
        a = pd.concat(clusters)
        a = a[a.dataset.isin(set(r.dataset))]
        if len(a):
            x = a.merge(r, on=["dataset", "fold", "pool", "cluster"], how="left", suffixes=("", "_ref"))
            ok = x.n_ref.notna() & (x.n == x.n_ref) & (x.events == x.events_ref) & (x.alerts == x.alerts_ref)
            out.append(dict(check="LightGBM J1 = P6.4 pools-grappes.csv (A4 g0)", model="lgbm", dataset="J1",
                            value=float(ok.mean()), expected="1", compliant=bool(ok.all())))
    return pd.DataFrame(out, columns=["check", "model", "dataset", "value", "expected", "compliant"])


def release() -> None:
    """Releases memory between two datasets (in-process cache with n_jobs = 1, loky workers otherwise)."""
    import gc
    from joblib.externals.loky import get_reusable_executor
    _CACHE.clear()
    get_reusable_executor().shutdown(wait=True)
    gc.collect()


def compute(o) -> None:
    import pandas as pd
    from joblib import Parallel, delayed
    o.output.mkdir(parents=True, exist_ok=True)
    models = [m for m in MODELS if f"{m[0]}:{m[1]}" in o.models] if o.models else MODELS
    t0, res = time.time(), []
    for dset in ("J1", "J6"):
        tj = [(m, j, p) for m, j in models if j == dset for p in o.folds]
        if not tj:
            continue
        n_jobs = o.n_jobs_j1 if dset == "J1" else o.n_jobs
        t = time.time()
        res += Parallel(n_jobs=n_jobs)(delayed(job)(m, j, p, o) for m, j, p in tj)
        release()
        print(f"[{dset}] {len(tj)} models in {time.time() - t:.0f} s", flush=True)
    blocks = pd.concat([r["blocks"] for r in res if r["blocks"] is not None], ignore_index=True)
    blocks[COLS_BLOCKS].sort_values(COLS_BLOCKS[:6]).to_csv(o.output / "fa-blocks.csv", index=False)
    al = pd.concat([r["alerts"] for r in res if r["alerts"] is not None], ignore_index=True)
    al.sort_values(["model", "dataset", "target", "domain", "t_ms"]).to_csv(o.output / "alerts.csv.gz", index=False)
    info = res[0]["info"]
    lb = []
    for target in sorted(set(blocks.target)):
        pool = POOL_PARTITION.get(target)
        if pool and info["v3"]:
            h = hours_partition(o.partition, o.plans, pool)
        else:
            h = {int(b): 1.0 for b in sorted(set(blocks.block[blocks.target == target]))}
        lb += [dict(target=target, block=b, hours=x) for b, x in sorted(h.items()) if not pool or b % K in o.folds]
    lb = pd.DataFrame(lb)
    lb.to_csv(o.output / "blocks.csv", index=False)
    c = checks(res, o)
    if info["v3"]:
        outside = blocks.merge(lb[["target", "block"]].assign(m=1), on=["target", "block"], how="left")
        outside = outside[outside.target.isin(list(POOL_PARTITION)) & outside.m.isna()]
        c.loc[len(c)] = dict(check="partition: pool blocks judged outside the measurement", model="all", dset="",
                             value=float(outside.block.nunique()), expected="0", compliant=outside.empty)
    w = blocks[(blocks.dataset == "J6") & blocks.target.str.startswith("pool")]
    if len(w):
        t = w.pivot_table(index=["model", "target", "fold", "block"], columns="domain", values="n", fill_value=0)
        without = int((t.get("all", 0) - t.get("j6m", 0)).sum()) // max(1, w.model.nunique())
        c.loc[len(c)] = dict(check="pools: windows without Modbus (a_modbus = 0)", model="", dset="J6",
                             value=float(without), expected="0", compliant=without == 0)
    e = blocks[(blocks.target == "pool-R-scale") & (blocks.domain == "all")].groupby(["model", "block"]).n.sum()
    k = blocks[(blocks.target == "pool-R-complete") & (blocks.domain == "all")].groupby(["model", "block"]).n.sum()
    if len(e) and len(k):
        x = pd.concat({"scale": e, "complete": k}, axis=1).fillna(0)
        c.loc[len(c)] = dict(check="complete R pool >= published sample (each block)", model="J1", dset="J1",
                             value=float((x.complete >= x.scale).mean()), expected="1", compliant=bool((x.complete >= x.scale).all()))
        if o.manifest_complete and o.manifest_complete.exists():
            from datetime import datetime, timezone
            man = english(json.loads(o.manifest_complete.read_text(encoding="utf-8")))["flows_par_hour"]
            n_count = k.groupby("block").max()
            deviations = [int(man.get(datetime.fromtimestamp(b * 3600, tz=timezone.utc).strftime("%Y-%m-%dT%H"), 0) - n)
                      for b, n in n_count.items()]
            c.loc[len(c)] = dict(check="complete R pool: manifest - judged flows (sum of gaps, = instrumentation)",
                                 model="J1", dataset="J1", value=float(sum(deviations)), expected=">= 0",
                                 compliant=min(deviations) >= 0)
    c.to_csv(o.output / "checks.csv", index=False)
    with (o.output / "journal.jsonl").open("w", encoding="utf-8") as h:
        for r in res:
            h.write(json.dumps(r["summary"], default=float) + "\n")
    (o.output / "config.json").write_text(json.dumps({
        "models": [f"{m}:{j}" for m, j in models], "folds": o.folds, "source": SOURCE, "rate": RATE,
        "calibration": "batches", "episode_ms": EPISODE_MS, "partition_sha256": info["partition_sha256"],
        "blocks_read": info["blocks_read"], "pool_r_complete": str(o.pool_r_complete or ""),
        "pool_r_complete_rows": next((r["info"]["pool_r_complete"] for r in res if "pool_r_complete" in r["info"]), None),
        "args": {k: str(v) for k, v in vars(o).items() if k != "function"},
        "duration_s": round(time.time() - t0, 1)}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(c.to_string(index=False))
    print(f"Finished in {time.time() - t0:.0f} s : {o.output}")
    if not c.compliant.all():
        sys.exit(1)


def episodes(t_ms):
    """Start of each episode: an alert opens an episode if the previous one is more than 5 min old."""
    import numpy as np
    t = np.sort(np.asarray(t_ms, dtype=np.int64))
    if not len(t):
        return t
    return t[np.r_[True, np.diff(t) > EPISODE_MS]]


def by_day(W, num, h):
    import numpy as np
    with np.errstate(invalid="ignore", divide="ignore"):
        return 24.0 * (W @ num) / (W @ h)


def summarise(o):
    import numpy as np
    import pandas as pd
    from stats import ci, weights
    fb = pd.read_csv(o.output / "fa-blocks.csv")
    lb = pd.read_csv(o.output / "blocks.csv")
    al = pd.read_csv(o.output / "alerts.csv.gz")
    lines = []
    for target, gb in lb.groupby("target", sort=True):
        blocks = gb.block.to_numpy()
        h = gb.hours.to_numpy(dtype=float)
        rng = np.random.default_rng([o.seed_bootstrap, zlib.crc32(target.encode())])
        W = weights(np.zeros(len(blocks), int), o.rep, rng)
        un = np.ones((1, len(blocks)))
        for (mod, dset, dom), g in fb[fb.target == target].groupby(["model", "dataset", "domain"]):
            s = g.groupby("block")[["n", "alerts", "alerts_drawn"]].sum().reindex(blocks, fill_value=0)
            t = al[(al.model == mod) & (al.dataset == dset) & (al.target == target) & (al.domain == dom)].t_ms
            ep = pd.Series(episodes(t) // BLOCK_MS).value_counts().reindex(blocks, fill_value=0).to_numpy(dtype=float)
            a, n, draw = (s[c].to_numpy(dtype=float) for c in ("alerts", "n", "alerts_drawn"))
            r = dict(model=mod, dataset=dset, target=target, domain=dom, blocks=len(blocks), hours=round(h.sum(), 2),
                     rows_day=float(by_day(un, n, h)[0]), rate=float(a.sum() / n.sum()) if n.sum() else np.nan)
            for name, v in (("alerts_day", a), ("episodes_day", ep)):
                r[name] = float(by_day(un, v, h)[0])
                r[f"{name}_ci_low"], r[f"{name}_ci_high"] = ci(by_day(W, v, h))
            with np.errstate(invalid="ignore", divide="ignore"):
                r["rate_ci_low"], r["rate_ci_high"] = ci((W @ a) / (W @ n))
            r["part_hours_without_alert"] = float((draw == 0).mean())
            lines.append(r)
    out = pd.DataFrame(lines)
    out.to_csv(o.output / "false-alarms-per-day.csv", index=False)
    (o.output / "table-a6.md").write_text(table(out, o.output), encoding="utf-8")
    print(table(out, o.output))
    return out


def _f(x, d=0):
    import math
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "—"
    s = f"{x:,.{d}f}".replace(",", " ").replace(".", ",")
    return s


def table(r, output: Path) -> str:
    import pandas as pd
    name = {"lgbm": "LightGBM", "ae": "autoencodeur", "if": "IF", "lof": "LOF", "ocsvm": "OCSVM"}
    order = {f"{m}:{j}": k for k, (m, j) in enumerate(MODELS)}
    r = r.assign(_o=[order.get(f"{m}:{j}", 99) for m, j in zip(r.model, r.dataset)]).sort_values(["target", "domain", "_o"])
    txt = ["# A6 — false alarms per day (P+R, “batches” calibration, 1 % rate)", "",
           "95 % CI: bootstrap of hourly blocks (same draws for all models of a target). "
           "Alerts = rows (flows in J1, 10 s windows per pair in J6); episode = alerts less than "
           "5 min apart.", ""]
    for (target, dom), g in r.groupby(["target", "domain"], sort=False):
        txt += [f"## {target} — {dom} ({int(g.blocks.iloc[0])} blocks, {_f(g.hours.iloc[0], 1)} h)", "",
                "| Model | Dataset | Rows/day | Rate | Alerts/day [95 % CI] | Episodes/day [95 % CI] | Hours without alert |",
                "|---|---|---:|---:|---:|---:|---:|"]
        for _, x in g.iterrows():
            txt.append(f"| {name.get(x.model, x.model)} | {x.dataset} | {_f(x.rows_day)} | {_f(100 * x.rate, 2)} % | "
                       f"{_f(x.alerts_day, 1)} [{_f(x.alerts_day_ci_low, 1)} ; {_f(x.alerts_day_ci_high, 1)}] | "
                       f"{_f(x.episodes_day, 1)} [{_f(x.episodes_day_ci_low, 1)} ; {_f(x.episodes_day_ci_high, 1)}] | "
                       f"{_f(100 * x.part_hours_without_alert)} % |")
        txt.append("")
    c = output / "checks.csv"
    if c.exists():
        txt += ["## Checks", "", pd.read_csv(c).to_markdown(index=False) if _tabulate() else pd.read_csv(c).to_string(index=False), ""]
    return "\n".join(txt)


def _tabulate() -> bool:
    import importlib.util
    return importlib.util.find_spec("tabulate") is not None


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="command", required=True)
    a = sp.add_parser("pool-complete", help="remove the instrumentation from the full pool")
    a.add_argument("--complete", type=Path, required=True, help="output of assembler_fond.py without --plafond")
    a.add_argument("--instrumentation", type=Path, required=True, help="captures/private/instrumentation-v3")
    a.add_argument("--unite", default="pool-P6.0")
    a.add_argument("--output", type=Path, required=True)
    c = sp.add_parser("compute")
    c.add_argument("--dataset", type=Path, required=True)
    c.add_argument("--windows", type=Path, required=True)
    c.add_argument("--quality", type=Path)
    c.add_argument("--pool-r-complete", type=Path, help="complete R pool without instrumentation (pool-complet)")
    c.add_argument("--manifest-complete", type=Path, help="assembler_fond.py manifest of the complete pool")
    c.add_argument("--ref-a4", type=Path, help="runs/a4/g0: reproduction checks")
    c.add_argument("--partition", type=Path, default=HERE / "v3" / "partition-pools.json")
    c.add_argument("--plans", type=Path, default=HERE.parent / "plans")
    c.add_argument("--output", type=Path, required=True)
    c.add_argument("--models", default="", help="e.g. lgbm:J1,ae:J6 (default: all 7)")
    c.add_argument("--folds", default="0,1,2,3,4")
    c.add_argument("--n-jobs", type=int, default=2,
                   help="processes for J6: 2 as in P6.2 (--n-jobs-windows). joblib gives each process "
                        "cpu // n_jobs BLAS threads; the autoencoder depends on it (order of sums): 3 processes "
                        "shift its scores in the last digit (difference of 2.8e-5 in the check of 2026-11-16)")
    c.add_argument("--n-jobs-j1", type=int, default=1,
                   help="processes for J1: each keeps the complete pool in memory (about 2 GB); 2 exceeds 9 GB")
    c.add_argument("--seed-p61", type=int, default=20261107)
    c.add_argument("--seed-p62", type=int, default=20261108)
    c.add_argument("--seed-draw", type=int, default=20261116)
    c.add_argument("--cap-app", type=int, default=60_000)
    c.add_argument("--n-trees", type=int, default=300)
    c.add_argument("--n-trees-windows", type=int, default=150)
    c.add_argument("--n-trees-setting", type=int, default=100)
    c.add_argument("--cap-windows", type=int, default=15000)
    r = sp.add_parser("resumer")
    r.add_argument("--output", type=Path, required=True)
    r.add_argument("--rep", type=int, default=10_000)
    r.add_argument("--seed-bootstrap", type=int, default=20261109)
    o = ap.parse_args(argv)
    if o.command == "pool-complete":
        pool_complete(o)
    elif o.command == "compute":
        o.folds = [int(p) for p in o.folds.split(",")]
        o.models = set(o.models.split(",")) if o.models else set()
        compute(o)
    else:
        summarise(o)


if __name__ == "__main__":
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    main()
