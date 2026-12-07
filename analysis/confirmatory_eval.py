#!/usr/bin/env python3
"""Confirmatory evaluation of the paper on the confirmation batch cv3.

Frozen models and thresholds (freeze methode-v1) are applied once, following the frozen procedure
protocol/RC1-procedure.json: rows and executions, cluster bootstrap, Holm correction over the main
hypotheses, seed rule, verdicts. Subcommands: check (before any model is applied), evaluate,
summary.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import hashlib
import json
import math
import os
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
FREEZE_CODE = Path(os.environ.get("RC1_FREEZE_CODE", str(HERE)))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(FREEZE_CODE))
from frozen_state import english_state, frozen_file  # noqa: E402  (freeze written by the original code)
from release_inputs import flows_file, timeline_intervals  # noqa: E402  (layout of the dataset record)

H_MS = 3_600_000
WIN_MS = 10_000
GROUPS_ACTOR = ("B", "D", "C", "CE", "D6n3b")
TASKS = [("lgbm_J1", "lgbm", "J1", "P+R"), ("lgbm_J1_P", "lgbm", "J1", "P"), ("lgbm_J6", "lgbm", "J6", "P+R"),
          ("ae_J1", "ae", "J1", "P+R"), ("ae_J6", "ae", "J6", "P+R"), ("ocsvm_J6", "ocsvm", "J6", "P+R"),
          ("if_J6", "if", "J6", "P+R"), ("lof_J6", "lof", "J6", "P+R")]
IDS7 = ["lgbm_J1", "lgbm_J6", "ae_J1", "ae_J6", "ocsvm_J6", "if_J6", "lof_J6"]
SEEDS = (0, 1, 2, 3, 4)
TYPE_INPUTS = "float64"
FAMILY = ["H1", "H2a", "H2b", "H3", "H4", "H5", "H7", "H8"]


def sha256(f: Path) -> str:
    h = hashlib.sha256()
    with open(f, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def write_json(f: Path, d) -> None:
    tmp = f.with_name(f.name + ".part")
    tmp.write_text(json.dumps(d, indent=1, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    tmp.replace(f)


def info(*a) -> None:
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def group(r: dict) -> str:
    """Analysis group of a row of executions.csv."""
    sc = r["scenario"]
    if r.get("block") == "normal" or sc == "normal":
        return "normal"
    if sc.startswith("CE"):
        return "CE"
    if sc == "C5":
        return "C5"
    if sc.startswith("D"):
        return "D6n3b" if str(r.get("d6_n3b", "0")) == "1" else "D"
    if sc[:1] in ("B", "C"):
        return sc[:1]
    raise SystemExit(f"unknown scenario in executions.csv: {sc!r}")


def ms_iso(s: str) -> float:
    """Time in ms from seconds since the epoch or an ISO 8601 date."""
    try:
        return float(s) * 1000.0
    except ValueError:
        from datetime import datetime
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() * 1000.0


def read_executions(f: Path) -> dict[str, dict]:
    with f.open(encoding="utf-8", newline="") as h:
        ex = {r["execution_id"]: dict(r) for r in csv.DictReader(h)}
    for r in ex.values():
        r["group"] = group(r)
        r["d_ms"] = ms_iso(r["start"]) if r.get("start") else math.nan
        r["f_ms"] = ms_iso(r["end"]) if r.get("end") else math.nan
    return ex


def cmd_a7(o) -> dict:
    """Process-baseline windows of the batch (frozen functions), window = span of the ground truth."""
    import process_baseline as A7
    import label_flows as E
    t_dep = time.time()
    iv = E.load_intervals(o.truth, recursive=False)
    if not iv:
        raise SystemExit(f"no interval in {o.truth}")
    t0, t1 = min(r["_d"] for r in iv), max(r["_f"] for r in iv)
    win, tally = A7.Windows(), Counter()
    seed = o.seed ^ __import__("zlib").crc32(b"cv3")
    A7.read_process_truth(A7.process_truth_index(o.process_truth), t0, t1, o.step, seed, win, tally)
    w0, w1 = int(math.ceil(t0 / WIN_MS)), int(t1 // WIN_MS)
    n = A7.write(win.lines(A7.labeler(iv), w0, w1), o.output)
    expected = WIN_MS / 1000 * o.hz / o.step
    full = sum(1 for w in range(w0, w1) if "level" in win.f.get(w, {}) and win.f[w]["level"][0] >= 0.8 * expected)
    b = dict(source="verite", windows=n, windows_full=full, coverage=round(full / n, 6) if n else 0.0,
             start_ms=t0, end_ms=t1, pas=o.step, seed=seed, duration_s=round(time.time() - t_dep, 1),
             **{k: v for k, v in tally.items()})
    write_json(o.output.with_name(o.output.name.replace(".csv.gz", ".summary.json")), b)
    info(json.dumps({k: v for k, v in b.items() if k != "list_hours_absentes"}, ensure_ascii=False))
    if tally.get("hours_absentes"):
        raise SystemExit(f"STOP: {tally['hours_absentes']} truth journal hour(s) missing "
                         f"in the batch window: {tally.get('list_hours_absentes', [])[:5]}")
    return b


def cmd_a8(o) -> dict:
    import write_allowlist as A8
    return A8.extract_unit(o.extraction, "cv3", None, o.output)


def weights(strata, rep: int, rng):
    from stats import weights as P
    return P(strata, rep, rng)


def bounds(v, level: float = 0.05):
    import numpy as np
    v = np.asarray(v, float)
    v = v[np.isfinite(v)]
    if not len(v):
        return (math.nan, math.nan)
    return float(np.percentile(v, 100 * level / 2)), float(np.percentile(v, 100 * (1 - level / 2)))


def ratio(W, num, den):
    import numpy as np
    with np.errstate(invalid="ignore", divide="ignore"):
        return (W @ num) / (W @ den)


def p_condition(reps, side: str, threshold: float) -> float:
    """Two-sided p-value equivalent of a condition `lower bound > threshold` (lower) or `upper bound <
    threshold` (upper); a non-finite draw counts on the wrong side.
    """
    import numpy as np
    v = np.asarray(reps, float)
    bad = ~np.isfinite(v) | ((v <= threshold) if side == "lower" else (v >= threshold))
    return float(min(1.0, 2 * (1 + bad.sum()) / (len(v) + 1)))


def satisfied(est: float, side: str, threshold: float) -> bool:
    return bool(math.isfinite(est) and (est > threshold if side == "lower" else est < threshold))


def refuted(ci: tuple, side: str, threshold: float) -> bool:
    lo, hi = ci
    if not (math.isfinite(lo) and math.isfinite(hi)):
        return False
    return hi <= threshold if side == "lower" else lo >= threshold


def holm(p: dict) -> dict:
    order = sorted(p, key=lambda k: (p[k], k))
    m, cumulative, out, alpha = len(order), 0.0, {}, {}
    for i, k in enumerate(order):
        cumulative = max(cumulative, min(1.0, (m - i) * p[k]))
        out[k], alpha[k] = cumulative, 0.05 / (m - i)
    return {"p_holm": out, "alpha": alpha}


def auc_clusters(sD, gD, sB, gB, W):
    """Cluster-weighted D/B Mann-Whitney AUC, computed on the cluster matrix for speed."""
    import numpy as np
    sD, sB = np.asarray(sD, float), np.asarray(sB, float)
    gD, gB = np.asarray(gD, int), np.asarray(gB, int)
    if not len(sD) or not len(sB):
        return math.nan, np.full(W.shape[0], np.nan)
    uD, iD = np.unique(gD, return_inverse=True)
    uB, iB = np.unique(gB, return_inverse=True)
    M = np.zeros((len(uD), len(uB)))
    for j in range(len(uB)):
        s = np.sort(sB[iB == j])
        c = np.searchsorted(s, sD, "left") + 0.5 * (np.searchsorted(s, sD, "right") - np.searchsorted(s, sD, "left"))
        M[:, j] = np.bincount(iD, weights=c, minlength=len(uD))
    nD, n_b = np.bincount(iD, minlength=len(uD)).astype(float), np.bincount(iB, minlength=len(uB)).astype(float)
    est = float(M.sum() / (nD.sum() * n_b.sum()))
    WD, WB = W[:, uD], W[:, uB]
    with np.errstate(invalid="ignore", divide="ignore"):
        reps = ((WD @ M) * WB).sum(1) / ((WD @ nD) * (WB @ n_b))
    return est, reps


def p_at_least_one(g, w, G: int):
    """Per cluster: 1 - prod(1 - w), count and sum of weights."""
    import numpy as np
    w = np.clip(np.asarray(w, float), 0.0, 1.0)
    n = np.bincount(g, minlength=G).astype(float)
    s = np.bincount(g, weights=w, minlength=G)
    un = np.bincount(g, weights=(w >= 1).astype(float), minlength=G) > 0
    l = np.bincount(g, weights=np.log1p(-np.clip(w, 0, 1 - 1e-15)), minlength=G)
    p = np.where(un, 1.0, 1 - np.exp(l))
    return n, s, np.where(n > 0, p, 0.0)


class Rows:
    """Rows of one level (flows or windows) of the batch, filtered as the frozen loader does."""

    def __init__(self, block, extra, level: str):
        import numpy as np
        self.level = level
        self.X = block.X
        self.columns = list(block.X.columns)
        self.y = np.asarray(block.y, dtype=object)
        self.imp = np.asarray(block.involved, dtype=object)
        self.ex = np.asarray(block.execution, dtype=object)
        self.sc = np.asarray(block.scenario, dtype=object)
        self.t0 = np.asarray(block.brut["t_start_ms"], float)
        self.t1 = np.asarray(block.brut["t_end_ms"], float)
        self.modbus = np.asarray(block.brut.get("has_modbus", np.ones(len(self.y), bool)), bool)
        self.regime = extra["regime"].to_numpy(dtype=object)
        self.segment = extra["segment"].to_numpy(dtype=object)
        self.extra = extra


def load_batch(o):
    import numpy as np
    import pandas as pd
    import ids_data as D
    fl = D.load_flows(flows_file(o.cv3), "cv3", "", "J1")
    e = pd.read_csv(flows_file(o.cv3), usecols=["class", "transit", "execution_id", "regime", "segment"],
                    dtype=str, keep_default_na=False)
    e = e[e["class"].isin(D.CLASSES) & e["transit"].isin(["0", ""])].reset_index(drop=True)
    if len(e) != len(fl) or not (e.execution_id.to_numpy() == np.asarray(fl.execution)).all():
        raise SystemExit("flows.csv: regime/segment columns misaligned with the frozen loader")
    fe = D.load_windows(o.cv3 / "windows.csv.gz", "cv3", "", "J6V3")
    cols = ["class", "label_rule", "execution_id", "regime", "segment", "zone", "orig_h", "resp_h",
            "start_ms", "involves_actor", "scenario", "mb_writes"]
    x = pd.read_csv(o.cv3 / "windows.csv.gz", usecols=cols, dtype=str, keep_default_na=False)
    x = x[x["class"].isin(D.CLASSES) & (x.label_rule != "discarded")].reset_index(drop=True)
    if len(x) != len(fe) or not (x.execution_id.to_numpy() == np.asarray(fe.execution)).all():
        raise SystemExit("windows.csv.gz: complementary columns misaligned with the frozen loader")
    return Rows(fl, e, "flows"), Rows(fe, x, "window")


def columns_expected():
    import ids_data as D
    return {"J1": list(D.J1), "J6": list(D.J6V3)}


def files_models(freeze: Path) -> dict:
    """(task, seed) -> (model, thresholds or None); exactly one file per pattern."""
    out = {}
    for k in SEEDS:
        d = freeze / f"g{k}"
        for name, genre, dset, src in TASKS:
            motif = f"lgbm_{dset}_{src}_g*.joblib" if genre == "lgbm" else f"{genre}_{dset}_{src}_g*.joblib"
            r = sorted(d.glob(motif))
            if len(r) != 1:
                raise SystemExit(f"{d}/{motif} : {len(r)} file(s), 1 expected")
            s = None if genre == "lgbm" else frozen_file(d / f"thresholds-{r[0].stem}.json")
            if s is not None and not s.exists():
                raise SystemExit(f"missing thresholds: {s}")
            out[(name, k)] = (r[0], s)
    return out


def check_digests(freeze: Path, files: list[Path]) -> list[str]:
    errors = []
    cfgs = {}
    for f in files:
        d = f.parent
        if d not in cfgs:
            c = d / "config.json"
            cfgs[d] = english_state(json.loads(c.read_text(encoding="utf-8")))["files"] if c.exists() else None
        if cfgs[d] is None:
            errors.append(f"config.json absent : {d}")
        elif cfgs[d].get(f.name) != sha256(f):
            errors.append(f"digest differs from config.json: {d.name}/{f.name}")
    return errors


def apply(task: tuple, f_mod: Path, f_thresholds, X, columns: list[str], rate: float) -> dict:
    """Apply one task (model, seed) to all rows; stop if the columns differ."""
    import numpy as np
    name, genre, dset, src = task
    if np.asarray(X).dtype != np.dtype(TYPE_INPUTS):
        raise SystemExit(f"STOP: inputs of {name} en {np.asarray(X).dtype}, {TYPE_INPUTS} expected (as in training)")
    t = time.time()
    if genre == "lgbm":
        import supervised as P61
        state = P61.load_lgbm(f_mod)
        if list(state["columns"]) != columns:
            raise SystemExit(f"{f_mod.name}: model columns differ from those of the batch")
        pred, score, al = P61.predict_lgbm(state, X)
        out = {"score": score.astype("float64"), "alert": al.astype("float64"),
               "event": (pred != "normal").astype("float64")}
    else:
        import anomaly_detectors as P62
        m, e = P62.load_detector(f_mod)
        if list(e["columns"]) != columns:
            raise SystemExit(f"{f_mod.name}: model columns differ from those of the batch")
        s = m.score(X)
        v, q = P62.load_thresholds(f_thresholds)[rate]
        out = {"score": np.asarray(s, "float64"), "alert": P62.alert(s, v, q).astype("float64")}
    out["duration_s"] = round(time.time() - t, 1)
    return out


def inputs(fl, fe) -> dict:
    """Model input matrices, in the training data type."""
    return {"J1": fl.X.to_numpy(dtype=TYPE_INPUTS), "J6": fe.X.to_numpy(dtype=TYPE_INPUTS)}


class Universe:
    """Clusters of the batch (executions and hourly blocks), strata, shared bootstrap weights."""

    def __init__(self, ex: dict, batches: list, rep: int, seed: int):
        import numpy as np
        self.ex = ex
        self.normals = sorted((r["d_ms"], r["f_ms"]) for r in ex.values() if r["group"] == "normal")
        keys = {e for e, r in ex.items() if r["group"] != "normal"}
        self.by_batch = []
        for L in batches:
            k = self.keys(L.ex, L.t0)
            self.by_batch.append(k)
            keys |= set(k)
        self.sorting_keys = sorted(keys)
        self.pos = {c: i for i, c in enumerate(self.sorting_keys)}
        self.G = len(self.sorting_keys)
        self.stratum = np.array([ex[c]["scenario"] if c in ex else "pool" for c in self.sorting_keys], dtype=object)
        self.group = np.array([ex[c]["group"] if c in ex else "pool" for c in self.sorting_keys], dtype=object)
        self.pair = np.array([ex[c].get("pair", "") if c in ex else "" for c in self.sorting_keys], dtype=object)
        self.level = np.array([ex[c].get("level", "") if c in ex else "" for c in self.sorting_keys], dtype=object)
        self.scenario = self.stratum
        reg = {c: ex[c]["regime"] for c in self.sorting_keys if c in ex}
        for L, k in zip(batches, self.by_batch):
            for c, r in zip(k, L.regime):
                if c not in reg:
                    reg[c] = Counter()
                if isinstance(reg[c], Counter):
                    reg[c][r] += 1
        self.regime = np.array([reg[c].most_common(1)[0][0] if isinstance(reg[c], Counter) else reg[c]
                                for c in self.sorting_keys], dtype=object)
        self.hours = self.hours_normal()
        self.W = weights(np.unique(self.stratum, return_inverse=True)[1], rep, np.random.default_rng(seed))
        self.un = np.ones((1, self.G))

    def keys(self, eids, t0):
        import numpy as np
        h = (np.asarray(t0, float) // H_MS).astype(np.int64)
        out = np.empty(len(eids), dtype=object)
        unknown = Counter()
        for i, (e, hh) in enumerate(zip(eids, h)):
            r = self.ex.get(e)
            if e and r is None:
                unknown[e] += 1
            out[i] = e if (r is not None and r["group"] != "normal") else f"pool-{int(hh)}"
        if unknown:
            raise SystemExit(f"execution_id missing from executions.csv: {list(unknown)[:5]}")
        return out

    def in_block_normal(self, t):
        import numpy as np
        t = np.asarray(t, float)
        out = np.zeros(len(t), bool)
        for d, f in self.normals:
            out |= (t >= d) & (t < f)
        return out

    def hours_normal(self):
        """Hours of normal blocks covered by each hourly cluster."""
        import numpy as np
        h = np.zeros(self.G)
        for d, f in self.normals:
            a = int(d // H_MS)
            while a * H_MS < f:
                c = f"pool-{a}"
                if c in self.pos:
                    h[self.pos[c]] += (min(f, (a + 1) * H_MS) - max(d, a * H_MS)) / H_MS
                a += 1
        return h

    def g(self, i_batch: int):
        import numpy as np
        return np.array([self.pos[c] for c in self.by_batch[i_batch]], dtype=np.int64)


def stat(U, num, den, Wx=None):
    """(estimate, draws) of a ratio of per-cluster sums."""
    est = float(ratio(U.un, num, den)[0])
    return est, ratio(U.W if Wx is None else Wx, num, den)


def masks(L, gpos, U, dom: str):
    import numpy as np
    d = np.ones(len(L.y), bool) if dom in ("J1", "J6") else L.modbus.copy()
    grp = U.group[gpos]
    act = (L.imp == "1") & (L.y != "normal")
    return {"dom": d, "normal": d & (L.y == "normal"),
            **{f"actor_{G}": d & act & (grp == G) for G in GROUPS_ACTOR}}


def table_config(U, L, gpos, r: dict, dom: str, keep_g=None, with_reps=True):
    """Reported measures of one configuration (model, domain, seed): normal, B, D, C, CE, D6-n3b
    (rows, executions), B - normal, D/B AUC. keep_g: cluster mask (regime, exclusion).
    """
    import numpy as np
    G = U.G
    k = np.ones(G) if keep_g is None else keep_g.astype(float)
    m = masks(L, gpos, U, dom)
    a = r["alert"]
    out = {}
    nN = np.bincount(gpos[m["normal"]], minlength=G) * k
    aN = np.bincount(gpos[m["normal"]], weights=a[m["normal"]], minlength=G) * k
    out["false_alarm_normal"] = stat(U, aN, nN) if with_reps else (float(ratio(U.un, aN, nN)[0]), None)
    for Gr in GROUPS_ACTOR:
        mm = m[f"actor_{Gr}"]
        n, s, p = p_at_least_one(gpos[mm], a[mm], G)
        n, s, p = n * k, s * k, p * k
        isx = (n > 0).astype(float)
        out[f"{Gr}_rows"] = stat(U, s, n) if with_reps else (float(ratio(U.un, s, n)[0]), None)
        out[f"{Gr}_execution"] = stat(U, p, isx) if with_reps else (float(ratio(U.un, p, isx)[0]), None)
        out[f"_{Gr}"] = (n, s, p, isx)
    e1, r1 = out["B_rows"]
    e2, r2 = out["false_alarm_normal"]
    out["B_minus_normal"] = (e1 - e2, None if r1 is None else r1 - r2)
    mD, mB = m["actor_D"], m["actor_B"]
    if keep_g is not None:
        mD, mB = mD & keep_g[gpos], mB & keep_g[gpos]
    if with_reps:
        out["auc_D_B"] = auc_clusters(r["score"][mD], gpos[mD], r["score"][mB], gpos[mB], U.W)
    else:
        out["auc_D_B"] = (auc_clusters(r["score"][mD], gpos[mD], r["score"][mB], gpos[mB], U.W[:1])[0], None)
    return out


def row_stat(dkey: dict, name: str, v: tuple, scale: float = 1.0) -> dict:
    est, reps = v
    lo, hi = bounds(reps) if reps is not None else (math.nan, math.nan)
    return dict(dkey, statistic=name, estimate=est * scale, ci_low=lo * scale, ci_high=hi * scale)


class Hypothesis:
    def __init__(self, name: str):
        self.name, self.conditions, self.seeds = name, [], {}

    def add(self, caption: str, est: float, reps, side: str, threshold: float, scale: float = 1.0):
        self.conditions.append(dict(condition=caption, estimate=est * scale, reps=None if reps is None else reps * scale,
                                    side=side, threshold=threshold))

    def seed(self, k: int, estimates: list[float]):
        self.seeds[k] = estimates


def verdicts(H: dict) -> tuple[list[dict], dict]:
    """p-values, Holm correction, corrected bounds, seed rule and verdicts."""
    p = {}
    for n, h in H.items():
        for c in h.conditions:
            c["p"] = p_condition(c["reps"], c["side"], c["threshold"])
            c["ci"] = bounds(c["reps"])
        h.p = max(c["p"] for c in h.conditions)
        if n in FAMILY:
            p[n] = h.p
    ho = holm(p)
    lines, res = [], {}
    for n, h in H.items():
        ph = ho["p_holm"].get(n, h.p)
        alpha = ho["alpha"].get(n, 0.05)
        if h.seeds:
            ok = sum(all(satisfied(e, c["side"], c["threshold"]) for e, c in zip(est, h.conditions))
                     for est in h.seeds.values())
            n_g = len(h.seeds)
        else:
            ok, n_g = None, 0
        seeds_ok = ok is None or ok >= 4
        disconfirmed = any(refuted(c["ci"], c["side"], c["threshold"]) for c in h.conditions)
        if ph < 0.05 and seeds_ok:
            v = "confirmed"
        elif disconfirmed:
            v = "disconfirmed"
        else:
            v = "criterion not met"
        res[n] = dict(verdict=v, p=h.p, p_holm=ph if n in FAMILY else None, alpha_holm=alpha if n in FAMILY else None,
                      seeds_ok=ok, seeds=n_g, appendix=n not in FAMILY)
        for i, c in enumerate(h.conditions):
            lo, hi = bounds(c["reps"], alpha)
            lines.append(dict(hypothesis=n, condition=c["condition"], estimate=c["estimate"], ci_low=c["ci"][0],
                               ci_high=c["ci"][1], side=c["side"], threshold=c["threshold"],
                               holm_bound=lo if c["side"] == "lower" else hi, p=c["p"],
                               p_holm=res[n]["p_holm"], seeds_ok=ok, seeds=n_g, verdict=v,
                               **{f"g{k}": est[i] for k, est in sorted(h.seeds.items())}))
    return lines, res


def mcnemar_median(p1, p2, draws: int, rng) -> tuple[float, float, float]:
    import numpy as np
    from stats import mcnemar_exact
    ps, bs, cs = [], [], []
    for _ in range(draws):
        a1, a2 = rng.random(len(p1)) < p1, rng.random(len(p2)) < p2
        b, c = int((a1 & ~a2).sum()), int((~a1 & a2).sum())
        ps.append(mcnemar_exact(b, c)); bs.append(b); cs.append(c)
    return float(np.median(ps)), float(np.median(bs)), float(np.median(cs))


def timeline(o, ex: dict):
    import pandas as pd
    import label_flows as E
    iv = timeline_intervals(o.engine, E.load_intervals)
    order = {e: i + 1 for i, (e, _) in enumerate(sorted(((e, r["d_ms"]) for e, r in ex.items()
                                                         if r["group"] != "normal"), key=lambda x: x[1]))}
    cl = {"B": "legit_change", "C": "attack", "C5": "attack"}
    rows = []
    for r in iv:
        e = r.get("execution_id", "")
        if e not in ex:
            continue
        g = ex[e]["group"]
        rows.append(dict(execution=e, phase=r.get("phase", ""), d=r["_d"], f=r["_f"], scenario=ex[e]["scenario"],
                         **{"class": cl.get(g, "normal" if g == "normal" else "disguised_attack")},
                         order=order.get(e, float("nan")), slot=""))
    return pd.DataFrame(rows).sort_values(["d", "f"]).reset_index(drop=True)


def cmd_check(o) -> dict:
    """Checks run before any model is applied."""
    t = time.time()
    err = []
    fm = files_models(o.freeze)
    files = [f for f, s in fm.values()] + [s for f, s in fm.values() if s is not None]
    files += [frozen_file(o.freeze / "baselines" / n) for n in ("a7_observables.joblib", "thresholds-a7_observables.json",
                                                    "a8_L2.csv", "a8_L3.csv")]
    err += check_digests(o.freeze, files)
    expected = columns_expected()
    col_mod = {}
    import joblib
    for (name, k), (f, s) in sorted(fm.items()):
        e = english_state(joblib.load(f))
        dset = dict((t_[0], t_[2]) for t_ in TASKS)[name]
        if list(e["columns"]) != expected[dset]:
            err.append(f"{f.name}: saved columns != {dset} ({len(e['columns'])} variables)")
        col_mod[f"{name}_g{k}"] = len(e["columns"])
    fl, fe = load_batch(o)
    for L, dset in ((fl, "J1"), (fe, "J6")):
        if L.columns != expected[dset]:
            err.append(f"{L.level}: loaded columns ({len(L.columns)}) != {dset} of the freeze ({len(expected[dset])})")
    for f in (o.prep / "a7-windows.csv.gz", o.prep / "a8-writes.csv.gz", o.procedure):
        if not f.exists():
            err.append(f"absent : {f}")
    ex = read_executions(o.cv3 / "executions.csv")
    without_dates = sorted(e for e, x in ex.items() if not (math.isfinite(x["d_ms"]) and math.isfinite(x["f_ms"])))
    if without_dates:
        err.append(f"executions.csv : {len(without_dates)} row(s) without start or end ({without_dates[:3]})")
    clusters = None
    try:
        clusters = Universe(ex, [fl, fe], 10, 0).G
    except SystemExit as x:
        err.append(str(x))
    for dset, X in inputs(fl, fe).items():
        if X.dtype != __import__("numpy").dtype(TYPE_INPUTS):
            err.append(f"inputs {dset} en {X.dtype}, {TYPE_INPUTS} expected")
    r = dict(date=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), errors=err, models=len(fm), input_dtype=TYPE_INPUTS,
             files_checks=len(files), columns_models=col_mod,
             rows={"flows": len(fl.y), "windows": len(fe.y)},
             executions=dict(Counter(x["group"] for x in ex.values())), clusters=clusters,
             procedure_sha256=sha256(o.procedure) if o.procedure.exists() else None,
             duration_s=round(time.time() - t, 1))
    o.output.mkdir(parents=True, exist_ok=True)
    write_json(o.output / "check.json", r)
    info(f"{len(fm)} models, {len(files)} files checked, flows {len(fl.y)}, windows {len(fe.y)}, "
         f"executions {r['executions']}, clusters {clusters} ; {len(err)} error(s)")
    for e in err:
        print("  ERROR:", e)
    if err:
        sys.exit(1)
    return r


def cmd_evaluate(o) -> dict:
    import numpy as np
    import pandas as pd
    t_dep = time.time()
    if o.output.exists() and any(o.output.iterdir()):
        raise SystemExit(f"STOP: {o.output} exists and is not empty (models are applied only once)")
    o.output.mkdir(parents=True, exist_ok=True)
    proc = english(json.loads(o.procedure.read_text(encoding="utf-8")))
    seed_bs = int(english(json.loads(o.seed_freeze.read_text(encoding="utf-8")))["seed"][:16], 16)
    rate = float(proc["models"]["rate_anomalies"])
    rep = int(proc["bootstrap"]["draws"])
    journal = {"start": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "procedure_sha256": sha256(o.procedure),
               "bootstrap_seed": seed_bs, "draws": rep, "frozen_code": str(FREEZE_CODE), "input_dtype": TYPE_INPUTS,
               "modules": {m: sha256(FREEZE_CODE / f"{m}.py") for m in ("p61_data", "p61_evaluate", "p62_anomalies",
                                                                     "p63_attribution", "p64_stats", "a7_process",
                                                                     "a8_writes", "freeze_baselines", "label")
                           if (FREEZE_CODE / f"{m}.py").exists()},
               "script_sha256": sha256(Path(__file__))}

    ex = read_executions(o.cv3 / "executions.csv")
    fl, fe = load_batch(o)
    expected = columns_expected()
    if fl.columns != expected["J1"] or fe.columns != expected["J6"]:
        raise SystemExit("STOP: batch columns differ from the frozen datasets (J1, J6V3)")
    fm = files_models(o.freeze)
    err = check_digests(o.freeze, [f for f, _ in fm.values()] + [s for _, s in fm.values() if s])
    if err:
        raise SystemExit("STOP: " + " ; ".join(err[:5]))
    U = Universe(ex, [fl, fe], rep, seed_bs)
    gfl, gfe = U.g(0), U.g(1)
    info(f"batch: {len(fl.y)} flows, {len(fe.y)} windows, {U.G} clusters, {len(ex)} executions and blocks")

    from joblib import Parallel, delayed
    Xs = inputs(fl, fe)
    jobs = [((name, k), t_) for k in SEEDS for t_ in TASKS for name in [t_[0]]]
    outputs = Parallel(n_jobs=o.n_jobs, backend="loky", verbose=0)(
        delayed(apply)(t_, fm[c][0], fm[c][1], Xs[t_[2]], expected[t_[2]], rate) for c, t_ in jobs)
    R = {c: s for (c, _), s in zip(jobs, outputs)}
    journal["task_durations_s"] = {f"{c[0]}_g{c[1]}": s.pop("duration_s") for c, s in R.items()}
    del Xs
    info(f"applying: {len(R)} tasks ({time.time() - t_dep:.0f} s)")
    np.savez_compressed(o.output / "scores-g0.npz",
                        **{f"{n}_{v}": R[(n, 0)][v].astype("float32") for n, *_ in TASKS for v in R[(n, 0)]})

    batches = {"J1": (fl, gfl), "J6": (fe, gfe), "J6M": (fe, gfe)}
    dataset_mod = {t_[0]: t_[2] for t_ in TASKS}
    doms = {n: (["J1"] if dataset_mod[n] == "J1" else ["J6", "J6M"]) for n in IDS7}

    grp_D4n2 = np.array([(c in ex and ex[c]["scenario"] == "D4" and ex[c].get("level") == "n2") for c in U.sorting_keys])
    guard = {"all": None, "P": U.regime == "P", "R": U.regime == "R", "without_D4n2": ~grp_D4n2}
    models, cfg0 = [], {}
    for n in IDS7:
        for dom in doms[n]:
            L, gp = batches[dom]
            for gname, gk in guard.items():
                for k in SEEDS:
                    reps = k == 0
                    t = table_config(U, L, gp, R[(n, k)], dom, gk, with_reps=reps)
                    if k == 0 and gname == "all":
                        cfg0[(n, dom)] = t
                    dkey = dict(model=n, domain=dom, subset=gname, seed=k)
                    for st in ("false_alarm_normal", "B_rows", "D_rows", "B_execution", "D_execution", "C_execution",
                               "CE_execution", "D6n3b_execution", "B_minus_normal", "auc_D_B"):
                        models.append(row_stat(dkey, st, t[st], 1.0 if st == "auc_D_B" else 100.0))
    M = pd.DataFrame(models)
    M.to_csv(o.output / "models.csv", index=False, float_format="%.6g")
    info(f"model table: {len(M)} rows ({time.time() - t_dep:.0f} s)")

    row = []
    for n in IDS7:
        for dom in doms[n]:
            L, gp = batches[dom]
            t = cfg0[(n, dom)]
            for Gr in ("B", "D", "C", "CE", "D6n3b"):
                _, _, p, isx = t[f"_{Gr}"]
                for dim, vals in (("pair", U.pair), ("level", U.level), ("scenario", U.scenario)):
                    for v in sorted({x for x in vals[isx > 0] if x != ""}):
                        m = (vals == v).astype(float)
                        e, rp = stat(U, p * m, isx * m)
                        lo, hi = bounds(rp)
                        row.append(dict(model=n, domain=dom, group=Gr, dimension=dim, value=v,
                                        executions=int((isx * m).sum()), detection=100 * e, ci_low=100 * lo, ci_high=100 * hi))
            c5 = U.group[gp] == "C5"
            d = L.modbus if dom == "J6M" else np.ones(len(L.y), bool)
            for v, mm in (("C5 all rows", c5 & d),):
                row.append(dict(model=n, domain=dom, group="C5", dimension="not_applicable", value=v,
                                executions=len({e for e in L.ex[mm]}), detection=100 * float(R[(n, 0)]["alert"][mm].mean()) if mm.any() else math.nan,
                                ci_low=math.nan, ci_high=math.nan))
            for sgm in sorted(set(L.segment)):
                mm = (L.y == "normal") & (L.segment == sgm) & d
                row.append(dict(model=n, domain=dom, group="normal", dimension="segment", value=sgm,
                                executions=0, detection=100 * float(R[(n, 0)]["alert"][mm].mean()) if mm.any() else math.nan,
                                ci_low=math.nan, ci_high=math.nan))
    pd.DataFrame(row).to_csv(o.output / "details.csv", index=False, float_format="%.6g")

    fj = []
    for n in IDS7:
        for dom in doms[n]:
            L, gp = batches[dom]
            mm = (L.y == "normal") & U.in_block_normal(L.t0) & (L.modbus if dom == "J6M" else True)
            al = np.bincount(gp[mm], weights=R[(n, 0)]["alert"][mm], minlength=U.G)
            h = U.hours * (np.bincount(gp[mm], minlength=U.G) > 0)
            e, rp = stat(U, al, h)
            lo, hi = bounds(rp)
            fj.append(dict(model=n, domain=dom, per_day=24 * e, ci_low=24 * lo, ci_high=24 * hi, hours=float(h.sum())))
    pd.DataFrame(fj).to_csv(o.output / "false-alarms-per-day.csv", index=False, float_format="%.6g")

    H = {}
    h = Hypothesis("H1")
    t = cfg0[("lgbm_J1", "J1")]
    h.add("lgbm_J1: B - normal (points)", t["B_minus_normal"][0], t["B_minus_normal"][1], "lower", 10.0, 100.0)
    for k in SEEDS:
        tk = table_config(U, fl, gfl, R[("lgbm_J1", k)], "J1", None, with_reps=False)
        h.seed(k, [100 * tk["B_minus_normal"][0]])
    H["H1"] = h
    h = Hypothesis("H2a")
    for n in ("ae_J6", "ocsvm_J6", "if_J6", "lof_J6"):
        e, rp = cfg0[(n, "J6M")]["auc_D_B"]
        h.add(f"{n}: AUC D/B (J6M)", e, rp, "upper", 0.75)
    for k in SEEDS:
        h.seed(k, [table_config(U, fe, gfe, R[(n, k)], "J6M", None, False)["auc_D_B"][0]
                     for n in ("ae_J6", "ocsvm_J6", "if_J6", "lof_J6")])
    H["H2a"] = h
    h = Hypothesis("H2b")
    e, rp = cfg0[("lgbm_J6", "J6M")]["auc_D_B"]
    h.add("lgbm_J6: AUC D/B (J6M)", e, rp, "lower", 0.70)
    for k in SEEDS:
        h.seed(k, [table_config(U, fe, gfe, R[("lgbm_J6", k)], "J6M", None, False)["auc_D_B"][0]])
    H["H2b"] = h
    mN = (fl.y == "normal") & U.in_block_normal(fl.t0) & (fl.regime == "R")
    mT = (fl.y == "normal") & (fl.regime == "R")
    h3 = []

    def h3_stat(n, k, mask, reps=True):
        ev = R[(n, k)]["event"]
        num = np.bincount(gfl[mask], weights=ev[mask], minlength=U.G)
        den = np.bincount(gfl[mask], minlength=U.G).astype(float)
        return stat(U, num, den) if reps else (float(ratio(U.un, num, den)[0]), None)
    h = Hypothesis("H3")
    e, rp = h3_stat("lgbm_J1_P", 0, mN)
    h.add("lgbm_J1 trained on P: normal flows of R' blocks predicted as events (%)", e, rp, "lower", 40.0, 100.0)
    for k in SEEDS:
        h.seed(k, [100 * h3_stat("lgbm_J1_P", k, mN, False)[0]])
    H["H3"] = h
    for n in ("lgbm_J1_P", "lgbm_J1"):
        for lib, mm in (("R' normal blocks", mN), ("all R' normal", mT)):
            h3.append(row_stat(dict(model=n, population=lib, seed=0), "events", h3_stat(n, 0, mm), 100.0))
    pd.DataFrame(h3).to_csv(o.output / "h3.csv", index=False, float_format="%.6g")
    import alert_attribution as T
    ref, n_ref = tails_dev(o)
    vis = ref.evaluate(fe.X)
    outside = vis["outside_tails"].to_numpy(bool)
    mD = fe.modbus & (fe.imp == "1") & (fe.y != "normal") & (U.group[gfe] == "D")
    num = np.bincount(gfe[mD], weights=outside[mD].astype(float), minlength=U.G)
    den = np.bincount(gfe[mD], minlength=U.G).astype(float)
    h = Hypothesis("H4")
    e, rp = stat(U, num, den)
    h.add("D windows (J6M) outside the tails of normal windows (%)", e, rp, "lower", 80.0, 100.0)
    H["H4"] = h
    h4 = [dict(statistic="share_outside_tails", model="", estimate=100 * e, ci_low=100 * bounds(rp)[0],
               ci_high=100 * bounds(rp)[1], windows=int(den.sum()), pools=json.dumps(n_ref))]
    for n in ("lgbm_J6", "ae_J6", "ocsvm_J6", "if_J6", "lof_J6"):
        al = R[(n, 0)]["alert"]
        m2 = mD & outside
        e2, r2 = stat(U, np.bincount(gfe[m2], weights=al[m2], minlength=U.G), np.bincount(gfe[m2], minlength=U.G).astype(float))
        h4.append(dict(statistic="alert_if_outside_tails", model=n, estimate=100 * e2, ci_low=100 * bounds(r2)[0],
                       ci_high=100 * bounds(r2)[1], windows=int(m2.sum()), pools=""))
    pd.DataFrame(h4).to_csv(o.output / "h4.csv", index=False, float_format="%.6g")
    rng = np.random.default_rng(seed_bs + 1)
    h = Hypothesis("H5")
    h5, est_k = [], {k: [] for k in SEEDS}
    for n1, n2 in (("lgbm_J6", "ae_J6"), ("lgbm_J6", "ocsvm_J6")):
        for Gr, conds in (("D", (("lower", -15.0), ("upper", 15.0))), ("B", (("upper", -20.0),))):
            t1, t2 = cfg0[(n1, "J6M")][f"_{Gr}"], cfg0[(n2, "J6M")][f"_{Gr}"]
            isx = t1[3]
            d = t1[2] - t2[2]
            e, rp = stat(U, d * isx, isx)
            for side, s in conds:
                h.add(f"{n1} - {n2}, {Gr} (points)", e, rp, side, s, 100.0)
            j = isx > 0
            pm, bm, cm = mcnemar_median(t1[2][j], t2[2][j], int(proc["bootstrap"]["mcnemar_draws"]), rng)
            h5.append(dict(comparison=f"{n1} / {n2}", **{"class": Gr}, executions=int(j.sum()), rate_1=100 * float(t1[2][j].mean()),
                           rate_2=100 * float(t2[2][j].mean()), difference=100 * e, ci_low=100 * bounds(rp)[0],
                           ci_high=100 * bounds(rp)[1], b_median=bm, c_median=cm, p_mcnemar_median=pm))
            for k in SEEDS:
                a = table_config(U, fe, gfe, R[(n1, k)], "J6M", None, False)[f"_{Gr}"]
                b = table_config(U, fe, gfe, R[(n2, k)], "J6M", None, False)[f"_{Gr}"]
                ek = 100 * float(ratio(U.un, (a[2] - b[2]) * a[3], a[3])[0])
                est_k[k] += [ek] * len(conds)
    for k in SEEDS:
        h.seed(k, est_k[k])
    H["H5"] = h
    pd.DataFrame(h5).to_csv(o.output / "h5.csv", index=False, float_format="%.6g")
    a7 = evaluate_a7(o, U, ex)
    h = Hypothesis("H7")
    h.add("A7 observables: AUC D/B (maximum score)", *a7["auc"], "upper", 0.75)
    H["H7"] = h
    a8 = evaluate_a8(o, U, ex)
    h = Hypothesis("H8")
    h.add("A8 L2: AUC D/B (share of actor windows in alert)", *a8["auc"]["L2"], "upper", 0.75)
    H["H8"] = h
    fr = timeline(o, ex)
    h6 = []
    h = Hypothesis("H6")
    for n, L, gp, dom in (("ae_J6", fe, gfe, "J6"), ("ae_J1", fl, gfl, "J1")):
        pos = T.position(L.t0, L.t1, fr, 240_000).position.to_numpy(dtype=object)
        mm = L.y == "normal"
        # rows in the order of the original code, which sorted the French names of the positions
        order = ["overlap", "background", "during", "post-B", "post-CD", "pre-far", "pre-near", "restoration"]
        vals = [v for v in sorted(set(pos[mm]), key=lambda v: (order.index(v) if v in order else len(order), v))
                if (mm & (pos == v)).sum() >= 1000]

        def gap(k, reps=True):
            al = R[(n, k)]["alert"]
            st = [stat(U, np.bincount(gp[mm & (pos == v)], weights=al[mm & (pos == v)], minlength=U.G),
                       np.bincount(gp[mm & (pos == v)], minlength=U.G).astype(float), None if reps else U.un)
                  for v in vals]
            return st
        st = gap(0)
        for v, (e, rp) in zip(vals, st):
            h6.append(dict(model=n, domain=dom, position=v, windows=int((mm & (pos == v)).sum()), estimate=100 * e,
                           ci_low=100 * bounds(rp)[0], ci_high=100 * bounds(rp)[1]))
        if n == "ae_J6" and vals:
            e = max(s[0] for s in st) - min(s[0] for s in st)
            rp = np.max([s[1] for s in st], axis=0) - np.min([s[1] for s in st], axis=0)
            h.add("ae_J6: largest gap of normal windows in alert across positions (points)", e, rp, "upper", 3.0, 100.0)
            for k in SEEDS:
                sk = gap(k, reps=False)
                h.seed(k, [100 * (max(s[0] for s in sk) - min(s[0] for s in sk))])
    if h.conditions:
        H["H6"] = h
    pd.DataFrame(h6).to_csv(o.output / "h6-positions.csv", index=False, float_format="%.6g")

    lines, res = verdicts(H)
    pd.DataFrame(lines).to_csv(o.output / "hypotheses.csv", index=False, float_format="%.6g")
    write_json(o.output / "verdicts.json", res)
    write_executions(o, U, cfg0)
    (o.output / "summary-VII.md").write_text(summary(lines, res, M, a7, a8), encoding="utf-8")
    journal.update(end=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), duration_s=round(time.time() - t_dep, 1),
                   rows={"flows": int(len(fl.y)), "windows": int(len(fe.y))}, clusters=U.G,
                   executions=dict(Counter(x["group"] for x in ex.values())), a7=a7["summary"], a8=a8["summary"])
    write_json(o.output / "journal.json", journal)
    info(f"finished in {time.time() - t_dep:.0f} s; outputs in {o.output} (not shown)")
    return journal


def tails_dev(o):
    """Tails (0.5 % / 99.5 %) of the pure normal windows of the development pools (no cv3 data)."""
    import ids_data as D
    import alert_attribution as T
    src = D.Sources(dataset=o.dataset_dev, windows=o.dataset_dev / "windows", quality=o.dataset_dev / "folds")
    T.configure(src)
    if list(T.VIS_VARS) != list(D.J6V3):
        raise SystemExit("STOP: the H4 tails must use J6V3 (v3 development batches)")
    pools = [src._pool(D.load_windows(src.windows / f, n, n[-1], "J6"), n) for n, f in T.POOLS_WIN.items()]
    return T.Reference(pools), {b.name: len(b.y) for b in pools}


def evaluate_a7(o, U, ex: dict) -> dict:
    import numpy as np
    import pandas as pd
    import process_baseline as A7
    import freeze_baselines as GB
    import anomaly_detectors as P62
    df = A7.load(o.prep / "a7-windows.csv.gz")
    df = df[df.phase != "transition"].reset_index(drop=True)
    m, _ = GB.load_a7(o.freeze / "baselines" / "a7_observables.joblib")
    s = english_state(json.loads(frozen_file(o.freeze / "baselines" / "thresholds-a7_observables.json").read_text(encoding="utf-8")))
    v, q = float(s["threshold"]), float(s["q_equality"])
    sc, comp = m.score(df)
    df = df.assign(score=sc, component=comp, alert=P62.alert(sc, v, q))
    exe = df[(df.execution_id != "") & df.phase.isin(["active", "post"])]
    g = exe.groupby("execution_id").agg(score_max=("score", "max"), n_windows=("score", "size"),
                                         windows_alert=("alert", "sum")).reset_index()
    g = g[g.execution_id.map(lambda e: e in ex and ex[e]["group"] != "normal")]
    g["group"] = g.execution_id.map(lambda e: ex[e]["group"])
    g["alert"] = P62.alert(g.score_max.to_numpy(), v, q)
    gp = np.array([U.pos[e] for e in g.execution_id])
    mD, mB = (g.group == "D").to_numpy(), (g.group == "B").to_numpy()
    auc = auc_clusters(g.score_max.to_numpy()[mD], gp[mD], g.score_max.to_numpy()[mB], gp[mB], U.W)
    row = []
    for reg in ("all", "P", "R"):
        keep = np.ones(len(g), bool) if reg == "all" else (U.regime[gp] == reg)
        for Gr in ("B", "D", "C", "CE", "D6n3b"):
            mm = keep & (g.group == Gr).to_numpy()
            if not mm.any():
                continue
            a = np.bincount(gp[mm], weights=g.alert.to_numpy()[mm], minlength=U.G)
            i = np.bincount(gp[mm], minlength=U.G).astype(float)
            e, rp = stat(U, a, i)
            row.append(dict(regime=reg, group=Gr, measure="execution_alerted", executions=int(mm.sum()), estimate=100 * e,
                            ci_low=100 * bounds(rp)[0], ci_high=100 * bounds(rp)[1]))
        kD, kB = keep & mD, keep & mB
        e, rp = auc_clusters(g.score_max.to_numpy()[kD], gp[kD], g.score_max.to_numpy()[kB], gp[kB], U.W)
        row.append(dict(regime=reg, group="D/B", measure="auc", executions=int(kD.sum() + kB.sum()), estimate=e,
                        ci_low=bounds(rp)[0], ci_high=bounds(rp)[1]))
    pair = np.array([ex[e].get("pair", "") for e in g.execution_id], dtype=object)
    for p in sorted({x for x in pair[mD | mB] if x}):
        r = {}
        for Gr, mm in (("B", mB), ("D", mD)):
            k = mm & (pair == p)
            r[Gr] = float(g.alert.to_numpy()[k].mean()) if k.any() else math.nan
        row.append(dict(regime="all", group=f"pair {p}", measure="D_minus_B", executions=int(((mD | mB) & (pair == p)).sum()),
                        estimate=100 * (r["D"] - r["B"]), ci_low=math.nan, ci_high=math.nan))
    nrm = (df["class"] == "normal") & df.phase.isin(["pre", "normal"])
    row.append(dict(regime="all", group="normal", measure="windows_alerted", executions=0,
                    estimate=100 * float(df.alert[nrm].mean()) if nrm.any() else math.nan, ci_low=math.nan, ci_high=math.nan))
    pd.DataFrame(row).to_csv(o.output / "a7.csv", index=False, float_format="%.6g")
    g.to_csv(o.output / "a7-executions.csv", index=False, float_format="%.6g")
    return {"auc": auc, "rows": row, "summary": {"windows": int(len(df)), "executions": int(len(g)), "threshold": v, "q": q}}


def evaluate_a8(o, U, ex: dict) -> dict:
    import numpy as np
    import pandas as pd
    import write_allowlist as A8
    import freeze_baselines as GB
    import ids_data as D
    col = A8.KEY_WIN + ["class", "execution_id", "scenario", "involves_actor", "label_rule", "mb_writes"]
    F = pd.read_csv(o.cv3 / "windows.csv.gz", usecols=col, keep_default_na=False, low_memory=False,
                    dtype={c: str for c in ("zone", "orig_h", "resp_h", "class", "execution_id", "scenario",
                                            "involves_actor", "label_rule")})
    F["start_ms"] = pd.to_numeric(F.start_ms).round().astype("int64")
    F["mb_writes"] = pd.to_numeric(F.mb_writes, errors="coerce").fillna(0).astype(int)
    W = A8.load_writes(o.prep / "a8-writes.csv.gz")
    nW = W.groupby(A8.KEY_WIN).n.sum().rename("n_a8").reset_index()
    mm = F[A8.KEY_WIN + ["mb_writes"]].merge(nW, on=A8.KEY_WIN, how="outer", indicator=True)
    in_ = mm.start_ms.between(F.start_ms.min(), F.start_ms.max())
    tally = dict(writes=int(W.n.sum()), without_window=int(mm[(mm._merge == "right_only") & in_].n_a8.sum()),
                 outside_period=int(mm[(mm._merge == "right_only") & ~in_].n_a8.sum()),
                 mismatched_windows=int(((mm._merge == "both") & (mm.n_a8 != mm.mb_writes)).sum()
                                    + ((mm._merge == "left_only") & (mm.mb_writes > 0)).sum()))
    F = F[F["class"].isin(D.CLASSES) & (F.label_rule != "discarded")].reset_index(drop=True)
    F["fold"], F["fid"], F["unite"] = 0, np.arange(len(F)), "cv3"
    Wf = W.merge(F[A8.KEY_WIN + ["fid"]], on=A8.KEY_WIN, how="inner")
    row, auc, scen = [], {}, []
    for list_ in ("L2", "L3"):
        A = GB.load_a8(o.freeze / "baselines" / f"a8_{list_}.csv")
        S, _ = A8.judge(F, Wf, 0, A, list_)
        act = S[(S.execution_id != "") & (S["class"] != "normal") & (S.involves_actor == "1")]
        act = act[act.execution_id.map(lambda e: e in ex and ex[e]["group"] in GROUPS_ACTOR)]
        g = act.groupby("execution_id").agg(n_windows=("alert", "size"), windows_alert=("alert", "sum")).reset_index()
        g["group"] = g.execution_id.map(lambda e: ex[e]["group"])
        g["scenario"] = g.execution_id.map(lambda e: ex[e]["scenario"])
        g["share"] = g.windows_alert / g.n_windows
        gp = np.array([U.pos[e] for e in g.execution_id], dtype=np.int64)
        mD, mB = (g.group == "D").to_numpy(), (g.group == "B").to_numpy()
        auc[list_] = auc_clusters(g.share.to_numpy()[mD], gp[mD], g.share.to_numpy()[mB], gp[mB], U.W)
        row.append(dict(list=list_, regime="all", group="D/B", measure="auc", estimate=auc[list_][0],
                        ci_low=bounds(auc[list_][1])[0], ci_high=bounds(auc[list_][1])[1], executions=int(mD.sum() + mB.sum())))
        for reg in ("all", "P", "R"):
            keep = np.ones(len(g), bool) if reg == "all" else (U.regime[gp] == reg)
            for Gr in ("B", "D", "C", "CE", "D6n3b"):
                k = keep & (g.group == Gr).to_numpy()
                if not k.any():
                    continue
                e, rp = stat(U, np.bincount(gp[k], weights=g.windows_alert.to_numpy(float)[k], minlength=U.G),
                             np.bincount(gp[k], weights=g.n_windows.to_numpy(float)[k], minlength=U.G))
                row.append(dict(list=list_, regime=reg, group=Gr, measure="actor_window_share", estimate=100 * e,
                                ci_low=100 * bounds(rp)[0], ci_high=100 * bounds(rp)[1], executions=int(k.sum())))
        n = S["class"] == "normal"
        row.append(dict(list=list_, regime="all", group="normal", measure="windows_alerted",
                        estimate=float(S.alert[n].sum()), ci_low=math.nan, ci_high=math.nan, executions=0))
        for sc_, x in g.groupby("scenario"):
            scen.append(dict(list=list_, scenario=sc_, executions=len(x), share=100 * float(x.windows_alert.sum() / x.n_windows.sum()),
                             execution_alerted=100 * float((x.windows_alert > 0).mean())))
        g.to_csv(o.output / f"a8-{list_}-executions.csv", index=False, float_format="%.6g")
    pd.DataFrame(row).to_csv(o.output / "a8.csv", index=False, float_format="%.6g")
    pd.DataFrame(scen).to_csv(o.output / "a8-scenarios.csv", index=False, float_format="%.6g")
    return {"auc": auc, "rows": row, "summary": dict(tally, windows=int(len(F)))}


def write_executions(o, U, cfg0: dict) -> None:
    import pandas as pd
    rows = []
    for (n, dom), t in cfg0.items():
        for Gr in GROUPS_ACTOR:
            nn, s, p, isx = t[f"_{Gr}"]
            for i in (isx > 0).nonzero()[0]:
                rows.append(dict(execution=U.sorting_keys[i], group=Gr, scenario=U.scenario[i], regime=U.regime[i],
                                 model=n, domain=dom, n_actor=int(nn[i]), alerts=float(s[i]), p_to_minus_a=float(p[i])))
    pd.DataFrame(rows).to_csv(o.output / "executions.csv.gz", index=False, float_format="%.6g")


def _f(x, d=1):
    return "—" if x is None or (isinstance(x, float) and not math.isfinite(x)) else f"{x:.{d}f}".replace(".", ",")


def summary(lines, res, M, a7, a8) -> str:
    """Markdown tables of the results section."""
    t = ["# RC.1 — confirmatory evaluation (cv3 batch, methode-v1 freeze): tables of section VII", "",
         "Seed 0 [95 % CI]; Holm bound on the side of the condition.", "",
         "## VII-1. Hypotheses", "",
         "| H | Condition | cv3 g0 [95 % CI] | Holm bound | Threshold | Holm p | Seeds | Verdict |", "|---|---|---|---|---|---|---|---|"]
    for r in lines:
        d = 3 if r["threshold"] < 1.5 and r["threshold"] > -1.5 else 1
        direction = ">" if r["side"] == "lower" else "<"
        g = "—" if r["seeds_ok"] is None else f"{r['seeds_ok']}/{r['seeds']}"
        t.append(f"| {r['hypothesis']} | {r['condition']} | {_f(r['estimate'], d)} [{_f(r['ci_low'], d)} ; {_f(r['ci_high'], d)}] | "
                 f"{_f(r['holm_bound'], d)} | {direction} {_f(r['threshold'], d)} | {_f(r['p_holm'], 4) if r['p_holm'] is not None else 'appendix'} | {g} | {r['verdict']} |")
    t += ["", "## VII-2. The 7 IDS (whole batch, seed 0)", "",
          "| Model | Domain | Normal alerted (%) | B rows (%) | D rows (%) | B exec. (%) | D exec. (%) | AUC D/B |",
          "|---|---|---|---|---|---|---|---|"]
    x = M[(M.subset == "all") & (M.seed == 0)]
    for (n, dom), y in x.groupby(["model", "domain"], sort=False):
        s = y.set_index("statistic")

        def c(st, d=1):
            return f"{_f(s.loc[st, 'estimate'], d)} [{_f(s.loc[st, 'ci_low'], d)} ; {_f(s.loc[st, 'ci_high'], d)}]"
        t.append(f"| {n} | {dom} | {c('false_alarm_normal', 2)} | {c('B_rows')} | {c('D_rows')} | {c('B_execution')} | "
                 f"{c('D_execution')} | {c('auc_D_B', 3)} |")
    t += ["", "## Baselines", ""]
    for name, b in (("A7 observables", a7), ("A8", a8)):
        for r in b["rows"]:
            if r.get("regime") == "all":
                t.append(f"- {name} {r.get('list', '')} {r['group']} {r['measure']} : {_f(r['estimate'], 3)} "
                         f"[{_f(r['ci_low'], 3)} ; {_f(r['ci_high'], 3)}]")
    t += ["", "Details: models.csv (regimes P/R, without D4-n2, seeds 1-4), details.csv (pairs, levels, scenarios, "
          "C5, segments), false-alarms-per-day.csv, h3.csv, h4.csv, h5.csv, h6-positions.csv, a7.csv, a8.csv, a8-scenarios.csv.", ""]
    return "\n".join(t)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="command", required=True)
    nas = "/mnt/nas/iiot-banc"
    a = sp.add_parser("a7")
    a.add_argument("--truth", type=Path, required=True, help="runs/orchestrator-v3")
    a.add_argument("--process-truth", action="append", default=None)
    a.add_argument("--step", type=int, default=5)
    a.add_argument("--hz", type=float, default=10.0)
    a.add_argument("--seed", type=int, default=20261116)
    a.add_argument("--output", type=Path, required=True)
    b = sp.add_parser("a8")
    b.add_argument("--extraction", type=Path, required=True, help="collection-v3/b13/extraction")
    b.add_argument("--output", type=Path, required=True)
    for name in ("check", "evaluate"):
        c = sp.add_parser(name)
        c.add_argument("--cv3", type=Path, required=True)
        c.add_argument("--freeze", type=Path, required=True, help="runs/freeze/models")
        c.add_argument("--prep", type=Path, required=True, help="a7-windows.csv.gz, a8-writes.csv.gz (evaluation-inputs/ of the dataset record)")
        c.add_argument("--procedure", type=Path, required=True)
        c.add_argument("--output", type=Path, required=True)
        if name == "evaluate":
            c.add_argument("--seed-freeze", type=Path, required=True, help="protocol/graine-v1.json")
            c.add_argument("--dataset-dev", type=Path, required=True, help="dataset-v3-pub (pools: H4 tails)")
            c.add_argument("--engine", type=Path, required=True, help="evaluation-inputs/timeline.csv or the ground-truth journals runs/orchestrator-v3 (H6 timeline)")
            c.add_argument("--n-jobs", type=int, default=5)
    o = ap.parse_args(argv)
    if o.command == "a7":
        o.process_truth = o.process_truth or ["/srv/iiot/runs/truth", f"{nas}/verite"]
    {"a7": cmd_a7, "a8": cmd_a8, "check": cmd_check, "evaluate": cmd_evaluate}[o.command](o)


if __name__ == "__main__":
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    main()
