#!/usr/bin/env python3
"""False alarms on B and misses on D: drift attribution and per-execution analysis."""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import gzip
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import label_flows as AND
import ids_data as D
from anomaly_detectors import alert

BATCHES = {
    "P": ("flows-P4.csv", "windows-batch-P4.label.csv.gz", "folds-P4.csv", "plan-P4.csv", "_p4", "P"),
    "R": ("flows-P6.0.csv", "windows-batch-P6.0.label.csv.gz", "folds-P6.0-paired.csv",
          "plan-P6.0.csv", "", "R"),
    "P3.5": ("flows-P3.5.csv", "windows-batch-P3.5.label.csv.gz", None, "plan-P3.5.csv", "_p3.5", "P"),
}
POOLS_WIN = {"pool-P": "windows-pool-P4.1.label.csv.gz", "pool-R": "windows-pool-P6.0.label.csv.gz"}
BATCHES_V3 = {
    "P": ("flows-P4.csv", "windows-P4.csv.gz", "folds-P4.csv", "plan-P4.csv", "_p4", "P"),
    "R": ("flows-P6.0.csv", "windows-P6.0.csv.gz", "folds-P6.0-paired.csv", "plan-P6.0.csv", "", "R"),
    "P3.5": ("flows-P3.5.csv", "windows-P3.5.csv.gz", None, "plan-P3.5.csv", "_p3.5", "P"),
}
POOLS_WIN_V3 = {"pool-P": "windows-pool-P4.1.csv.gz", "pool-R": "windows-pool-P6.0.csv.gz"}
DATASET_READ = {"flows": "J2", "window": "J6"}
SLICES_S = [0, 30, 120, 300, 600, np.inf]
NAMES_SLICES = ["<30 s", "30 s-2 min", "2-5 min", "5-10 min", ">=10 min"]
SUP_MODELS = ("lgbm", "stacking")
SUP_DATASETS = ("J1", "J2", "J4+", "J6")
TIMELINE_MODELS = ("ae", "lgbm")
COLS_ATTR = ["family", "model", "dataset", "source", "target", "calibration", "type_row", "position",
             "slice_since", "slice_before", "dernier_type", "quintile_order", "slot",
             "n", "alerts", "events", "n_executions"]
COLS_EXEC = ["family", "model", "dataset", "source", "target", "calibration", "fold", "execution",
             "n_actor", "alerts", "events", "p_to_minus_a", "part_alert"]
COLS_APP = ["family", "model", "dataset", "source", "target", "calibration", "fold", "idx", "execution",
            "y", "alert", "event"]


def load_plan(f: Path) -> pd.DataFrame:
    p = english_columns(pd.read_csv(f, comment="#", dtype=str, keep_default_na=False))
    p["order"] = pd.to_numeric(p["order"], errors="coerce")
    return p.set_index("execution_id")


def load_timeline(dossier: Path, plan: pd.DataFrame, period: tuple[float, float],
                  recursive: bool = False) -> pd.DataFrame:
    """Intervals of the plan executions that overlap the batch period, sorted by start."""
    iv = AND.load_intervals(dossier, recursive=recursive)
    lines = [dict(execution=r.get("execution_id", ""), phase=r.get("phase", ""), d=r["_d"], f=r["_f"],
                   cls_iv=r.get("class", ""),
                   file=r.get("_file", "").replace(".transition.truth.jsonl", ".truth.jsonl"))
              for r in iv]
    fr = pd.DataFrame(lines, columns=["execution", "phase", "d", "f", "cls_iv", "file"])
    marge = 3_600_000
    fr = fr[fr.execution.isin(plan.index) & (fr.f >= period[0] - marge) & (fr.d <= period[1] + marge)]
    dbl = fr.groupby("execution")["file"].nunique()
    if (dbl > 1).any():
        raise SystemExit(f"homonyms in the timeline ({dossier}) : {sorted(dbl[dbl > 1].index)[:5]}")
    fr = fr.drop(columns="file")
    fr = fr.join(plan[["scenario", "class", "pair", "level", "order", "slot"]], on="execution")
    return fr.sort_values(["d", "f"]).reset_index(drop=True)


def _slice(ms: np.ndarray) -> np.ndarray:
    s = np.asarray(ms, dtype=float) / 1000.0
    out = np.full(len(s), "", dtype=object)
    ok = np.isfinite(s) & (s >= 0)
    out[ok] = np.array(NAMES_SLICES, dtype=object)[np.digitize(s[ok], SLICES_S[1:-1])]
    return out


def position(t0: np.ndarray, t1: np.ndarray, fr: pd.DataFrame, far_ms: float) -> pd.DataFrame:
    """Position of each row [t0, t1] relative to the execution timeline."""
    n = len(t0)
    t1 = np.where(np.isfinite(t1), np.maximum(t1, t0), t0)
    recs = fr.to_dict("records")
    for r in recs:
        r["_d"], r["_f"] = r["d"], r["f"]
    idx = AND.Index(recs)
    act = fr[fr.phase == "active"].sort_values("d")
    a_d, a_f = act.d.to_numpy(float), act.f.to_numpy(float)
    a_cl, a_sc = act["class"].to_numpy(object), act.scenario.to_numpy(object)
    a_ord = act.order.to_numpy(float)
    rst = fr[fr.phase == "restore"]
    pert = np.sort(np.r_[a_f, rst.f.to_numpy(float)])
    ends_rst = np.sort(rst.f.to_numpy(float))
    cont = np.fromiter((idx.find(float(t)) for t in t0), dtype=int, count=n)
    ph = np.array([recs[i]["phase"] if i >= 0 else "" for i in cont], dtype=object)
    cl = np.array([recs[i]["class"] if i >= 0 else "" for i in cont], dtype=object)
    ex = np.array([recs[i]["execution"] if i >= 0 else "" for i in cont], dtype=object)
    order = np.array([recs[i]["order"] if i >= 0 else np.nan for i in cont], dtype=float)
    slot_arr = np.array([recs[i]["slot"] if i >= 0 else "" for i in cont], dtype=object)
    j = np.searchsorted(a_d, t1, side="left") - 1
    overlap = (j >= 0) & (np.where(j >= 0, a_f[np.clip(j, 0, None)], -np.inf) > t0) & (ph != "active")
    k = np.searchsorted(pert, t0, side="right") - 1
    since = np.where(k >= 0, t0 - pert[np.clip(k, 0, None)], np.nan)
    kr = np.searchsorted(ends_rst, t0, side="right") - 1
    since_rst = np.where(kr >= 0, t0 - ends_rst[np.clip(kr, 0, None)], np.nan)
    m = np.searchsorted(a_d, t0, side="left")
    before = np.where(m < len(a_d), a_d[np.clip(m, None, len(a_d) - 1)] - t0, np.nan) if len(a_d) else np.full(n, np.nan)
    ja = np.searchsorted(a_f, t0, side="right") - 1
    last_t = np.where(ja >= 0, a_cl[np.clip(ja, 0, None)], "") if len(a_d) else np.full(n, "", dtype=object)
    last_sc = np.where(ja >= 0, a_sc[np.clip(ja, 0, None)], "") if len(a_d) else np.full(n, "", dtype=object)
    if len(a_d):
        order = np.where(np.isnan(order) & (ja >= 0), a_ord[np.clip(ja, 0, None)], order)
    pos = np.full(n, "background", dtype=object)
    pos[ph == "restore"] = "restoration"
    pre = ph == "pre"
    pos[pre & (since_rst >= far_ms)] = "pre-far"
    pos[pre & ~(since_rst >= far_ms)] = "pre-near"
    pos[ph == "active"] = "during"
    post = ph == "post"
    pos[post & (cl == "legit_change")] = "post-B"
    pos[post & (cl != "legit_change")] = "post-CD"
    pos[overlap] = "overlap"
    since = np.where(ph == "active", np.nan, since)
    n_exec = max(1, int(np.nanmax(fr.order))) if fr.order.notna().any() else 1
    quint = [f"Q{min(4, int((v - 1) * 5 // n_exec)) + 1}" if np.isfinite(v) else "" for v in order]
    return pd.DataFrame({"position": pos, "phase": ph, "execution_containing": ex, "since_ms": since,
                         "since_restauration_ms": since_rst, "before_ms": before,
                         "slice_since": _slice(since), "slice_before": _slice(before),
                         "dernier_type": last_t, "dernier_scenario": last_sc, "order": order,
                         "quintile_order": quint, "slot": slot_arr})


def type_row(y: np.ndarray, involved: np.ndarray) -> np.ndarray:
    return np.where(y == "normal", "normal", np.where(involved == "1", "actor", "routine"))


VIS_VARS = D.J6
TRACE = ["mb_writes", "mb_exceptions", "cx_s0", "cx_rej", "cx_rst"]


def configure(src: D.Sources) -> None:
    """v3 batches: published file names, visibility computed on J6V3."""
    global BATCHES, POOLS_WIN, VIS_VARS
    if src.v3:
        BATCHES, POOLS_WIN, VIS_VARS = BATCHES_V3, POOLS_WIN_V3, D.J6V3


class Reference:
    """Tails and vectors of the PURE normal of the pools (J6 windows)."""

    def __init__(self, pools: list[D.Block], q: float = 0.005):
        X = pd.concat([b.X[VIS_VARS] for b in pools], ignore_index=True)
        self.low = X.quantile(q).to_numpy(float)
        self.high = X.quantile(1 - q).to_numpy(float)
        self.hashes = np.unique(self._hash(X))

    @staticmethod
    def _hash(X: pd.DataFrame) -> np.ndarray:
        return pd.util.hash_pandas_object(X[VIS_VARS].round(6).astype("float64"), index=False).to_numpy()

    def evaluate(self, X: pd.DataFrame) -> pd.DataFrame:
        V = X[VIS_VARS].to_numpy(float)
        outside = (V > self.high) | (V < self.low)
        out = pd.DataFrame(outside, columns=[f"outside_{c}" for c in VIS_VARS])
        out["outside_tails"] = outside.any(1)
        out["n_outside"] = outside.sum(1)
        out["duplicate_normal"] = np.isin(self._hash(X), self.hashes)
        out["trace_modbus"] = (X[TRACE].to_numpy(float) > 0).any(1)
        return out


def load_rows(o, src: D.Sources, ref: Reference | None) -> tuple[dict, dict]:
    """(target, level) -> DataFrame per row of the Block (same order as the score index)."""
    meta, timelines = {}, {}
    for target in o.targets:
        fl, fe, split, plan_f, sub, reg = BATCHES[target]
        plan = load_plan(o.plans / plan_f)
        blocks = {
            "flows": D.load_flows(o.dataset / fl, target, reg, DATASET_READ["flows"],
                                   src._find(split) if split else None, src._involved(fl[:-4])),
            "window": D.load_windows(o.windows / fe, target, reg, DATASET_READ["window"],
                                          src._find(split) if split else None),
        }
        tmin = min(np.nanmin(b.brut["t_start_ms"]) for b in blocks.values())
        tmax = max(np.nanmax(b.brut["t_end_ms"]) for b in blocks.values())
        dossier = o.engine / sub if sub else o.engine
        fr = load_timeline(dossier, plan, (tmin, tmax))
        if fr.empty:
            raise SystemExit(f"{target}: no plan truth {plan_f} under {dossier}")
        missing = sorted(set(plan.index) - set(fr.execution))
        print(f"[{target}] timeline: {fr.execution.nunique()} executions ({len(missing)} of the plan without truth), "
              f"{len(fr)} intervals", flush=True)
        timelines[target] = fr
        for lvl, b in blocks.items():
            t = time.time()
            m = position(b.brut["t_start_ms"], b.brut["t_end_ms"], fr, o.far_s * 1000)
            m.insert(0, "y", b.y)
            m.insert(1, "involved", b.involved)
            m.insert(2, "execution", b.execution)
            m.insert(3, "scenario", b.scenario)
            m.insert(4, "fold", b.fold)
            m.insert(5, "t_start_ms", b.brut["t_start_ms"])
            if "has_modbus" in b.brut:
                m["has_modbus"] = b.brut["has_modbus"]
            m["type_row"] = type_row(b.y, b.involved)
            p = plan.reindex(m.execution.where(m.execution != "", None))
            m["cls_exec"] = p["class"].fillna("").to_numpy()
            m["pair"] = p["pair"].fillna("").to_numpy()
            m["level_d"] = p["level"].fillna("").to_numpy()
            if lvl == "window" and ref is not None:
                vals = b.X[VIS_VARS].reset_index(drop=True).add_prefix("v_")
                m = pd.concat([m, ref.evaluate(b.X), vals], axis=1)
            meta[(target, lvl)] = m
            print(f"[{target} {lvl}] {len(m)} rows positioned in {time.time() - t:.0f} s ; "
                  + ", ".join(f"{k}={v}" for k, v in m[m.type_row == "normal"].position.value_counts().items()),
                  flush=True)
    return meta, timelines


def label_scenario(x: pd.DataFrame) -> np.ndarray:
    """Scenario label, with the stealth level for D1 and D2: "D2-n3"."""
    sc, nv = x.scenario.to_numpy(object), x.level_d.to_numpy(object)
    return np.where(np.isin(sc, ["D1", "D2"]) & (nv != ""), sc + "-" + nv, sc)


def visibility(meta: dict) -> pd.DataFrame:
    """Per target and scenario: visible share of actor rows, outside the normal tails, exact duplicates of normal."""
    lines = []
    for (target, lvl), m in meta.items():
        if lvl != "window" or "outside_tails" not in m:
            continue
        for tl in ("actor", "normal"):
            x = m[m.type_row == tl]
            if x.empty:
                continue
            dkey = label_scenario(x) if tl == "actor" else np.full(len(x), "normal", dtype=object)
            for sc, g in x.groupby(dkey):
                r = dict(target=target, type_row=tl, scenario=sc, n=len(g), executions=g.execution.nunique(),
                         trace_modbus=g.trace_modbus.mean(), outside_tails=g.outside_tails.mean(),
                         duplicate_normal=g.duplicate_normal.mean(),
                         in_tails_non_duplicate=(~g.outside_tails & ~g.duplicate_normal).mean())
                r.update({c: g[c].mean() for c in g.columns if c.startswith("outside_") and c != "outside_tails"})
                lines.append(r)
    return pd.DataFrame(lines)


class Accumulator:
    def __init__(self, o, meta: dict):
        self.o, self.meta = o, meta
        self.attr, self.execs, self.timeline = [], [], []
        self.app_f = o.output / "apparie.csv.gz"
        if self.app_f.exists():
            self.app_f.unlink()
        self.check = []
        self.examples = set()
        for target in o.targets:
            m = meta[(target, "window")]
            for sc in o.examples:
                ex = sorted({e for e in m.execution[m.scenario == sc] if e},
                            key=lambda e: m.order[m.execution == e].min())[:2]
                self.examples |= {(target, e) for e in ex}

    def add(self, family, model, dset, source, target, calib, fold, idx, y, involved, execution,
                a, ev, score=None, threshold=None):
        m = self.meta[(target, D.LEVEL[dset])]
        if idx.max(initial=-1) >= len(m):
            raise SystemExit(f"idx outside the batch {target} ({model} {dset} {source} fold {fold})")
        mm = m.iloc[idx]
        bad = ((mm.y.to_numpy() != y) | (mm.involved.to_numpy() != involved)
               | (mm.execution.to_numpy() != execution))
        if bad.any():
            raise SystemExit(f"misalignment {model} {dset} {source} fold {fold} {target} : "
                             f"{int(bad.sum())} rows out of {len(bad)} (y / involved / execution)")
        if getattr(self.o, "modbus_only", False) and D.LEVEL[dset] == "window" and "has_modbus" in mm:
            k = mm.has_modbus.astype(str).str.lower().isin(("true", "1")).to_numpy()
            idx, y, involved, execution, a, ev, mm = idx[k], y[k], involved[k], execution[k], a[k], ev[k], mm[k]
            if score is not None:
                score = np.asarray(score)[k]
        self.check.append(dict(family=family, model=model, dataset=dset, source=source, target=target,
                                  calibration=calib, fold=fold, n=len(idx)))
        dkey = dict(family=family, model=model, dset=dset, source=source, target=target, calibration=calib)
        tl = mm.type_row.to_numpy()
        g = pd.DataFrame({"type_row": tl, "position": mm.position.to_numpy(),
                          "slice_since": mm.slice_since.to_numpy(), "slice_before": mm.slice_before.to_numpy(),
                          "dernier_type": mm.dernier_type.to_numpy(), "quintile_order": mm.quintile_order.to_numpy(),
                          "slot": mm.slot.to_numpy(), "ex": mm.execution_containing.to_numpy(),
                          "a": a, "ev": ev})
        g = g[g.type_row != "actor"]
        k = ["type_row", "position", "slice_since", "slice_before", "dernier_type", "quintile_order", "slot"]
        s = g.groupby(k, dropna=False).agg(n=("a", "size"), alerts=("a", "sum"), events=("ev", "sum"),
                                           n_executions=("ex", "nunique")).reset_index()
        self.attr.append(s.assign(**dkey))
        ac = tl == "actor"
        if ac.any():
            e = pd.DataFrame({"execution": execution[ac], "a": a[ac], "ev": ev[ac],
                              "l": np.log1p(-np.clip(a[ac], 0, 1 - 1e-15)), "un": a[ac] >= 1})
            ge = e.groupby("execution").agg(n_actor=("a", "size"), alerts=("a", "sum"), events=("ev", "sum"),
                                           l=("l", "sum"), un=("un", "any")).reset_index()
            ge["p_to_minus_a"] = np.where(ge.un, 1.0, 1 - np.exp(ge.l))
            ge["part_alert"] = ge.alerts / ge.n_actor
            self.execs.append(ge.drop(columns=["l", "un"]).assign(**dkey, fold=fold))
            ap = pd.DataFrame({**dkey, "fold": fold, "idx": idx[ac], "execution": execution[ac], "y": y[ac],
                               "alert": np.round(a[ac], 6), "event": ev[ac].astype(int)})
            header = not self.app_f.exists()
            with gzip.open(self.app_f, "at", newline="") as fh:
                ap.reindex(columns=COLS_APP).to_csv(fh, header=header, index=False)
        if self.examples and dset == "J6" and source == "P+R" and model in TIMELINE_MODELS:
            ce = mm.execution_containing.to_numpy()
            sel = np.array([(target, x) in self.examples for x in ce]) | np.array(
                [(target, x) in self.examples for x in execution])
            if sel.any():
                self.timeline.append(pd.DataFrame({**dkey, "fold": fold, "idx": idx[sel], "t_start_ms": mm.t_start_ms.to_numpy()[sel],
                                                "execution": np.where(ce[sel] != "", ce[sel], execution[sel]),
                                                "phase": mm.phase.to_numpy()[sel], "type_row": tl[sel],
                                                "score": score[sel] if score is not None else np.nan,
                                                "threshold": threshold if threshold is not None else np.nan, "alert": a[sel]}))

    def write(self, timelines: dict) -> None:
        o = self.o
        k = [c for c in COLS_ATTR if c not in ("n", "alerts", "events", "n_executions")]
        if self.attr:
            a = pd.concat(self.attr, ignore_index=True).fillna("")
            a = a.groupby(k, dropna=False).agg(n=("n", "sum"), alerts=("alerts", "sum"),
                                               events=("events", "sum"),
                                               n_executions=("n_executions", "sum")).reset_index()
            a.reindex(columns=COLS_ATTR).to_csv(o.output / "attribution.csv", index=False)
        if self.execs:
            e = merge_executions(pd.concat(self.execs, ignore_index=True)).reindex(columns=COLS_EXEC)
            plans = []
            for target in o.targets:
                p = load_plan(o.plans / BATCHES[target][3]).reset_index()
                plans.append(p[["execution_id", "scenario", "class", "pair", "level", "order", "slot"]]
                             .rename(columns={"execution_id": "execution"}).assign(target=target))
            e = e.merge(pd.concat(plans), on=["target", "execution"], how="left")
            e.to_csv(o.output / "executions.csv.gz", index=False, float_format="%.6g")
        if self.timeline:
            f = pd.concat(self.timeline, ignore_index=True)
            iv = pd.concat([fr.assign(target=c) for c, fr in timelines.items()])
            iv = iv[iv.execution.isin(set(f.execution))]
            f.to_csv(o.output / "timeline-examples.csv.gz", index=False, float_format="%.10g")
            iv.to_csv(o.output / "timeline-intervals.csv", index=False)
        pd.DataFrame(self.check).to_csv(o.output / "check-alignement.csv", index=False)


def merge_executions(e: pd.DataFrame) -> pd.DataFrame:
    """Merges the partial rows of an execution split across two reading chunks."""
    k = [c for c in ("family", "model", "dataset", "source", "target", "calibration", "fold", "execution")]
    e = e.assign(_l=np.log1p(-np.clip(e.p_at_least_one.to_numpy(float), 0, 1 - 1e-15)),
                 _un=e.p_at_least_one.to_numpy(float) >= 1)
    g = e.groupby(k, sort=False).agg(n_actor=("n_actor", "sum"), alerts=("alerts", "sum"),
                                     events=("events", "sum"), _l=("_l", "sum"), _un=("_un", "any")).reset_index()
    g["p_to_minus_a"] = np.where(g._un, 1.0, 1 - np.exp(g._l))
    g["part_alert"] = g.alerts / g.n_actor
    return g.drop(columns=["_l", "_un"])


def anomalies_pass(dossier: Path, acc: Accumulator, o) -> int:
    s = pd.read_csv(dossier / "thresholds.csv", dtype={"fold": str})
    s = s[(s.variant == "A") & np.isclose(s.rate, o.rate)]
    thresholds = {(r.detector, r.dataset, r.source, r.fold): [] for r in s.itertuples()}
    for r in s.itertuples():
        thresholds[(r.detector, r.dataset, r.source, r.fold)].append((r.calibration, r.threshold, r.q_equality))
    n = 0
    dt = {"fold": str, "involved": str, "execution": str, "y": str, "target": str, "variant": str}
    for ch in pd.read_csv(dossier / "scores.csv.gz", dtype=dt, keep_default_na=False, chunksize=o.chunk):
        ch = ch[(ch.variant == "A") & ch.target.isin(o.targets)]
        for (det, dset, src_, fold, target), g in ch.groupby(["detector", "dataset", "source", "fold", "target"], sort=False):
            sc = g.score.to_numpy(float)
            for cal, v, q in thresholds.get((det, dset, src_, fold), []):
                a = alert(sc, v, q)
                acc.add("anomalies", det, dset, src_, target, cal, fold, g.idx.to_numpy(int), g.y.to_numpy(object),
                            g.involved.to_numpy(object), g.execution.to_numpy(object), a, a, sc, v)
            n += len(g)
        print(f"  {dossier.name} : {n} scores lus", flush=True)
    return n


def supervised_pass(dossier: Path, acc: Accumulator, o) -> int:
    n = 0
    dt = {"fold": str, "involved": str, "execution": str, "y": str, "target": str, "pred": str}
    for ch in pd.read_csv(dossier / "predictions.csv.gz", dtype=dt, keep_default_na=False, chunksize=o.chunk):
        ch = ch[(ch.schema == "etages") & ch.model.isin(SUP_MODELS) & ch.experience.isin(SUP_DATASETS)
                & ch.target.isin(o.targets)]
        for (mod, dset, src_, fold, target), g in ch.groupby(["model", "experience", "source", "fold", "target"], sort=False):
            pred = g.pred.to_numpy(object)
            a = np.isin(pred, list(D.ALERT)).astype(float)
            ev = (pred != "normal").astype(float)
            acc.add("supervise", mod, dset, src_, target, "supervise", fold, g.idx.to_numpy(int),
                        g.y.to_numpy(object), g.involved.to_numpy(object), g.execution.to_numpy(object), a, ev)
            n += len(g)
        print(f"  {dossier.name} : {n} predictions read", flush=True)
    return n


def references(o) -> pd.DataFrame:
    """Expected alert rate on reference normal: pool of the target regime, same model and threshold."""
    out = []
    for d in o.p62:
        f = d / "pools.csv"
        if not f.exists():
            continue
        p = pd.read_csv(f, dtype={"fold": str})
        p = p[(p.variant == "A") & (p.fold != "all") & np.isclose(p.rate, o.rate)]
        g = p.groupby(["detector", "dataset", "source", "target", "calibration"])["fa"].mean().reset_index()
        out.append(g.rename(columns={"detector": "model", "target": "pool", "fa": "reference"})
                   .assign(family="anomalies"))
    if o.p61 and (o.p61 / "pools.csv").exists():
        p = pd.read_csv(o.p61 / "pools.csv", dtype={"fold": str})
        p = p[(p.schema == "etages") & p.model.isin(SUP_MODELS) & p.experience.isin(SUP_DATASETS) & (p.fold != "all")]
        g = p.groupby(["model", "experience", "source", "target"]).agg(reference=("fa", "mean"),
                                                                       reference_event=("non_normal", "mean"))
        out.append(g.reset_index().rename(columns={"experience": "dataset", "target": "pool"})
                   .assign(family="supervise", calibration="supervise"))
    r = pd.concat(out, ignore_index=True) if out else pd.DataFrame()
    if len(r):
        r = r.drop_duplicates(["family", "model", "dataset", "source", "pool", "calibration"], keep="last")
    return r


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--windows", type=Path, required=True)
    ap.add_argument("--quality", type=Path, help="default: <dataset>/quality")
    ap.add_argument("--engine", type=Path, required=True, help="runs/orchestrator (truths)")
    ap.add_argument("--plans", type=Path, required=True)
    ap.add_argument("--p62", type=Path, action="append", default=[], help="dossier(s) de scores P6.2")
    ap.add_argument("--p61", type=Path, help="folder of the P6.1 predictions (runs/p6.1/v2/eval)")
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--targets", default="P,R,P3.5")
    ap.add_argument("--rate", type=float, default=0.01)
    ap.add_argument("--far-s", type=float, default=240, help="pre-far: more than N s after restoration")
    ap.add_argument("--modbus-only", action="store_true",
                    help="RA.4 (J6M): aggregates over windows with Modbus only (a_modbus = 1)")
    ap.add_argument("--examples", default="B2,D2", help="scenarios of the executions kept for F10")
    ap.add_argument("--chunk", type=int, default=2_000_000, help="rows read per chunk (tests: small)")
    o = ap.parse_args(argv)
    o.targets = o.targets.split(",")
    o.examples = o.examples.split(",")
    o.output.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    src = D.Sources(o.dataset, o.windows, o.quality or o.dataset / "quality")
    configure(src)
    pools = [src._pool(D.load_windows(o.windows / f, n, n[-1], "J6"), n) for n, f in POOLS_WIN.items()]
    ref = Reference(pools)
    del pools
    meta, timelines = load_rows(o, src, ref)
    for (target, lvl), m in meta.items():
        m.to_csv(o.output / f"rows-{target}-{lvl}.csv.gz", index_label="idx", float_format="%.10g")
    visibility(meta).to_csv(o.output / "visibility.csv", index=False)
    acc = Accumulator(o, meta)
    n_sc = sum(anomalies_pass(d, acc, o) for d in o.p62)
    n_pr = supervised_pass(o.p61, acc, o) if o.p61 else 0
    acc.write(timelines)
    references(o).to_csv(o.output / "references.csv", index=False)
    (o.output / "config.json").write_text(json.dumps({
        "targets": o.targets, "rate": o.rate, "loin_s": o.far_s, "slices_s": SLICES_S[1:-1],
        "p62": [str(d) for d in o.p62], "p61": str(o.p61) if o.p61 else None,
        "scores_read": n_sc, "predictions_lues": n_pr, "duration_s": round(time.time() - t0, 1),
        "reference_visibility": "pool-P4.1 + pool-P6.0, quantiles 0.5 % / 99.5 %",
        "v3": src.v3, "variables_visibility": list(VIS_VARS), "blocks_pools": src.blocks_read,
        "partition_sha256": src.partition_sha256}, indent=2), encoding="utf-8")
    print(f"Finished in {time.time() - t0:.0f} s : {o.output}")


if __name__ == "__main__":
    main()
