#!/usr/bin/env python3
"""Anomaly detectors trained on normal traffic only (autoencoder, one-class SVM, Isolation Forest,
LOF), calibrated on held-out normal traffic and evaluated on the batches and the pools.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import gzip
import json
import os
import platform
import sys
import time
import warnings
import zlib
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ids_data as D

warnings.filterwarnings("ignore", category=UserWarning)

K = 5
SOURCES = {"P": ["P"], "R": ["R"], "P+R": ["P", "R"]}
POOL = {"P": "pool-P", "R": "pool-R"}
DATASETS = ["J1", "J2", "J4+", "J6"]
RATE = (0.001, 0.01, 0.05)
PART_CALIB_B = 0.25

DETECTORS = {
    "if":      dict(algo="if", n_estimators=300, max_samples=256),
    "ocsvm":   dict(algo="ocsvm", nu=0.01, gamma="scale", sub_sample=10_000),
    "lof":     dict(algo="lof", n_neighbors=20, sub_sample=20_000),
    "ae":      dict(algo="ae", layers=(16, 8, 16), max_iter=60, sub_sample=30_000),
    "stump":  dict(algo="stump"),
    "if-1024": dict(algo="if", n_estimators=300, max_samples=1024),
    "ae-4":    dict(algo="ae", layers=(16, 4, 16), max_iter=60, sub_sample=30_000),
}
BY_DEFAULT = {"A": ["if", "ocsvm", "lof", "ae", "stump"], "B": ["if", "ae"]}


class Preprocessing:
    """Preprocessing fitted on the training normal rows only: not-applicable values (-1) become an
    indicator and 0, signed log, robust scaling, clipping to +/-50.
    """

    def fit(self, X: np.ndarray) -> "Preprocessing":
        missing = X == D.MISSING
        self.indic = np.flatnonzero(missing.any(0))
        Z = self._log(X, missing)
        self.med = np.nanmedian(Z, 0)
        q1, q3 = np.nanpercentile(Z, 25, 0), np.nanpercentile(Z, 75, 0)
        and_ = np.nanstd(Z, 0)
        scale = np.where(q3 - q1 > 0, q3 - q1, np.where(and_ > 0, and_, 1.0))
        self.scale = np.where(np.isfinite(scale), scale, 1.0)
        self.med = np.where(np.isfinite(self.med), self.med, 0.0)
        return self

    @staticmethod
    def _log(X, missing):
        Z = np.sign(X) * np.log1p(np.abs(X))
        return np.where(missing, np.nan, Z)

    def transform(self, X: np.ndarray) -> np.ndarray:
        missing = X == D.MISSING
        Z = (self._log(X, missing) - self.med) / self.scale
        Z = np.clip(np.nan_to_num(Z, nan=0.0), -50, 50)
        return np.hstack([Z, missing[:, self.indic].astype(float)]).astype("float32")


class Detector:
    def __init__(self, name: str, seed: int):
        self.name, self.p, self.seed = name, dict(DETECTORS[name]), seed

    def _sub(self, X, n):
        if n and len(X) > n:
            return X[np.random.default_rng(self.seed).choice(len(X), n, replace=False)]
        return X

    def fit(self, X: np.ndarray) -> "Detector":
        a = self.p["algo"]
        if a == "stump":
            z = np.log1p(np.clip(X[:, 0], 0, None))
            self.med = float(np.median(z))
            mad = float(np.median(np.abs(z - self.med)))
            self.mad = mad if mad > 0 else (float(np.std(z)) or 1.0)
            return self
        self.pre = Preprocessing().fit(X)
        Z = self.pre.transform(X)
        if a == "if":
            from sklearn.ensemble import IsolationForest
            self.m = IsolationForest(n_estimators=self.p["n_estimators"],
                                     max_samples=min(self.p["max_samples"], len(Z)),
                                     random_state=self.seed, n_jobs=1).fit(Z)
        elif a == "ocsvm":
            from sklearn.svm import OneClassSVM
            self.m = OneClassSVM(nu=self.p["nu"], gamma=self.p["gamma"], cache_size=500) \
                .fit(self._sub(Z, self.p["sub_sample"]))
        elif a == "lof":
            from sklearn.neighbors import LocalOutlierFactor
            Zs = self._sub(Z, self.p["sub_sample"])
            self.m = LocalOutlierFactor(n_neighbors=min(self.p["n_neighbors"], len(Zs) - 1),
                                        novelty=True, n_jobs=1).fit(Zs)
        elif a == "ae":
            from sklearn.neural_network import MLPRegressor
            Zs = self._sub(Z, self.p["sub_sample"])
            self.m = MLPRegressor(hidden_layer_sizes=self.p["layers"], activation="relu",
                                  max_iter=self.p["max_iter"], early_stopping=True,
                                  n_iter_no_change=8, random_state=self.seed).fit(Zs, Zs)
        else:
            raise ValueError(a)
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        a = self.p["algo"]
        if a == "stump":
            z = np.log1p(np.clip(np.nan_to_num(X[:, 0], nan=0.0), 0, None))
            return np.abs(z - self.med) / self.mad
        Z = self.pre.transform(X)
        if a == "ae":
            s = ((self.m.predict(Z) - Z) ** 2).mean(1)
        elif a == "ocsvm":
            s = -self.m.decision_function(Z)
        else:
            s = -self.m.score_samples(Z)
        s = np.asarray(s, dtype=float)
        return np.where(np.isfinite(s), s, np.nanmax(s[np.isfinite(s)]) if np.isfinite(s).any() else 0.0)


FORMAT_DET = "p62-detector-v1"


def state_detector(m: Detector, columns: list[str], **meta) -> dict:
    """Serializable detector state: library objects, arrays and lists only."""
    pre = getattr(m, "pre", None)
    return {"format": FORMAT_DET, "name": m.name, "params": dict(m.p), "seed": int(m.seed),
            "columns": list(columns),
            "preprocessing": None if pre is None else {"indic": pre.indic, "med": pre.med, "scale": pre.scale},
            "stump": {"med": m.med, "mad": m.mad} if m.p["algo"] == "stump" else None,
            "model": getattr(m, "m", None), **meta}


def load_detector(f: Path) -> tuple[Detector, dict]:
    """Detector ready to score, and its full state."""
    import joblib
    from frozen_state import english_state      # frozen models keep the names of the original code
    e = english_state(joblib.load(f))
    if e.get("format") != FORMAT_DET:
        raise ValueError(f"{f} : format {e.get('format')!r} unexpected")
    m = Detector.__new__(Detector)
    m.name, m.p, m.seed = e["name"], dict(e["params"]), e["seed"]
    if e["preprocessing"] is not None:
        m.pre = Preprocessing()
        m.pre.indic, m.pre.med, m.pre.scale = (e["preprocessing"][k] for k in ("indic", "med", "scale"))
    if e["stump"] is not None:
        m.med, m.mad = e["stump"]["med"], e["stump"]["mad"]
    if e["model"] is not None:
        m.m = e["model"]
    return m, e


def load_thresholds(f: Path, calibration: str = "batches") -> dict[float, tuple[float, float]]:
    """rate -> (v, q) for alert(score, v, q)."""
    from frozen_state import english_state, frozen_file
    d = english_state(english(json.loads(frozen_file(Path(f)).read_text(encoding="utf-8"))))
    return {float(x["rate"]): (float(x["threshold"]), float(x["q_equality"]))
            for x in d["thresholds"] if x["calibration"] == calibration}


def _sha256(f: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(f, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def save_detector(m: Detector, columns, dossier: Path, X_check: np.ndarray, thresholds_batches: list[dict],
                     expected: np.ndarray | None = None, **meta) -> dict:
    """Write detector and thresholds atomically, reload and check identical scores and thresholds."""
    import joblib
    dossier.mkdir(parents=True, exist_ok=True)
    base = f"{meta['detector']}_{meta['dataset']}_{meta['source']}_g{meta['seed']}"
    f, fs = dossier / f"{base}.joblib", dossier / f"thresholds-{base}.json"
    tmp = f.with_suffix(".tmp")
    joblib.dump(state_detector(m, columns, **meta), tmp, compress=3)
    tmp.replace(f)
    tmp = fs.with_suffix(".tmp")
    tmp.write_text(json.dumps({"format": FORMAT_DET, "model": f.name, **meta, "thresholds": thresholds_batches},
                              indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(fs)
    m2, _ = load_detector(f)
    expected = m.score(X_check) if expected is None else expected
    reread = m2.score(X_check)
    if not np.array_equal(expected, reread):
        raise RuntimeError(f"{f.name}: reloaded scores differ (max difference {np.abs(expected - reread).max():.3g})")
    s2 = load_thresholds(fs)
    if s2 != {float(x["rate"]): (float(x["threshold"]), float(x["q_equality"])) for x in thresholds_batches}:
        raise RuntimeError(f"{fs.name}: reread thresholds differ")
    return {"file": f.name, "thresholds": fs.name, "sha256": _sha256(f), "sha256_thresholds": _sha256(fs),
            "n_check": int(len(X_check)), "rechargement_identique": True}


def _equal(s: np.ndarray, v: float) -> np.ndarray:
    return np.abs(s - v) <= 1e-12 * max(1.0, abs(v))


def threshold(scores_calib: np.ndarray, rate: float) -> tuple[float, float, float]:
    """Threshold v and share q of tied scores put in alert, so that exactly `rate` of the calibration
    normal rows are alerts, even when many rows share the same score.
    """
    v = float(np.quantile(scores_calib, 1.0 - rate, method="higher"))
    eg = _equal(scores_calib, v)
    p_sup, p_eg = float(((scores_calib > v) & ~eg).mean()), float(eg.mean())
    q = float(np.clip((rate - p_sup) / p_eg, 0.0, 1.0)) if p_eg > 0 else 0.0
    return v, q, p_eg


def alert(s: np.ndarray, v: float, q: float) -> np.ndarray:
    """Alert weight per row: 1 above the threshold, q on a tie, 0 otherwise."""
    eg = _equal(s, v)
    return np.where(eg, q, (s > v).astype(float))


def fold_pool(b: D.Block) -> np.ndarray:
    """Fold of a pool row: hourly block number modulo K."""
    out = np.empty(len(b), dtype=int)
    for i, g in enumerate(b.group):
        q = str(g).rsplit("-", 1)[-1]
        out[i] = (int(q) if q.lstrip("-").isdigit() else zlib.crc32(str(g).encode())) % K
    return out


@dataclass
class Split:
    app: D.Block
    calib: dict
    targets: dict


def split(batches: dict, variant: str, source: str, fold, seed: int) -> Split:
    regs = SOURCES[source]
    all_ = fold == "all"
    batch_n = [batches[r].sub(batches[r].y == "normal") for r in regs]
    if variant == "A":
        app = []
        for r in regs:
            p = batches[POOL[r]]
            app.append(p if all_ else p.sub(fold_pool(p) != fold))
        app = D.Block.concat(app, f"pool-{source}")
        calib = D.Block.concat([b if all_ else b.sub(b.fold != fold) for b in batch_n], f"calib-{source}")
    elif variant == "B":
        n = D.Block.concat([b if all_ else b.sub(b.fold != fold) for b in batch_n], f"normal-{source}")
        groups = np.array(sorted(set(n.group)), dtype=object)
        rng = np.random.default_rng(seed)
        chosen = set(rng.choice(groups, max(1, int(round(PART_CALIB_B * len(groups)))), replace=False))
        in_calib = np.isin(n.group, list(chosen))
        app, calib = n.sub(~in_calib, f"normal-{source}"), n.sub(in_calib, f"calib-{source}")
    else:
        raise ValueError(variant)
    targets = {}
    if all_:
        targets["P3.5"] = (batches["P3.5"], "entier")
    else:
        for r in ("P", "R"):
            targets[r] = (batches[r].sub(batches[r].fold == fold), f"fold{fold}")
        for r in ("P", "R"):
            p = batches[POOL[r]]
            if variant == "A" and r in regs:
                targets[POOL[r]] = (p.sub(fold_pool(p) == fold), f"blocks{fold}")
            else:
                targets[POOL[r]] = (p, "entier")
    calibs = {"batches": calib}
    if variant == "A" and not all_:
        calibs["pool"] = D.Block.concat([targets[POOL[r]][0] for r in regs], f"calib-pool-{source}")
    return Split(app, calibs, targets)


def _auc(pos: np.ndarray, neg: np.ndarray) -> float:
    if len(pos) == 0 or len(neg) == 0:
        return np.nan
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score(np.r_[np.ones(len(pos)), np.zeros(len(neg))], np.r_[pos, neg]))


def measures(y, score, involved, mode, s_threshold: float, q: float = 0.0) -> dict:
    from sklearn.metrics import average_precision_score
    guard = np.ones(len(y), bool) if mode == "window" else (y == "normal") | (involved == "1")
    y, score = y[guard], score[guard]
    al = alert(score, s_threshold, q)
    n, b, c, dd = (y == c for c in D.CLASSES)
    pos = c | dd
    r = {"n": int(len(y))}
    for cl, m in zip(D.CLASSES, (n, b, c, dd)):
        r[f"n_{cl}"] = int(m.sum())
    r["auc_event"] = _auc(score[~n], score[n])
    r["auc_normal_cd"] = _auc(score[pos], score[n])
    r["auc_d_b"] = _auc(score[dd], score[b])
    r["pr_auc_alert"] = float(average_precision_score(pos, score)) if 0 < pos.sum() < len(y) else np.nan
    rate = lambda m: float(al[m].mean()) if m.any() else np.nan
    r["false_alarm_normal"], r["fa_legit"] = rate(n), rate(b)
    r["rappel_attack"], r["alert_disguised"] = rate(c), rate(dd)
    r["rate_disguised"] = 1 - r["alert_disguised"] if dd.any() else np.nan
    r["gap_d_b"] = r["alert_disguised"] - r["fa_legit"] if dd.any() and b.any() else np.nan
    tp, fp, fn = al[pos].sum(), al[~pos].sum(), (1 - al[pos]).sum()
    r["f1_alert"] = float(2 * tp / (2 * tp + fp + fn)) if tp + fp + fn else np.nan
    if pos.any() and (~pos).any():
        r["exactitude_equilibree"] = float((al[pos].mean() + (1 - al[~pos]).mean()) / 2)
    return r


COLS_KEY = ["variant", "detector", "dataset", "source", "fold", "target"]
COLS_METRICS = (COLS_KEY + ["part", "calibration", "mode", "rate", "threshold", "q_equality", "n"]
                  + [f"n_{c}" for c in D.CLASSES]
                  + ["auc_event", "auc_normal_cd", "auc_d_b", "pr_auc_alert", "false_alarm_normal",
                     "fa_legit", "rappel_attack", "alert_disguised", "rate_disguised", "gap_d_b",
                     "f1_alert", "exactitude_equilibree"])
COLS_POOLS = COLS_KEY + ["part", "calibration", "rate", "threshold", "q_equality", "n", "fa", "alert_duration_med_ms",
                         "all_duration_med_ms", "alert_part_short", "all_part_short"]
COLS_THRESHOLDS = COLS_KEY[:-1] + ["calibration", "rate", "threshold", "q_equality", "part_equality", "n_app",
                                "n_calib", "fa_calib", "fa_calib_strict", "duration_s"]


def write(f: Path, lines: list[dict], columns: list[str]) -> None:
    df = pd.DataFrame(lines)
    unknown = set(df.columns) - set(columns)
    if unknown:
        raise RuntimeError(f"columns outside the list for {f.name} : {sorted(unknown)}")
    df.reindex(columns=columns).to_csv(f, mode="a", header=not f.exists(), index=False)


_CACHE: dict = {}


def batches_of_dataset(src: D.Sources, dset: str) -> dict:
    if dset not in _CACHE:
        _CACHE.clear()
        _CACHE[dset] = src.batches(dset)
    return _CACHE[dset]


def _X(b: D.Block, det: str) -> np.ndarray:
    if DETECTORS[det]["algo"] == "stump":
        return np.asarray(b.brut["duration_ms"], dtype=float).reshape(-1, 1)
    return b.X.to_numpy(dtype=float)


def job(variant: str, det: str, dset: str, source: str, fold, src: D.Sources, o) -> dict:
    warnings.simplefilter("ignore")
    t0 = time.time()
    batches = batches_of_dataset(src, dset)
    seed = o.seed + (0 if fold == "all" else 1 + int(fold))
    dec = split(batches, variant, source, fold, seed)
    app = dec.app
    if o.cap_app and len(app) > o.cap_app:
        guard = np.zeros(len(app), bool)
        guard[np.random.default_rng(seed).choice(len(app), o.cap_app, replace=False)] = True
        app = app.sub(guard)
    m = Detector(det, seed).fit(_X(app, det))
    cle0 = dict(variant=variant, detector=det, dataset=dset, source=source, fold=str(fold))
    s_targets = {c: m.score(_X(b, det)) for c, (b, _) in dec.targets.items()}
    thresholds, threshold_rows = {}, []
    for cal, bc in dec.calib.items():
        s_cal = (np.concatenate([s_targets[POOL[r]] for r in SOURCES[source]]) if cal == "pool"
                 else m.score(_X(bc, det)))
        for t in o.rate:
            v, q, p_eg = threshold(s_cal, t)
            thresholds[(cal, t)] = (v, q)
            threshold_rows.append(dict(cle0, calibration=cal, rate=t, threshold=v, q_equality=q, part_equality=p_eg,
                                     n_app=len(app), n_calib=len(s_cal),
                                     fa_calib=float(alert(s_cal, v, q).mean()),
                                     fa_calib_strict=float((s_cal > v).mean())))
    lines, pools, scores = [], [], []
    for target, (b, portion) in dec.targets.items():
        s = s_targets[target]
        dkey = dict(cle0, target=target, part=portion)
        if target.startswith("pool"):
            d = np.asarray(b.brut["duration_ms"], dtype=float) if "duration_ms" in b.brut else None
            for (cal, t), (v, q) in thresholds.items():
                if cal == "pool" and target in [POOL[r] for r in SOURCES[source]]:
                    continue
                al = alert(s, v, q)
                r = dict(dkey, calibration=cal, rate=t, threshold=v, q_equality=q, n=len(s),
                         fa=float(al.mean()) if len(s) else np.nan)
                if d is not None and len(s):
                    r.update(all_duration_med_ms=float(np.nanmedian(d)), all_part_short=float((d < 1000).mean()))
                    if (al > 0).any():
                        r.update(alert_duration_med_ms=float(np.nanmedian(d[al > 0])),
                                 alert_part_short=float((d[al > 0] < 1000).mean()))
                pools.append(r)
            continue
        for mode in ("strict", "window"):
            for (cal, t), (v, q) in thresholds.items():
                lines.append(dict(dkey, calibration=cal, mode=mode, rate=t, threshold=v, q_equality=q,
                                   **measures(b.y, s, b.involved, mode, v, q)))
        if det in o.save and variant == "A":
            idx = (np.flatnonzero(batches[target].fold == fold) if target in ("P", "R") else np.arange(len(b)))
            scores.append(pd.DataFrame({**{k: dkey[k] for k in COLS_KEY}, "idx": idx, "y": b.y,
                                        "involved": b.involved, "execution": b.execution,
                                        "score": s}))
    for x in threshold_rows:
        x["duration_s"] = round(time.time() - t0, 1)
    freeze = None
    if getattr(o, "models_dir", None) and fold == "all" and variant == "A":
        b35 = dec.targets["P3.5"][0]
        columns = ["duration_ms"] if DETECTORS[det]["algo"] == "stump" else list(b35.X.columns)
        batches_s = [{k: x[k] for k in ("calibration", "rate", "threshold", "q_equality", "part_equality", "n_calib",
                                     "fa_calib")} for x in threshold_rows if x["calibration"] == "batches"]
        freeze = save_detector(m, columns, Path(o.models_dir), _X(b35, det), batches_s, expected=s_targets["P3.5"], variant=variant,
                               detector=det, dataset=dset, v3=bool(batches["P"].meta.get("v3")), source=source,
                               seed=seed, n_app=int(len(app)), n_app_before_cap=int(len(dec.app)),
                               cap_app=o.cap_app)
    return {"metrics": lines, "pools": pools, "thresholds": threshold_rows,
            "scores": pd.concat(scores, ignore_index=True) if scores else None,
            "summary": dict(cle0, n_app=len(app), n_app_before_cap=len(dec.app),
                           n_calib={k: len(v) for k, v in dec.calib.items()},
                           sizes={k: len(v) for k, v in batches.items()},
                           duration_s=round(time.time() - t0, 1), **({"freeze": freeze} if freeze else {}))}


def tasks(o) -> list[tuple]:
    out = []
    for v in o.variants:
        dets = o.detectors.get(v, BY_DEFAULT[v])
        for det in dets:
            for dset in o.datasets:
                if DETECTORS[det]["algo"] == "stump" and (D.LEVEL[dset] != "flows" or dset != o.datasets_flows[0]):
                    continue
                for s in o.sources:
                    for p in o.folds:
                        out.append((v, det, dset, s, p))
    return out


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--windows", type=Path, required=True)
    ap.add_argument("--quality", type=Path, help="default: <dataset>/quality")
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--variants", default="A,B")
    ap.add_argument("--detectors", default="",
                    help="e.g. A=if,ae;B=if (default: A=if,ocsvm,lof,ae,souche; B=if,ae)")
    ap.add_argument("--datasets", default=",".join(DATASETS))
    ap.add_argument("--sources", default="P,R,P+R")
    ap.add_argument("--folds", default="0,1,2,3,4,all")
    ap.add_argument("--rate", default=",".join(map(str, RATE)))
    ap.add_argument("--n-jobs", type=int, default=4)
    ap.add_argument("--n-jobs-windows", type=int, default=2,
                    help="parallel processes for windows (memory)")
    ap.add_argument("--cap-app", type=int, default=60_000,
                    help="at most N normal rows in training (random draw)")
    ap.add_argument("--save", default="if,ae", help="detectors whose scores are kept (variant A)")
    ap.add_argument("--seed", type=int, default=20261108)
    ap.add_argument("--models-dir", type=Path, default=None,
                    help="freeze (B11b): serialize the detectors of the “all” fold (variant A) and their “batches” thresholds")
    o = ap.parse_args(argv)
    o.variants = o.variants.split(",")
    o.detectors = {k: v.split(",") for k, v in (x.split("=") for x in o.detectors.split(";") if x)}
    o.datasets = o.datasets.split(",")
    o.datasets_flows = [j for j in o.datasets if D.LEVEL[j] == "flows"] or [""]
    o.sources = o.sources.split(",")
    o.folds = [p if p == "all" else int(p) for p in o.folds.split(",")]
    o.rate = [float(t) for t in o.rate.split(",")]
    o.save = set(o.save.split(",")) if o.save else set()
    for v in o.variants:
        if v not in BY_DEFAULT:
            ap.error(f"unknown variant: {v}")
        for d in o.detectors.get(v, []):
            if d not in DETECTORS:
                ap.error(f"unknown detector: {d} (known: {', '.join(DETECTORS)})")
    for j in o.datasets:
        if j not in D.DATASETS:
            ap.error(f"unknown set: {j}")
    o.output.mkdir(parents=True, exist_ok=True)
    src = D.Sources(o.dataset, o.windows, o.quality or o.dataset / "quality")

    import sklearn
    (o.output / "config.json").write_text(json.dumps({
        "variants": o.variants, "detectors": {v: o.detectors.get(v, BY_DEFAULT[v]) for v in o.variants},
        "params": DETECTORS, "datasets": o.datasets, "sources": o.sources, "folds": [str(p) for p in o.folds],
        "rate": o.rate, "part_calib_B": PART_CALIB_B, "cap_app": o.cap_app, "seed": o.seed,
        "models_dir": str(o.models_dir) if o.models_dir else None,
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                     "pandas": pd.__version__, "numpy": np.__version__}},
        indent=2, default=str), encoding="utf-8")

    from joblib import Parallel, delayed
    journal = (o.output / "journal.jsonl").open("a", encoding="utf-8")
    files = {"metrics": (o.output / "metrics.csv", COLS_METRICS),
                "pools": (o.output / "pools.csv", COLS_POOLS),
                "thresholds": (o.output / "thresholds.csv", COLS_THRESHOLDS)}
    sc_f = o.output / "scores.csv.gz"
    all_ = tasks(o)
    for dset in o.datasets:
        tj = [t for t in all_ if t[2] == dset]
        if not tj:
            continue
        n_jobs = o.n_jobs if D.LEVEL[dset] == "flows" else min(o.n_jobs, o.n_jobs_windows)
        t = time.time()
        res = Parallel(n_jobs=n_jobs, verbose=0)(delayed(job)(*x, src, o) for x in tj)
        for r in res:
            for dkey, (f, cols) in files.items():
                if r[dkey]:
                    write(f, r[dkey], cols)
            if r["scores"] is not None:
                header = not sc_f.exists()
                with gzip.open(sc_f, "at", newline="") as fh:
                    r["scores"].to_csv(fh, header=header, index=False, float_format="%.10g")
            journal.write(json.dumps(r["summary"], default=str) + "\n")
        journal.flush()
        print(f"[{dset}] {len(tj)} detectors trained in {time.time() - t:.0f} s; sizes: "
              + ", ".join(f"{k}={v}" for k, v in res[0]["summary"]["sizes"].items()), flush=True)
    journal.close()
    print(f"Finished: {o.output}")


if __name__ == "__main__":
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    main()
