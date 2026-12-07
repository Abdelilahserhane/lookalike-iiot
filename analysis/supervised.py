#!/usr/bin/env python3
"""Supervised evaluation: cross-regime protocol (persistent P versus reconnection R) and feature
ablation. For each fold k, train on the other folds of the source (P, R or P+R) and test on fold k
of P and R, and on P3.5. Flat model (four classes) or two stages (normal versus event, then B, C, D).
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import platform
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ids_data as D

warnings.filterwarnings("ignore", category=UserWarning)

BASES = ["rf", "et", "xgb", "lgbm"]
EXPERIMENTS = {
    "J1":        dict(dataset="J1", models=BASES, sets=True, schemas=["etages", "plat"]),
    "J6":        dict(dataset="J6", models=BASES, sets=True, schemas=["etages", "plat"]),
    "J0":        dict(dataset="J0", models=["lgbm"], schemas=["etages"]),
    "J2":        dict(dataset="J2", models=["lgbm"], schemas=["etages"]),
    "J3":        dict(dataset="J3", models=["lgbm"], schemas=["etages"]),
    "J4":        dict(dataset="J4", models=["lgbm"], schemas=["etages"]),
    "J4+":       dict(dataset="J4+", models=["lgbm"], schemas=["etages"]),
    "J5":        dict(dataset="J5", models=["lgbm"], schemas=["etages"]),
    "J6L2":      dict(dataset="J6L2", models=["lgbm"], schemas=["etages"]),
    "J1-window": dict(dataset="J1", models=["lgbm"], schemas=["etages"], training="window"),
    "J6-window": dict(dataset="J6", models=["lgbm"], schemas=["etages"], training="window"),
    "J1-smote":  dict(dataset="J1", models=["lgbm"], schemas=["etages"], balancing="smote"),
    "J6-smote":  dict(dataset="J6", models=["lgbm"], schemas=["etages"], balancing="smote"),
    "stump-duration":   dict(dataset="J1", variables=["bidirectional_duration_ms"], models=["stump"],
                           schemas=["plat"]),
    "stump-packets": dict(dataset="J1", variables=["bidirectional_packets"], models=["stump"],
                           schemas=["plat"]),
}
SOURCES = {"P": ["P"], "R": ["R"], "P+R": ["P", "R"]}

GRIDS = {
    "rf":   [dict(max_depth=d, min_samples_leaf=m) for d in (None, 25) for m in (2, 10)],
    "et":   [dict(max_depth=d, min_samples_leaf=m) for d in (None, 25) for m in (2, 10)],
    "xgb":  [dict(max_depth=d, subsample=s) for d in (4, 8) for s in (0.8, 1.0)],
    "lgbm": [dict(num_leaves=n, min_child_samples=m) for n in (31, 127) for m in (20, 100)],
    "stump": [dict()],
}
K_SELECTION = 20


def estimator(name: str, params: dict, n_classes: int, seed: int, n_trees: int):
    if name == "rf":
        from sklearn.ensemble import RandomForestClassifier
        return RandomForestClassifier(n_estimators=n_trees, n_jobs=1, random_state=seed, **params)
    if name == "et":
        from sklearn.ensemble import ExtraTreesClassifier
        return ExtraTreesClassifier(n_estimators=n_trees, n_jobs=1, random_state=seed, **params)
    if name == "xgb":
        from xgboost import XGBClassifier
        return XGBClassifier(n_estimators=n_trees, learning_rate=0.1, tree_method="hist", n_jobs=1,
                             random_state=seed, verbosity=0,
                             objective="binary:logistic" if n_classes == 2 else "multi:softprob",
                             **params)
    if name == "lgbm":
        from lightgbm import LGBMClassifier
        return LGBMClassifier(n_estimators=n_trees, learning_rate=0.05, n_jobs=1, random_state=seed,
                              verbose=-1, **params)
    if name == "stump":
        from sklearn.tree import DecisionTreeClassifier
        return DecisionTreeClassifier(max_depth=1, random_state=seed)
    raise ValueError(name)


def weights_balanced(y: np.ndarray) -> np.ndarray:
    cl, n = np.unique(y, return_counts=True)
    w = {c: len(y) / (len(cl) * k) for c, k in zip(cl, n)}
    return np.array([w[c] for c in y], dtype="float64")


def select(X: np.ndarray, y: np.ndarray, k: int, seed: int) -> np.ndarray:
    """Indices of the k most important features (weighted forest) learned on these rows."""
    if X.shape[1] <= k:
        return np.arange(X.shape[1])
    from sklearn.ensemble import RandomForestClassifier
    rf = RandomForestClassifier(n_estimators=100, n_jobs=1, random_state=seed, min_samples_leaf=2)
    rf.fit(X, y, sample_weight=weights_balanced(y))
    return np.sort(np.argsort(-rf.feature_importances_, kind="stable")[:k])


def rebalance(X: np.ndarray, y: np.ndarray, binary: bool, seed: int):
    from imblearn.over_sampling import SMOTE, BorderlineSMOTE
    n_min = min(np.unique(y, return_counts=True)[1])
    if n_min < 3:
        return X, y
    if binary:
        s = BorderlineSMOTE(kind="borderline-1", k_neighbors=min(7, n_min - 1), m_neighbors=5,
                            random_state=seed)
    else:
        s = SMOTE(k_neighbors=min(5, n_min - 1), random_state=seed)
    return s.fit_resample(X, y)


class Learned:
    """A trained base model (feature selection + estimator) on locally encoded classes."""

    def __init__(self, name, params, columns, classes, model):
        self.name, self.params, self.columns, self.classes, self.model = name, params, columns, classes, model

    def proba(self, X: np.ndarray, classes_task: list[str]) -> np.ndarray:
        p = np.zeros((len(X), len(classes_task)))
        q = self.model.predict_proba(X[:, self.columns])
        for j, c in enumerate(self.classes):
            p[:, classes_task.index(c)] = q[:, j]
        return p


def learn(name, params, X, y, cols, balancing, binary, seed, n_trees) -> Learned:
    Xs = X[:, cols]
    classes = sorted(set(y))
    if len(classes) == 1:
        from sklearn.dummy import DummyClassifier
        m = DummyClassifier(strategy="most_frequent").fit(Xs, y)
        return Learned("constant", {}, cols, list(m.classes_), m)
    yi = np.searchsorted(classes, y)
    if balancing == "smote":
        Xs, yi = rebalance(Xs, yi, binary, seed)
        w = None
    else:
        w = weights_balanced(yi)
    m = estimator(name, params, len(classes), seed, n_trees)
    m.fit(Xs, yi, sample_weight=w)
    return Learned(name, params, cols, classes, m)


def f1_macro(y, pred, classes) -> float:
    from sklearn.metrics import f1_score
    return float(f1_score(y, pred, labels=classes, average="macro", zero_division=0))


class Task:
    """One classification task (flat, stage 1 or stage 2): internal tuning and stacking."""

    def __init__(self, classes, models, sets, balancing, seed, n_trees, n_trees_setting,
                 n_folds_internal=3):
        self.classes, self.models, self.sets = classes, models, sets
        self.balancing, self.seed, self.n_trees = balancing, seed, n_trees
        self.n_trees_setting = n_trees_setting
        self.n_int = n_folds_internal
        self.learned: dict[str, Learned] = {}
        self.meta = None
        self.choice: dict[str, dict] = {}
        self.selection: list[int] = []

    def fit(self, X: np.ndarray, y: np.ndarray, groups: np.ndarray) -> "Task":
        from sklearn.model_selection import StratifiedGroupKFold
        binary = len(self.classes) == 2
        C = len(self.classes)
        n_g = len(set(groups))
        setting = any(len(GRIDS[m]) > 1 for m in self.models) or self.sets
        oof = {m: np.zeros((len(y), C)) for m in self.models}
        if setting and n_g >= self.n_int and min(np.unique(y, return_counts=True)[1]) >= self.n_int:
            cv = StratifiedGroupKFold(n_splits=self.n_int, shuffle=True, random_state=self.seed)
            folds = list(cv.split(X, y, groups))
            sel_int = [select(X[a], y[a], K_SELECTION, self.seed) for a, _ in folds]
            for m in self.models:
                best, oof_m = (-1.0, None), None
                for cfg in GRIDS[m]:
                    p = np.zeros((len(y), C))
                    for (a, b), cols in zip(folds, sel_int):
                        mod = learn(m, cfg, X[a], y[a], cols, self.balancing, binary,
                                        self.seed, self.n_trees_setting)
                        p[b] = mod.proba(X[b], self.classes)
                    s = f1_macro(y, np.array(self.classes)[p.argmax(1)], self.classes)
                    if s > best[0]:
                        best, oof_m = (s, cfg), p
                self.choice[m] = {"params": best[1], "f1_internal": round(best[0], 5)}
                oof[m] = oof_m
        else:
            for m in self.models:
                self.choice[m] = {"params": GRIDS[m][0], "f1_internal": None}
            self.sets = False
        self.selection = list(select(X, y, K_SELECTION, self.seed))
        for m in self.models:
            self.learned[m] = learn(m, self.choice[m]["params"], X, y, np.array(self.selection),
                                       self.balancing, binary, self.seed, self.n_trees)
        if self.sets and len(self.models) > 1:
            from sklearn.linear_model import LogisticRegression
            Z = np.hstack([oof[m] for m in self.models])
            self.meta = LogisticRegression(max_iter=2000, class_weight="balanced").fit(Z, y)
        return self

    def probas(self, X: np.ndarray) -> dict[str, np.ndarray]:
        out = {m: a.proba(X, self.classes) for m, a in self.learned.items()}
        if self.sets and len(self.models) > 1:
            out["vote"] = np.mean([out[m] for m in self.models], axis=0)
            z = np.hstack([out[m] for m in self.models])
            q, p = self.meta.predict_proba(z), np.zeros((len(X), len(self.classes)))
            for j, c in enumerate(self.meta.classes_):
                p[:, self.classes.index(c)] = q[:, j]
            out["stacking"] = p
        return out


class Schema:
    """`flat` (four classes) or `stages` (normal / event, then B / C / D)."""

    def __init__(self, name, **kw):
        self.name, self.kw = name, kw

    def fit(self, X, y, groups):
        if self.name == "plat":
            self.t = Task(D.CLASSES, **self.kw).fit(X, y, groups)
        else:
            y1 = np.where(y == "normal", "normal", "event")
            self.t1 = Task(["normal", "event"], **self.kw).fit(X, y1, groups)
            e = y != "normal"
            self.t2 = Task(D.CHANGES, **self.kw).fit(X[e], y[e], groups[e])
        return self

    def probas(self, X) -> dict[str, np.ndarray]:
        if self.name == "plat":
            return self.t.probas(X)
        p1, p2 = self.t1.probas(X), self.t2.probas(X)
        out = {}
        for m in p1:
            if m in p2:
                out[m] = np.hstack([p1[m][:, :1], p1[m][:, 1:2] * p2[m]])
        return out

    def summary(self) -> dict:
        ts = {"plat": self.t} if self.name == "plat" else {"etage1": self.t1, "etage2": self.t2}
        return {k: {"choice": t.choice, "selection": t.selection} for k, t in ts.items()}


FORMAT_LGBM = "p61-lgbm-etages-v1"


def state_lgbm(s: Schema, columns: list[str], **meta) -> dict:
    """Serializable state of a two-stage LightGBM: library objects and lists only."""
    if s.name != "etages":
        raise ValueError("only the “etages” (two-stage) scheme is serialized")

    def stage(t: Task) -> dict:
        a = t.learned["lgbm"]
        return {"name": a.name, "params": a.params, "columns": [int(c) for c in a.columns],
                "classes": [str(c) for c in a.classes], "classes_task": list(t.classes),
                "selection": [int(c) for c in t.selection], "model": a.model}
    return {"format": FORMAT_LGBM, "columns": list(columns), "classes": list(D.CLASSES),
            "alert": sorted(D.ALERT), "etage1": stage(s.t1), "etage2": stage(s.t2), **meta}


def probas_lgbm(state: dict, X) -> np.ndarray:
    """Probabilities of the four classes (order of ids_data.CLASSES)."""
    if hasattr(X, "columns"):
        X = X[state["columns"]].to_numpy()
    p = [Learned(e["name"], e["params"], np.array(e["columns"]), e["classes"], e["model"])
         .proba(X, e["classes_task"]) for e in (state["etage1"], state["etage2"])]
    return np.hstack([p[0][:, :1], p[0][:, 1:2] * p[1]])


def predict_lgbm(state: dict, X) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """(predicted class, alert score p(C) + p(D), alert = predicted class in ALERT)."""
    p = probas_lgbm(state, X)
    pred = np.array(state["classes"])[p.argmax(1)]
    return pred, p[:, 2] + p[:, 3], np.isin(pred, state["alert"])


def load_lgbm(f: Path) -> dict:
    import joblib
    from frozen_state import english_state      # frozen models keep the names of the original code
    e = english_state(joblib.load(f))
    if e.get("format") != FORMAT_LGBM:
        raise ValueError(f"{f} : format {e.get('format')!r} unexpected")
    return e


def sha256(f: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(f, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def save_lgbm(s: Schema, columns, dossier: Path, X_check: np.ndarray, **meta) -> dict:
    """Write the model atomically, reload it and check identical probabilities on the control rows."""
    import joblib
    dossier.mkdir(parents=True, exist_ok=True)
    f = dossier / f"lgbm_{meta['experience']}_{meta['source']}_g{meta['seed']}.joblib"
    tmp = f.with_suffix(".tmp")
    joblib.dump(state_lgbm(s, columns, **meta), tmp, compress=3)
    tmp.replace(f)
    expected = s.probas(X_check)["lgbm"]
    reread = probas_lgbm(load_lgbm(f), X_check)
    if not np.array_equal(expected, reread):
        raise RuntimeError(f"{f.name}: reloaded probabilities differ "
                           f"(max difference {np.abs(expected - reread).max():.3g})")
    return {"file": f.name, "sha256": sha256(f), "n_check": int(len(X_check)),
            "rechargement_identique": True}


def measures(y, pred, score, involved, execution, mode) -> dict:
    from sklearn.metrics import average_precision_score, balanced_accuracy_score
    guard = np.ones(len(y), bool) if mode == "window" else (y == "normal") | (involved == "1")
    y, pred, score, execution = y[guard], pred[guard], score[guard], execution[guard]
    a_y, a_p = np.isin(y, list(D.ALERT)), np.isin(pred, list(D.ALERT))
    r = {"n": int(len(y)), "f1_macro": f1_macro(y, pred, D.CLASSES),
         "exactitude_equilibree": float(balanced_accuracy_score(y, pred)) if len(set(y)) > 1 else np.nan}
    tp, fp, fn = (a_y & a_p).sum(), (~a_y & a_p).sum(), (a_y & ~a_p).sum()
    r["f1_alert"] = float(2 * tp / (2 * tp + fp + fn)) if tp + fp + fn else np.nan
    r["pr_auc_alert"] = float(average_precision_score(a_y, score)) if 0 < a_y.sum() < len(y) else np.nan
    for c in D.CLASSES:
        m = y == c
        r[f"n_{c}"] = int(m.sum())
        r[f"rappel_{c}"] = float((pred[m] == c).mean()) if m.any() else np.nan
    n, b, dd = y == "normal", y == "legit_change", y == "disguised_attack"
    r["false_alarm_normal"] = float(a_p[n].mean()) if n.any() else np.nan
    r["non_normal_sur_normal"] = float((pred[n] != "normal").mean()) if n.any() else np.nan
    r["fa_legit"] = float(a_p[b].mean()) if b.any() else np.nan
    r["rate_disguised"] = float((~a_p[dd]).mean()) if dd.any() else np.nan
    e = (execution != "") & (y != "normal")
    if e.any():
        df = pd.DataFrame({"e": execution[e], "y": y[e], "p": pred[e]})
        v = df.groupby("e").agg(y=("y", lambda s: s.mode().iloc[0]), p=("p", lambda s: s.mode().iloc[0]))
        r["vote_exec_exactitude"] = float((v["y"] == v["p"]).mean())
        r["vote_exec_n"] = int(len(v))
    return r


COLS_KEY = ["experience", "dataset", "schema", "model", "source", "fold", "target"]
COLS_METRICS = (COLS_KEY + ["mode", "n", "f1_macro", "exactitude_equilibree", "f1_alert",
                              "pr_auc_alert"]
                  + [f"{a}_{c}" for c in D.CLASSES for a in ("n", "rappel")]
                  + ["false_alarm_normal", "non_normal_sur_normal", "fa_legit", "rate_disguised",
                     "vote_exec_exactitude", "vote_exec_n"])
COLS_POOLS = COLS_KEY + ["n", "fa", "non_normal", "det_duration_med_ms", "all_duration_med_ms",
                         "det_part_short", "all_part_short", "det_packets_med"]


def write(f: Path, lines: list[dict], columns: list[str]) -> None:
    df = pd.DataFrame(lines)
    unknown = set(df.columns) - set(columns)
    if unknown:
        raise RuntimeError(f"columns outside the list for {f.name} : {sorted(unknown)}")
    df.reindex(columns=columns).to_csv(f, mode="a", header=not f.exists(), index=False)


def _cap(b: D.Block, cap: int | None, seed: int) -> D.Block:
    if not cap:
        return b
    rng = np.random.default_rng(seed)
    guard = np.zeros(len(b), bool)
    for c in np.unique(b.y):
        idx = np.flatnonzero(b.y == c)
        guard[idx if len(idx) <= cap else rng.choice(idx, cap, replace=False)] = True
    return b.sub(guard)


_CACHE: dict = {}


def batches_of_dataset(src: D.Sources, dset: str) -> dict[str, D.Block]:
    """Data of a feature set, loaded once per worker process; tasks receive paths only."""
    if dset not in _CACHE:
        _CACHE.clear()
        _CACHE[dset] = src.batches(dset)
    return _CACHE[dset]


def job(exp: str, cfg: dict, source: str, fold, src: D.Sources, o) -> dict:
    warnings.simplefilter("ignore")
    t0 = time.time()
    batches = batches_of_dataset(src, cfg["dataset"])
    n_trees = o.n_trees if batches["P"].meta["level"] == "flows" else min(o.n_trees, o.n_trees_windows)
    seed = o.seed
    variables = cfg.get("variables")
    app = D.Block.concat([batches[s] for s in SOURCES[source]], source)
    app = app.sub(app.fold != fold) if fold != "all" else app
    if cfg.get("training", "strict") == "strict":
        app = app.sub(~(np.isin(app.y, D.CHANGES) & (app.involved != "1")))
    if batches["P"].meta["level"] == "window":
        app = _cap(app, o.cap_windows, seed + (0 if fold == "all" else int(fold)))
    cols = list(app.X.columns) if not variables else variables
    X = app.X[cols].to_numpy()
    kw = dict(models=cfg["models"], sets=cfg.get("sets", False),
              balancing=cfg.get("balancing", "weights"), seed=seed, n_trees=n_trees,
              n_trees_setting=o.n_trees_setting)
    lines, pools, preds, summaries, freeze = [], [], [], {}, None
    targets = (["P", "R"] if fold != "all" else ["P3.5"])
    for sch in cfg["schemas"]:
        s = Schema(sch, **kw).fit(X, app.y, app.group)
        summaries[sch] = s.summary()
        if getattr(o, "models_dir", None) and fold == "all" and sch == "etages" and "lgbm" in cfg["models"]:
            freeze = save_lgbm(s, cols, Path(o.models_dir), batches["P3.5"].X[cols].to_numpy(),
                              experience=exp, dset=cfg["dataset"], v3=bool(batches["P"].meta.get("v3")),
                              source=source, seed=seed, training=cfg.get("training", "strict"),
                              n_app=int(len(app)), summary=s.summary())
        for target in targets + ["pool-P", "pool-R"]:
            b = batches[target]
            if target in ("P", "R"):
                b = b.sub(b.fold == fold)
            P = s.probas(b.X[cols].to_numpy())
            for m, p in P.items():
                pred = np.array(D.CLASSES)[p.argmax(1)]
                score = p[:, 2] + p[:, 3]
                dkey = dict(experience=exp, dataset=cfg["dataset"], schema=sch, model=m, source=source,
                           fold=str(fold), target=target)
                if target.startswith("pool"):
                    al = np.isin(pred, list(D.ALERT))
                    r = dict(dkey, n=len(pred), fa=float(al.mean()),
                             non_normal=float((pred != "normal").mean()))
                    det = pred != "normal"
                    if "duration_ms" in b.brut and det.any():
                        d = b.brut["duration_ms"]
                        r.update(det_duration_med_ms=float(np.nanmedian(d[det])),
                                 all_duration_med_ms=float(np.nanmedian(d)),
                                 det_part_short=float((d[det] < 1000).mean()),
                                 all_part_short=float((d < 1000).mean()),
                                 det_packets_med=float(np.nanmedian(b.brut["packets"][det])))
                    pools.append(r)
                    continue
                for mode in ("window", "strict"):
                    lines.append(dict(dkey, mode=mode, **measures(b.y, pred, score, b.involved,
                                                                   b.execution, mode)))
                if m in o.save:
                    preds.append(pd.DataFrame({**dkey, "idx": np.flatnonzero(batches[target].fold == fold)
                                               if target in ("P", "R") else np.arange(len(b)),
                                               "y": b.y, "pred": pred, "score_alert": score.round(5),
                                               "involved": b.involved, "execution": b.execution}))
    return {"metrics": lines, "pools": pools,
            "predictions": pd.concat(preds, ignore_index=True) if preds else None,
            "summary": dict(experience=exp, source=source, fold=str(fold), n_app=len(app),
                           sizes={k: len(v) for k, v in batches.items()},
                           duration_s=round(time.time() - t0, 1), schemas=summaries, columns=cols,
                           **({"freeze": freeze} if freeze else {}))}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--windows", type=Path, required=True)
    ap.add_argument("--quality", type=Path, help="default: <dataset>/quality")
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--experiments", default="all", help="comma-separated list")
    ap.add_argument("--sources", default="P,R,P+R")
    ap.add_argument("--folds", default="0,1,2,3,4,all")
    ap.add_argument("--n-jobs", type=int, default=4)
    ap.add_argument("--n-trees", type=int, default=300, help="trees of the final models")
    ap.add_argument("--n-trees-windows", type=int, default=150,
                    help="trees of the final models for windows (memory)")
    ap.add_argument("--n-jobs-windows", type=int, default=2,
                    help="parallel processes for windows (each loads about 1.5 GB)")
    ap.add_argument("--n-trees-setting", type=int, default=100,
                    help="trees during internal validation (hyperparameter choice, OOF)")
    ap.add_argument("--cap-windows", type=int, default=15000,
                    help="windows: at most N rows per class IN TRAINING (full test)")
    ap.add_argument("--save", default="lgbm,empilement", help="models whose predictions are kept")
    ap.add_argument("--seed", type=int, default=20261107)
    ap.add_argument("--models-dir", type=Path, default=None,
                    help="freeze (B11b): serialize the “etages” LightGBM models of the “all” fold into this folder")
    o = ap.parse_args()
    o.save = set(o.save.split(","))
    exps = list(EXPERIMENTS) if o.experiments == "all" else o.experiments.split(",")
    unknown = [e for e in exps if e not in EXPERIMENTS]
    if unknown:
        ap.error(f"unknown experiments: {unknown} (known: {', '.join(EXPERIMENTS)})")
    sources = o.sources.split(",")
    folds = [p if p == "all" else int(p) for p in o.folds.split(",")]
    o.output.mkdir(parents=True, exist_ok=True)
    src = D.Sources(o.dataset, o.windows, o.quality or o.dataset / "quality")

    import sklearn, lightgbm, xgboost, imblearn
    (o.output / "config.json").write_text(json.dumps({
        "experiments": {e: EXPERIMENTS[e] for e in exps}, "sources": sources, "folds": [str(p) for p in folds],
        "grids": GRIDS, "k_selection": K_SELECTION, "n_trees": o.n_trees,
        "n_trees_setting": o.n_trees_setting, "n_trees_windows": o.n_trees_windows,
        "n_jobs": o.n_jobs, "n_jobs_windows": o.n_jobs_windows,
        "cap_windows": o.cap_windows, "seed": o.seed,
        "models_dir": str(o.models_dir) if o.models_dir else None,
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                     "lightgbm": lightgbm.__version__, "xgboost": xgboost.__version__,
                     "imblearn": imblearn.__version__, "pandas": pd.__version__}},
        indent=2, default=str), encoding="utf-8")

    from joblib import Parallel, delayed
    journal = (o.output / "journal.jsonl").open("a", encoding="utf-8")
    met_f, pool_f = o.output / "metrics.csv", o.output / "pools.csv"
    pred_f = o.output / "predictions.csv.gz"
    for exp in exps:
        cfg = EXPERIMENTS[exp]
        tasks = [(s, p) for s in sources for p in folds]
        n_jobs = o.n_jobs if D.LEVEL[cfg["dataset"]] == "flows" else min(o.n_jobs, o.n_jobs_windows)
        t = time.time()
        res = Parallel(n_jobs=n_jobs, verbose=0)(delayed(job)(exp, cfg, s, p, src, o) for s, p in tasks)
        print(f"[{exp}] {cfg['dataset']} : " + ", ".join(f"{k}={v}" for k, v in res[0]["summary"]["sizes"].items()),
              flush=True)
        for r in res:
            for f, dkey, cols in ((met_f, "metrics", COLS_METRICS), (pool_f, "pools", COLS_POOLS)):
                if r[dkey]:
                    write(f, r[dkey], cols)
            if r["predictions"] is not None:
                header = not pred_f.exists()
                with gzip.open(pred_f, "at", newline="") as fh:
                    r["predictions"].to_csv(fh, header=header, index=False)
            journal.write(json.dumps(r["summary"], default=str) + "\n")
        journal.flush()
        print(f"[{exp}] {len(tasks)} trainings in {time.time() - t:.0f} s", flush=True)
    journal.close()
    print(f"Finished: {o.output}")


if __name__ == "__main__":
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    main()
