#!/usr/bin/env python3
"""Which J6 features carry the D scenarios detected by the supervised model (two-stage LightGBM)."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ids_data as D
import supervised as V

DATASET = "J6"


def _contrib(learned: V.Learned, X: np.ndarray, classes_task: list[str]) -> dict[str, np.ndarray]:
    """Contributions per class (n x dataset features), or {} if degenerate."""
    if learned.name != "lgbm":
        return {}
    k = len(learned.columns)
    c = np.asarray(learned.model.predict(X[:, learned.columns], pred_contrib=True))
    out = {}
    if len(learned.classes) == 2:
        pos = learned.classes[1]
        neg = learned.classes[0]
        z = np.zeros((len(X), X.shape[1]))
        z[:, learned.columns] = c[:, :k]
        out[pos], out[neg] = z, -z
    else:
        for j, cl in enumerate(learned.classes):
            z = np.zeros((len(X), X.shape[1]))
            z[:, learned.columns] = c[:, j * (k + 1): j * (k + 1) + k]
            out[cl] = z
    return {cl: v for cl, v in out.items() if cl in classes_task}


def learn_p61(dset: str, source: str, fold, batches: dict, o) -> tuple[V.Schema, list[str], int]:
    """Two-stage LightGBM trained EXACTLY as in the supervised evaluation (same seed, folds and settings)."""
    cfg = V.EXPERIMENTS[dset]
    win = batches["P"].meta["level"] == "window"
    n_trees = min(o.n_trees, o.n_trees_windows) if win else o.n_trees
    app = D.Block.concat([batches[s] for s in V.SOURCES[source]], source)
    app = app.sub(app.fold != fold)
    if cfg.get("training", "strict") == "strict":
        app = app.sub(~(np.isin(app.y, D.CHANGES) & (app.involved != "1")))
    if win:
        app = V._cap(app, o.cap_windows, o.seed + int(fold))
    cols = list(app.X.columns) if not cfg.get("variables") else cfg["variables"]
    kw = dict(models=["lgbm"], sets=False, balancing=cfg.get("balancing", "weights"),
              seed=o.seed, n_trees=n_trees, n_trees_setting=o.n_trees_setting)
    s = V.Schema("etages", **kw).fit(app.X[cols].to_numpy(), app.y, app.group)
    return s, cols, len(app)


def job(source: str, fold, src: D.Sources, o) -> dict:
    warnings.simplefilter("ignore")
    t0 = time.time()
    batches = src.batches(DATASET)
    s, cols, n_app = learn_p61(DATASET, source, fold, batches, o)
    lines, preds = [], []
    for target in ("P", "R"):
        idx = np.flatnonzero(batches[target].fold == fold)
        b = batches[target].sub(batches[target].fold == fold)
        X = b.X[cols].to_numpy()
        p = s.probas(X)["lgbm"]
        pred = np.array(D.CLASSES)[p.argmax(1)]
        preds.append(pd.DataFrame({"target": target, "fold": str(fold), "idx": idx, "pred_p63": pred}))
        ac = (b.y != "normal") & (b.involved == "1")
        if not ac.any():
            continue
        Xa = X[ac]
        c1 = _contrib(s.t1.learned["lgbm"], Xa, ["event"]).get("event")
        c2 = _contrib(s.t2.learned["lgbm"], Xa, D.CHANGES)
        d_b = (c2["disguised_attack"] - c2["legit_change"]) if {"disguised_attack", "legit_change"} <= set(c2) else None
        n = int(ac.sum())
        for j, v in enumerate(cols):
            lines.append(pd.DataFrame({
                "source": source, "fold": str(fold), "target": target, "idx": idx[ac], "execution": b.execution[ac],
                "scenario": b.scenario[ac], "y": b.y[ac], "pred": pred[ac],
                "detecte": np.isin(pred[ac], list(D.ALERT)).astype(int), "variable": v,
                "value": Xa[:, j],
                "contrib_event": c1[:, j] if c1 is not None else np.full(n, np.nan),
                "contrib_d_minus_b": d_b[:, j] if d_b is not None else np.full(n, np.nan)}))
    return {"contrib": pd.concat(lines, ignore_index=True) if lines else None,
            "preds": pd.concat(preds, ignore_index=True),
            "summary": dict(source=source, fold=str(fold), n_app=n_app, duration_s=round(time.time() - t0, 1),
                           schema=s.summary())}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--windows", type=Path, required=True)
    ap.add_argument("--quality", type=Path, help="default: <dataset>/quality")
    ap.add_argument("--p61", type=Path, help="P6.1 predictions.csv.gz (agreement check)")
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--sources", default="P+R")
    ap.add_argument("--folds", default="0,1,2,3,4")
    ap.add_argument("--n-jobs", type=int, default=2, help="windows: at most 2 processes (memory)")
    ap.add_argument("--n-trees", type=int, default=300)
    ap.add_argument("--n-trees-windows", type=int, default=150)
    ap.add_argument("--n-trees-setting", type=int, default=100)
    ap.add_argument("--cap-windows", type=int, default=15000)
    ap.add_argument("--seed", type=int, default=20261107)
    o = ap.parse_args(argv)
    o.output.mkdir(parents=True, exist_ok=True)
    src = D.Sources(o.dataset, o.windows, o.quality or o.dataset / "quality")
    tasks = [(s, int(p)) for s in o.sources.split(",") for p in o.folds.split(",")]
    from joblib import Parallel, delayed
    t0 = time.time()
    res = Parallel(n_jobs=o.n_jobs)(delayed(job)(s, p, src, o) for s, p in tasks)
    c = [r["contrib"] for r in res if r["contrib"] is not None]
    if c:
        pd.concat(c, ignore_index=True).to_csv(o.output / "contributions.csv.gz", index=False, float_format="%.6g")
    acc = []
    if o.p61 and (o.p61 / "predictions.csv.gz").exists():
        ref = pd.read_csv(o.p61 / "predictions.csv.gz", dtype={"fold": str}, keep_default_na=False,
                          usecols=["experience", "schema", "model", "source", "fold", "target", "idx", "pred"])
        ref = ref[(ref.experience == DATASET) & (ref.schema == "etages") & (ref.model == "lgbm")]
        for r, (s, p) in zip(res, tasks):
            x = r["preds"].merge(ref[ref.source == s], on=["target", "fold", "idx"], how="left")
            for target, g in x.groupby("target"):
                acc.append(dict(source=s, fold=str(p), target=target, n=len(g), found=int(g.pred.notna().sum()),
                                accord=float((g.pred == g.pred_p63).mean())))
    pd.DataFrame(acc).to_csv(o.output / "accord.csv", index=False)
    (o.output / "config.json").write_text(json.dumps(
        {"dataset": DATASET, "tasks": [f"{s} fold {p}" for s, p in tasks], "args": {k: str(v) for k, v in vars(o).items()},
         "summaries": [r["summary"] for r in res], "duration_s": round(time.time() - t0, 1)}, indent=2, default=str),
        encoding="utf-8")
    if acc:
        a = pd.DataFrame(acc)
        print(f"agreement with P6.1: min {a.accord.min():.4f}, mean {a.accord.mean():.4f}")
    print(f"Finished in {time.time() - t0:.0f} s : {o.output}")


if __name__ == "__main__":
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    main()
