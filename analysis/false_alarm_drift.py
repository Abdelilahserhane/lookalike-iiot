#!/usr/bin/env python3
"""EXPLORATORY analysis of the false alarms of normal traffic on the cv3 batch (no effect on the
confirmatory verdicts). No threshold, no model and no retraining.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
FREEZE_CODE = Path(os.environ.get("RC1_FREEZE_CODE", str(HERE)))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(FREEZE_CODE))

SEED = 20261204
DETECTORS = {"J1": ["ae"], "J6": ["ae", "ocsvm", "if", "lof"]}
COMPARISONS = [("cv3-P", "dev-batches-P"), ("cv3-R", "dev-batches-R"), ("cv3-P", "dev-pools-P"),
                ("cv3-R", "dev-pools-R"), ("dev-batches-R", "dev-batches-P"), ("cv3-R", "cv3-P")]
H_MS = 3_600_000


def info(*a) -> None:
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def load_dev(o, dset: str) -> dict:
    """Development normal: P and R batches (calibration) and measurement pools."""
    import ids_data as D
    src = D.Sources(dataset=o.dataset_dev, windows=o.dataset_dev / "windows", quality=o.dataset_dev / "folds")
    if not src.v3:
        raise SystemExit("STOP: v3 development batches expected (dataset-v3-pub)")
    d, f = Path(src.dataset), Path(src.windows)
    if dset == "J1":
        b = {"P": D.load_flows(d / "flows-P4.csv", "P", "P", "J1", src._find("folds-P4.csv")),
             "R": D.load_flows(d / "flows-P6.0.csv", "R", "R", "J1", src._find("folds-P6.0-paired.csv")),
             "pool-P": D.load_flows(d / "flows-pool-P4.1.csv", "pool-P", "P", "J1"),
             "pool-R": D.load_flows(d / "flows-pool-P6.0.csv", "pool-R", "R", "J1")}
    else:
        b = {"P": D.load_windows(f / "windows-P4.csv.gz", "P", "P", "J6", src._find("folds-P4.csv")),
             "R": D.load_windows(f / "windows-P6.0.csv.gz", "R", "R", "J6", src._find("folds-P6.0-paired.csv")),
             "pool-P": D.load_windows(f / "windows-pool-P4.1.csv.gz", "pool-P", "P", "J6"),
             "pool-R": D.load_windows(f / "windows-pool-P6.0.csv.gz", "pool-R", "R", "J6")}
    for name in ("pool-P", "pool-R"):
        b[name] = src._pool(b[name], name)
    out = {}
    for name, dkey in (("dev-batches-P", "P"), ("dev-batches-R", "R"), ("dev-pools-P", "pool-P"), ("dev-pools-R", "pool-R")):
        x = b[dkey]
        m = x.y == "normal"
        out[name] = (x.X[m].reset_index(drop=True), {k: v[m] for k, v in x.brut.items()})
    return out


def load_cv3(o, dset: str) -> dict:
    import confirmatory_eval as RC
    fl, fe = RC.load_batch(o)
    L = fl if dset == "J1" else fe
    out = {}
    for reg in ("P", "R"):
        m = (L.y == "normal") & (L.regime == reg)
        out[f"cv3-{reg}"] = (L.X[m].reset_index(drop=True), {"t_start_ms": L.t0[m]})
    return out


def sample(groups: dict, n: int) -> dict:
    import numpy as np
    rng = np.random.default_rng(SEED)
    out = {}
    for name in sorted(groups):
        X, brut = groups[name]
        idx = np.sort(rng.choice(len(X), min(n, len(X)), replace=False)) if len(X) else np.zeros(0, int)
        out[name] = (X.to_numpy(dtype="float64")[idx], len(X), brut)
    return out


def profiles(E: dict, columns: list[str], dset: str):
    import numpy as np
    from scipy.stats import ks_2samp
    import ids_data as D
    rows = []
    for name, (X, n, _) in E.items():
        for j, c in enumerate(columns):
            v = X[:, j]
            missing = v == D.MISSING
            w = v[~missing]
            q = np.percentile(w, [1, 25, 50, 75, 99]) if len(w) else [math.nan] * 5
            rows.append(dict(dataset=dset, group=name, variable=c, rows=n, sample=len(v), part_missing=float(missing.mean()) if len(v) else math.nan,
                             q01=q[0], q1=q[1], median=q[2], q3=q[3], q99=q[4]))
    ks = []
    for a, b in COMPARISONS:
        if a not in E or b not in E:
            continue
        for j, c in enumerate(columns):
            s = ks_2samp(E[a][0][:, j], E[b][0][:, j]) if len(E[a][0]) and len(E[b][0]) else None
            ks.append(dict(dataset=dset, group=a, reference=b, variable=c, ks=float(s.statistic) if s else math.nan,
                           median=float(np.median(E[a][0][:, j])), median_reference=float(np.median(E[b][0][:, j]))))
    return rows, ks


def names_z(pre, columns: list[str]) -> list[str]:
    return list(columns) + [f"manquant:{columns[i]}" for i in pre.indic]


def z_and_ae(E: dict, m, e: dict, thresholds: dict, columns: list[str], dset: str, det: str):
    """Deviation under the frozen preprocessing and (autoencoder) share of the error per feature."""
    import numpy as np
    import anomaly_detectors as P62
    nz = names_z(m.pre, columns)
    v, q = thresholds[0.01]
    rz, rae, rate = [], [], []
    for name, (X, _, _) in E.items():
        if not len(X):
            continue
        Z = m.pre.transform(X)
        s = m.score(X)
        al = P62.alert(s, v, q)
        rate.append(dict(dataset=dset, model=det, group=name, en_alert=float(al.mean()), score_median=float(np.median(s))))
        if not det.startswith("ae_"):
            continue
        for j, c in enumerate(nz):
            a = np.abs(Z[:, j])
            rz.append(dict(dataset=dset, group=name, variable=c, z_moyen=float(a.mean()), part_z_sup3=float((a > 3).mean()),
                           part_bounded=float((a >= 49.999).mean())))
        err = (m.m.predict(Z) - Z) ** 2
        if not np.allclose(err.mean(1), s, rtol=1e-5, atol=1e-8):
            raise SystemExit("STOP: the error decomposition does not give back the autoencoder score")
        tot, tot_al = err.sum(), err[al > 0.5].sum()
        for j, c in enumerate(nz):
            rae.append(dict(dataset=dset, group=name, variable=c, error_moyenne=float(err[:, j].mean()),
                            part_error=float(err[:, j].sum() / tot) if tot > 0 else math.nan,
                            part_error_alerts=float(err[al > 0.5, j].sum() / tot_al) if tot_al > 0 else math.nan))
    return rz, rae, rate


def shap_lgbm(E: dict, state: dict, dset: str):
    """Exact SHAP (pred_contrib) of stage 1 towards "event", all rows and alerted rows."""
    import numpy as np
    import supervised as P61
    e1 = state["etage1"]
    if e1["name"] != "lgbm":
        raise SystemExit("STOP: stage 1 is not a LightGBM model")
    cols = [state["columns"][i] for i in e1["columns"]]
    sign = -1.0 if e1["classes"].index("normal") == 1 else 1.0
    rows, rate = [], []
    for name, (X, _, _) in E.items():
        if not len(X):
            continue
        pred, _, al = P61.predict_lgbm(state, X)
        ev = pred != "normal"
        rate.append(dict(dataset=dset, model=f"lgbm_{dset}", group=name, en_alert=float(al.mean()), score_median=float(ev.mean())))
        C = sign * e1["model"].predict(X[:, e1["columns"]], pred_contrib=True)
        brut = e1["model"].predict(X[:, e1["columns"]], raw_score=True)
        if not np.allclose(C.sum(1), sign * brut, atol=1e-6):
            raise SystemExit("STOP: the LightGBM contributions do not add up to the raw score")
        for j, c in enumerate(cols):
            rows.append(dict(dataset=dset, group=name, variable=c, shap_moyen=float(C[:, j].mean()),
                             shap_moyen_events=float(C[ev, j].mean()) if ev.any() else math.nan,
                             shap_abs_moyen=float(np.abs(C[:, j]).mean())))
        rows.append(dict(dataset=dset, group=name, variable="(base)", shap_moyen=float(C[:, -1].mean()),
                         shap_moyen_events=math.nan, shap_abs_moyen=math.nan))
    return rows, rate


def rates(groups: dict, dset: str) -> list[dict]:
    import numpy as np
    out = []
    for name, (X, brut) in groups.items():
        t = np.asarray(brut.get("t_start_ms", []), float)
        if not len(t):
            continue
        h = np.unique((t // H_MS).astype(np.int64), return_counts=True)[1]
        out.append(dict(dataset=dset, group=name, rows=int(len(t)), hours=int(len(h)), par_hour_median=float(np.median(h)),
                        par_hour_q1=float(np.percentile(h, 25)), par_hour_q3=float(np.percentile(h, 75))))
    return out


def md(df, index=True) -> str:
    """Dependency-free Markdown table."""
    d = df.reset_index() if index else df
    cols = [str(c) for c in d.columns]
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in d.itertuples(index=False):
        lines.append("| " + " | ".join("" if (isinstance(v, float) and v != v) else str(v) for v in r) + " |")
    return "\n".join(lines)


def summary(ks, rz, rae, rsh, rate) -> str:
    import pandas as pd
    t = ["# RC.1b — false alarms of normal on cv3 (exploratory, seed 0)", "",
         "No effect on the RC.1 verdicts. Samples of at most 50,000 rows per group.", "", "## Normal alerted (samples)", ""]
    T = pd.DataFrame(rate).pivot_table(index=["dataset", "model"], columns="group", values="en_alert")
    t += [md((100 * T).round(2)), ""]
    K = pd.DataFrame(ks)
    for a, b in COMPARISONS:
        x = K[(K.group == a) & (K.reference == b)].sort_values("ks", ascending=False).head(8)
        if len(x):
            t += [f"## KS {a} vs {b} (first 8 variables)", "",
                  md(x[["dataset", "variable", "ks", "median", "median_reference"]].round(4), False), ""]
    A = pd.DataFrame(rae)
    for g in ("dev-batches-P", "dev-batches-R", "cv3-P", "cv3-R"):
        x = A[A.group == g].sort_values("part_error", ascending=False).head(6)
        if len(x):
            t += [f"## Autoencoder: share of the error, {g} (first 6)", "",
                  md(x[["dataset", "variable", "part_error", "part_error_alerts", "error_moyenne"]].round(4), False), ""]
    Zb = pd.DataFrame(rz)
    x = Zb[Zb.group.str.startswith("cv3")].sort_values("part_bounded", ascending=False).head(8)
    t += ["## Values clipped to ±50 by the frozen preprocessing (cv3)", "",
          md(x[["dataset", "group", "variable", "part_bounded", "z_moyen"]].round(4), False), ""]
    S = pd.DataFrame(rsh)
    for g in ("cv3-P", "cv3-R", "dev-batches-R"):
        x = S[(S.group == g) & (S.variable != "(base)")].sort_values("shap_moyen", ascending=False).head(6)
        if len(x):
            t += [f"## LightGBM stage 1: mean SHAP towards “event”, {g} (first 6)", "",
                  md(x[["dataset", "variable", "shap_moyen", "shap_moyen_events"]].round(4), False), ""]
    return "\n".join(t)


def cmd_evaluate(o) -> None:
    import numpy as np
    import pandas as pd
    import ids_data as D
    import supervised as P61
    import anomaly_detectors as P62
    import confirmatory_eval as RC
    t0 = time.time()
    if o.output.exists() and any(o.output.iterdir()):
        raise SystemExit(f"STOP: {o.output} exists and is not empty")
    o.output.mkdir(parents=True, exist_ok=True)
    fm = RC.files_models(o.freeze)
    err = RC.check_digests(o.freeze, [fm[(f"{d}_{j}", 0)][k] for j, ds in DETECTORS.items() for d in ds for k in (0, 1)]
                                  + [fm[("lgbm_J1", 0)][0], fm[("lgbm_J6", 0)][0]])
    if err:
        raise SystemExit("STOP: " + " ; ".join(err))
    expected = RC.columns_expected()
    all_ = {k: [] for k in ("profiles", "ks", "z", "ae", "lgbm", "rate", "rates")}
    preprocessings = {}
    for dset in ("J1", "J6"):
        groups = {**load_dev(o, dset), **load_cv3(o, dset)}
        for name, (X, _) in groups.items():
            if list(X.columns) != expected[dset]:
                raise SystemExit(f"STOP: columns of {name} != {dset} of the freeze")
        all_["rates"] += rates(groups, dset)
        E = sample(groups, o.n)
        del groups
        info(f"{dset} : " + ", ".join(f"{k} {v[1]}" for k, v in E.items()))
        p, k = profiles(E, expected[dset], dset)
        all_["profiles"] += p
        all_["ks"] += k
        near = {}
        for det in DETECTORS[dset]:
            f, fs = fm[(f"{det}_{dset}", 0)]
            m, e = P62.load_detector(f)
            near[det] = m.pre
            z, a, t = z_and_ae(E, m, e, P62.load_thresholds(fs), expected[dset], dset, f"{det}_{dset}")
            all_["z"] += z
            all_["ae"] += a
            all_["rate"] += t
        ref = near[DETECTORS[dset][0]]
        preprocessings[dset] = {d: bool(np.allclose(p_.med, ref.med) and np.allclose(p_.scale, ref.scale)
                                       and list(p_.indic) == list(ref.indic)) for d, p_ in near.items()}
        sh, t = shap_lgbm(E, P61.load_lgbm(fm[(f"lgbm_{dset}", 0)][0]), dset)
        all_["lgbm"] += sh
        all_["rate"] += t
        info(f"{dset}: measures done ({time.time() - t0:.0f} s)")
    for name, rows in all_.items():
        pd.DataFrame(rows).to_csv(o.output / f"{name}.csv", index=False, float_format="%.6g")
    (o.output / "preprocessings.json").write_text(json.dumps(preprocessings, indent=1) + "\n", encoding="utf-8")
    (o.output / "summary.md").write_text(summary(all_["ks"], all_["z"], all_["ae"], all_["lgbm"], all_["rate"]), encoding="utf-8")
    RC.write_json(o.output / "journal.json", dict(
        date=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), duration_s=round(time.time() - t0, 1), n=o.n, seed=SEED,
        script_sha256=RC.sha256(Path(__file__)), status="exploratory, seed 0, no effect on the RC.1 verdicts",
        missing=D.MISSING))
    info(f"finished in {time.time() - t0:.0f} s; outputs in {o.output}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="command", required=True)
    c = sp.add_parser("evaluate")
    c.add_argument("--cv3", type=Path, required=True)
    c.add_argument("--freeze", type=Path, required=True)
    c.add_argument("--dataset-dev", type=Path, required=True)
    c.add_argument("--output", type=Path, required=True)
    c.add_argument("--n", type=int, default=50_000)
    o = ap.parse_args(argv)
    cmd_evaluate(o)


if __name__ == "__main__":
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    main()
