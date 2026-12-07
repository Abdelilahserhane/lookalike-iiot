#!/usr/bin/env python3
"""Confidence intervals and tests: bootstrap over clusters (execution, or hourly block of normal
traffic), stratified by scenario, percentile intervals at 95 %.
"""
from __future__ import annotations

import argparse
import sys
from math import comb
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_summary import table

K = ["family", "model", "dataset", "source", "target", "calibration"]
MAIN = [("supervise", "lgbm", "J1"), ("supervise", "lgbm", "J6"), ("anomalies", "ae", "J1"),
              ("anomalies", "ae", "J6"), ("anomalies", "if", "J6"), ("anomalies", "lof", "J6"),
              ("anomalies", "ocsvm", "J6")]
COMPARISONS = [(("lgbm", "J6"), ("ae", "J6")), (("lgbm", "J6"), ("lof", "J6")), (("lgbm", "J6"), ("ocsvm", "J6")),
                (("lgbm", "J6"), ("if", "J6")), (("lgbm", "J1"), ("ae", "J1"))]


def weights(strata: np.ndarray, rep: int, rng: np.random.Generator) -> np.ndarray:
    """Stratified bootstrap weights (rep x clusters): m draws with replacement in each stratum of m clusters."""
    W = np.zeros((rep, len(strata)))
    for s in np.unique(strata):
        j = np.flatnonzero(strata == s)
        W[:, j] = rng.multinomial(len(j), np.full(len(j), 1 / len(j)), size=rep)
    return W


def ci(v: np.ndarray) -> tuple[float, float]:
    v = v[np.isfinite(v)]
    return (float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))) if len(v) else (np.nan, np.nan)


def ratio(W, num, den):
    with np.errstate(invalid="ignore", divide="ignore"):
        return (W @ num) / (W @ den)


def auc_weighted(sD, sB, wD, wB) -> np.ndarray:
    """Weighted Mann-Whitney AUC (ties count 1/2); wD: (r x nD), wB: (r x nB)."""
    C = (sD[:, None] > sB[None, :]) + 0.5 * (sD[:, None] == sB[None, :])
    with np.errstate(invalid="ignore", divide="ignore"):
        return np.einsum("rd,db,rb->r", wD, C, wB) / (wD.sum(1) * wB.sum(1))


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def holm(p: pd.Series) -> pd.Series:
    p = p.astype(float)
    order = p.sort_values().index
    m, cumulative, out = len(p), 0.0, pd.Series(np.nan, index=p.index)
    for i, k in enumerate(order):
        cumulative = max(cumulative, min(1.0, (m - i) * p[k]))
        out[k] = cumulative
    return out


def p_bilat(v: np.ndarray, h0: float) -> float:
    v = v[np.isfinite(v)]
    if not len(v):
        return np.nan
    return float(min(1.0, 2 * min((1 + (v <= h0).sum()) / (len(v) + 1), (1 + (v >= h0).sum()) / (len(v) + 1))))


def p_unilateral_sup(v: np.ndarray, h0: float) -> float:
    v = v[np.isfinite(v)]
    return float((1 + (v <= h0).sum()) / (len(v) + 1)) if len(v) else np.nan


def load(o):
    g = pd.read_csv(o.clusters / "clusters.csv.gz", keep_default_na=False, dtype={"coupe": str, "position": str})
    a = pd.read_csv(o.clusters / "actors.csv.gz", keep_default_na=False, dtype={"fold": str, "level": str})
    for b in ("outside_tails", "duplicate_normal"):
        a[b] = a[b].astype(str).str.lower() == "true"
    e = pd.read_csv(o.p63 / "executions.csv.gz", keep_default_na=False, dtype={"fold": str, "pair": str, "level": str})
    e = e[e.target.isin(["P", "R"]) & (e.fold != "all")]
    dup = e.duplicated(K + ["execution"])
    if dup.any():
        raise SystemExit(f"executions.csv.gz : {int(dup.sum())} duplicate executions for one configuration")
    return g, a, e


def universe(g: pd.DataFrame, e: pd.DataFrame) -> dict:
    """target -> (clusters, strata) shared by all models of the target."""
    u = {}
    for c in ("P", "R"):
        s = dict(zip(g[g.target == c].cluster, g[g.target == c].stratum))
        s.update(dict(zip(e[e.target == c].execution, e[e.target == c].scenario)))
        ks = sorted(s)
        u[c] = (pd.Index(ks), np.array([s[k] for k in ks], dtype=object))
    return u


def vector(index: pd.Index, keys, values) -> np.ndarray:
    v = np.zeros(len(index))
    if len(keys):
        s = pd.Series(np.asarray(values, dtype=float), index=np.asarray(keys)).groupby(level=0).sum()
        v[index.get_indexer(s.index)] = s.to_numpy()
    return v


def by_config(g, a, e, U, Wc, o) -> tuple[pd.DataFrame, pd.DataFrame]:
    lines, pairs = [], []
    gn = g.groupby(K + ["cluster"]).agg(n=("n", "sum"), al=("alerts", "sum")).reset_index()
    for key, ee in e.groupby(K):
        dkey = dict(zip(K, key))
        idx, _ = U[dkey["target"]]
        W = Wc[dkey["target"]]
        gg = gn[np.all([gn[k] == dkey[k] for k in K], axis=0)]
        n_n, al_n = vector(idx, gg.cluster, gg.n), vector(idx, gg.cluster, gg.al)
        est = {}
        for cl, name in (("legit_change", "B"), ("disguised_attack", "D")):
            x = ee[ee["class"] == cl]
            isx = vector(idx, x.execution, np.ones(len(x)))
            est[name] = dict(isx=isx, p=vector(idx, x.execution, x.p_at_least_one),
                            n=vector(idx, x.execution, x.n_actor), al=vector(idx, x.execution, x.alerts),
                            sc=x.scenario.to_numpy(), ex=x.execution.to_numpy())
        un = np.ones((1, len(idx)))
        stats = {}
        for Wx, name in ((un, "est"), (W, "rep")):
            s = {"false_alarm_normal": ratio(Wx, al_n, n_n)}
            for c in ("B", "D"):
                s[f"{c}_execution"] = ratio(Wx, est[c]["p"], est[c]["isx"])
                s[f"{c}_rows"] = ratio(Wx, est[c]["al"], est[c]["n"])
            s["gap_D_B"] = s["D_execution"] - s["B_execution"]
            s["B_rows_minus_normal"] = s["B_rows"] - s["false_alarm_normal"]
            with np.errstate(invalid="ignore", divide="ignore"):
                r_ = s["B_rows"] / s["false_alarm_normal"]
            s["B_rows_sur_normal"] = np.where(np.isfinite(r_), r_, np.nan)
            stats[name] = s
        aa = a[np.all([a[k] == dkey[k] for k in K], axis=0)]
        if len(aa) and (aa.y == "disguised_attack").any() and (aa.y == "legit_change").any():
            dD, dB = aa[aa.y == "disguised_attack"], aa[aa.y == "legit_change"]
            jD, jB = idx.get_indexer(dD.execution), idx.get_indexer(dB.execution)
            sD, sB = dD.score.to_numpy(float), dB.score.to_numpy(float)
            stats["est"]["auc_D_B"] = auc_weighted(sD, sB, np.ones((1, len(sD))), np.ones((1, len(sB))))
            stats["rep"]["auc_D_B"] = auc_weighted(sD, sB, W[:, jD], W[:, jB])
        for st, v in stats["rep"].items():
            r = dict(dkey, statistic=st, estimate=float(stats["est"][st][0]), ci_low=ci(v)[0], ci_high=ci(v)[1])
            if st == "B_rows_minus_normal":
                r["p"] = p_unilateral_sup(v, 0.0)
            elif st == "auc_D_B":
                r["p"] = p_bilat(v, 0.5)
            elif st == "gap_D_B":
                r["p"] = p_bilat(v, 0.0)
            lines.append(r)
        for k in range(1, 7):
            r = dict(dkey, pair=k)
            for c in ("B", "D"):
                m = np.zeros(len(idx))
                sel = est[c]["sc"] == f"{c}{k}"
                m[idx.get_indexer(est[c]["ex"][sel])] = 1
                if not m.any():
                    continue
                pe = ratio(un, est[c]["p"] * m, m)[0]
                pr = ratio(W, est[c]["p"] * m, m)
                r.update({c: pe, f"{c}_ci_low": ci(pr)[0], f"{c}_ci_high": ci(pr)[1], f"_{c}": pr})
            if "_B" in r and "_D" in r:
                d = r.pop("_D") - r.pop("_B")
                r.update(gap=r["D"] - r["B"], gap_ci_low=ci(d)[0], gap_ci_high=ci(d)[1])
            r.pop("_B", None)
            r.pop("_D", None)
            if "B" in r or "D" in r:
                pairs.append(r)
    return pd.DataFrame(lines), pd.DataFrame(pairs)


def matched(e, U, Wc, o) -> pd.DataFrame:
    rng = np.random.default_rng(o.seed + 1)
    out = []
    for (m1, j1), (m2, j2) in COMPARISONS:
        for target in ("R", "P"):
            for cal in ("batches", "pool"):
                x1 = e[(e.model == m1) & (e.dataset == j1) & (e.source == "P+R") & (e.target == target) & (e.calibration == "supervise")]
                x2 = e[(e.model == m2) & (e.dataset == j2) & (e.source == "P+R") & (e.target == target) & (e.calibration == cal)]
                x = x1.merge(x2, on=["target", "execution"], suffixes=("_1", "_2"))
                if x.empty:
                    continue
                idx, _ = U[target]
                W = Wc[target]
                for cl, name in (("legit_change", "B"), ("disguised_attack", "D")):
                    y = x[x.cls_1 == cl]
                    if y.empty:
                        continue
                    p1, p2 = y.p_to_minus_a_1.to_numpy(float), y.p_to_minus_a_2.to_numpy(float)
                    ps, bs, cs = [], [], []
                    for _ in range(o.draws):
                        a1, a2 = rng.random(len(p1)) < p1, rng.random(len(p2)) < p2
                        b, c = int((a1 & ~a2).sum()), int((~a1 & a2).sum())
                        ps.append(mcnemar_exact(b, c))
                        bs.append(b)
                        cs.append(c)
                    j = idx.get_indexer(y.execution)
                    Wj = W[:, j]
                    with np.errstate(invalid="ignore", divide="ignore"):
                        d = (Wj @ (p1 - p2)) / Wj.sum(1)
                    out.append(dict(comparison=f"{m1} {j1} / {m2} {j2}", target=target, calibration_anomalies=cal,
                                    **{"class": name}, n_executions=len(y), rate_1=float(p1.mean()), rate_2=float(p2.mean()),
                                    difference=float((p1 - p2).mean()), ci_low=ci(d)[0], ci_high=ci(d)[1],
                                    b_median=float(np.median(bs)), c_median=float(np.median(cs)),
                                    p_mcnemar_median=float(np.median(ps))))
    return pd.DataFrame(out)


def a3(o) -> pd.DataFrame:
    f = o.pools / "pools-clusters.csv" if o.pools else None
    if not f or not f.exists():
        return pd.DataFrame()
    g = pd.read_csv(f, dtype={"fold": str})
    rng = np.random.default_rng(o.seed + 3)
    out = []
    for (dset, pool), x in g.groupby(["dataset", "pool"]):
        gr = pd.Index(sorted(set(x.cluster)))
        W = weights(np.zeros(len(gr), dtype=object), o.rep, rng)
        res, est = {}, {}
        for src in sorted(set(x.source)):
            for mes in ("events", "alerts"):
                v_est, v_rep = [], []
                for fold, y in x[x.source == src].groupby("fold"):
                    n, k = vector(gr, y.cluster, y.n), vector(gr, y.cluster, y[mes])
                    v_est.append(k.sum() / n.sum())
                    v_rep.append(ratio(W, k, n))
                e_, r_ = float(np.mean(v_est)), np.mean(v_rep, axis=0)
                res[(src, mes)], est[(src, mes)] = r_, e_
                out.append(dict(dataset=dset, pool=pool, source=src, measure=mes, estimate=e_, ci_low=ci(r_)[0],
                                ci_high=ci(r_)[1], blocks=len(gr), folds=int(x[x.source == src].fold.nunique())))
        if ("P", "events") in res and ("P+R", "events") in res:
            d = res[("P", "events")] - res[("P+R", "events")]
            out.append(dict(dataset=dset, pool=pool, source="P - (P+R)", measure="events",
                            estimate=est[("P", "events")] - est[("P+R", "events")],
                            ci_low=ci(d)[0], ci_high=ci(d)[1], blocks=len(gr)))
    return pd.DataFrame(out)


def a4(a, U, Wc) -> pd.DataFrame:
    out = []
    x = a[(a.dataset == "J6") & (a.source == "P+R") & a.calibration.isin(["batches", "supervise"]) & (a.y == "disguised_attack")]
    for (mod, target), y in x.groupby(["model", "target"]):
        idx, _ = U[target]
        W = Wc[target]
        un = np.ones((1, len(idx)))
        v = {"n": vector(idx, y.execution, np.ones(len(y))),
             "outside": vector(idx, y.execution, y.outside_tails.astype(float)),
             "doub": vector(idx, y.execution, y.duplicate_normal.astype(float)),
             "al_outside": vector(idx, y.execution, y.alert * y.outside_tails),
             "al_doub": vector(idx, y.execution, y.alert * y.duplicate_normal)}
        for name, num, den in (("share_outside_tails", "outside", "n"), ("part_duplicates", "doub", "n"),
                              ("alert_if_outside_tails", "al_outside", "outside"), ("alert_si_duplicate", "al_doub", "doub")):
            r = ratio(W, v[num], v[den])
            out.append(dict(model=mod, target=target, statistic=name, estimate=float(ratio(un, v[num], v[den])[0]),
                            ci_low=ci(r)[0], ci_high=ci(r)[1], windows=int(v[den].sum())))
    return pd.DataFrame(out)


def a6(g, U, Wc) -> pd.DataFrame:
    out = []
    sel = (g.source == "P+R") & g.calibration.isin(["pool", "supervise"])
    for key, x in g[sel].groupby(K):
        dkey = dict(zip(K, key))
        idx, _ = U[dkey["target"]]
        W = Wc[dkey["target"]]
        un = np.ones((1, len(idx)))
        dims = [("position", p) for p in sorted(set(x.position))]
        if (x.coupe != "").any():
            dims += [("coupe", c) for c in sorted(set(x.coupe))]
        for dim, val in dims:
            y = x[x[dim] == val]
            n, k = vector(idx, y.cluster, y.n), vector(idx, y.cluster, y.alerts)
            if n.sum() == 0:
                continue
            r = ratio(W, k, n)
            out.append(dict(dkey, dimension=dim, value=val, n=int(n.sum()), estimate=float(ratio(un, k, n)[0]),
                            ci_low=ci(r)[0], ci_high=ci(r)[1]))
    return pd.DataFrame(out)


def principal(sc: pd.DataFrame, t5: pd.DataFrame) -> pd.DataFrame:
    rows = []
    fam = sc[(sc.source == "P+R") & (sc.target == "R") & sc.calibration.isin(["batches", "supervise"])]
    for (f, m, j) in MAIN:
        x = fam[(fam.family == f) & (fam.model == m) & (fam.dataset == j)].set_index("statistic")
        if x.empty:
            continue
        for st, aff in (("B_rows_minus_normal", "A1"), ("B_rows_sur_normal", "A1 (rapport)"), ("auc_D_B", "A2")):
            if st in x.index:
                r = x.loc[st]
                rows.append(dict(affirmation=aff, model=f"{m} {j}", statistic=st, estimate=r.estimate,
                                 ci_low=r.ci_low, ci_high=r.ci_high, p=r.get("p", np.nan)))
    t = pd.DataFrame(rows)
    if len(t):
        t["p_holm"] = np.nan
        for aff in t.affirmation.unique():
            if "rapport" in aff:
                continue
            m = t.affirmation == aff
            t.loc[m, "p_holm"] = holm(t.loc[m, "p"].fillna(1.0)).to_numpy()
    if len(t5):
        x = t5[(t5.target == "R") & (t5.calibration_anomalies == "batches")].copy()
        x["p_holm"] = holm(x.p_mcnemar_median.reset_index(drop=True)).to_numpy()
        t = pd.concat([t, pd.DataFrame(dict(affirmation="A5", model=x.comparison + " (" + x["class"] + ")",
                                            statistic="difference_execution", estimate=x.difference,
                                            ci_low=x.ci_low, ci_high=x.ci_high, p=x.p_mcnemar_median,
                                            p_holm=x.p_holm))], ignore_index=True)
    return t


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--clusters", type=Path, required=True)
    ap.add_argument("--p63", type=Path, required=True)
    ap.add_argument("--pools", type=Path)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--rep", type=int, default=2000)
    ap.add_argument("--draws", type=int, default=200)
    ap.add_argument("--seed", type=int, default=20261109)
    o = ap.parse_args(argv)
    o.output.mkdir(parents=True, exist_ok=True)
    g, a, e = load(o)
    U = universe(g, e)
    rng = np.random.default_rng(o.seed)
    Wc = {c: weights(U[c][1], o.rep, rng) for c in U}
    sc, pr = by_config(g, a, e, U, Wc, o)
    t5 = matched(e, U, Wc, o)
    t3, t4, t6 = a3(o), a4(a, U, Wc), a6(g, U, Wc)
    for name, t in (("stats-config", sc), ("stats-pairs", pr), ("tests-matched", t5), ("a3-shortcut", t3),
                   ("a4-cap", t4), ("a6-drift", t6)):
        t.to_csv(o.output / f"{name}.csv", index=False)
    tp = principal(sc, t5)
    tp.to_csv(o.output / "table-principal.csv", index=False)
    md = [f"# P6.4 — intervals and tests (cluster bootstrap, {o.rep} draws, 95 % CI)\n",
          "Main family: P+R → R, “batches” calibration; Holm per claim.\n",
          "## Main table (A1, A2, A5)\n", table(tp, 4)]
    if len(t3):
        md += ["\n## A3 — shortcut (option C, bootstrap of the hourly pool blocks)\n", table(t3, 4)]
    if len(t4):
        md += ["\n## A4 — J6 ceiling (actor D windows, P+R, “batches” threshold)\n", table(t4, 4)]
    if len(t6):
        x = t6[t6.model.isin(["ae", "lof", "if", "lgbm"]) & t6.dataset.isin(["J1", "J6"])]
        md += ["\n## A6 — drift (normal alerted, P+R, “pool” threshold)\n", table(x, 4)]
    x = pr[(pr.source == "P+R") & (pr.target == "R") & pr.calibration.isin(["batches", "supervise"])]
    md += ["\n## Pairs Bk / Dk (P+R → R, at least one alert per execution)\n",
           table(x[["model", "dataset", "pair", "B", "B_ci_low", "B_ci_high", "D", "D_ci_low", "D_ci_high",
                      "gap", "gap_ci_low", "gap_ci_high"]], 3) if len(x) else ""]
    (o.output / "table-principal.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
