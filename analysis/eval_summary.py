#!/usr/bin/env python3
"""Readable summary of the supervised evaluation outputs (Markdown tables on standard output)."""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


def table(df: pd.DataFrame, dec: int = 3) -> str:
    df = df.copy()
    for c in df.columns:
        if pd.api.types.is_float_dtype(df[c]):
            df[c] = df[c].map(lambda v: "" if pd.isna(v) else f"{v:.{dec}f}".replace(".", ","))
    cols = list(df.columns)
    lines = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    lines += ["| " + " | ".join(str(v) for v in r) + " |" for r in df.itertuples(index=False)]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dossier", type=Path)
    ap.add_argument("--all-", action="store_true")
    o = ap.parse_args()
    m = pd.read_csv(o.dossier / "metrics.csv", dtype={"fold": str})
    p = pd.read_csv(o.dossier / "pools.csv", dtype={"fold": str})
    if not o.all_:
        m = m[m.model.isin(["lgbm", "stacking", "stump"]) & (m.schema != "plat") | (m.model == "stump")]
        p = p[p.model.isin(["lgbm", "stacking", "stump"]) & (p.schema != "plat") | (p.model == "stump")]
    dkey = ["experience", "model", "source"]
    folds = m[m.fold != "all"]

    t1 = folds.pivot_table(index=dkey + ["mode"], columns="target", values="f1_macro", aggfunc="mean")
    t1 = t1.reset_index().rename(columns={"P": "F1 macro sur P", "R": "F1 macro sur R"})
    print("## T1 — transfer (macro F1, mean over folds)\n")
    print(table(t1))

    pp = p[p.fold != "all"]
    agg = {"non_normal": "mean", "fa": "mean"}
    if "det_duration_med_ms" in pp:
        agg["det_duration_med_ms"] = "median"
    t2 = pp.groupby(dkey + ["target"]).agg(agg).reset_index()
    t2 = t2.rename(columns={"target": "pool", "non_normal": "false events", "fa": "false alarms",
                            "det_duration_med_ms": "median duration of false events (ms)"})
    print("\n## T2 — shortcut: pool normal taken for an event\n")
    print(table(t2))

    st = folds[folds["mode"] == "strict"]
    t3 = st.groupby(dkey + ["target"])[["rappel_legit_change", "fa_legit", "rappel_disguised_attack",
                                      "rate_disguised", "false_alarm_normal"]].mean().reset_index()
    print("\n## T3 — B and D in strict mode (mean over folds)\n")
    print(table(t3))

    ext = m[m.fold == "all"]
    if len(ext):
        t4 = ext.groupby(dkey + ["mode"])[["f1_macro", "false_alarm_normal", "fa_legit", "rate_disguised"]] \
            .mean().reset_index()
        print("\n## T4 — external test P3.5 (final models)\n")
        print(table(t4))
    by_scenario(o.dossier, o.all_)


def by_scenario(dossier: Path, all_: bool) -> None:
    f = dossier / "predictions.csv.gz"
    if not f.exists():
        return
    cols = ["experience", "model", "schema", "source", "fold", "target", "y", "pred", "involved", "execution"]
    d = pd.read_csv(f, usecols=cols, dtype=str, keep_default_na=False)
    d = d[(d.fold != "all") & (d.y != "normal") & (d.involved == "1")]
    if not all_:
        d = d[(d.model == "lgbm") & (d.schema == "etages")]
    if d.empty:
        return
    d["scenario"] = d["execution"].str.split("-").str[0]
    d["ok"] = d["y"] == d["pred"]
    d["alert"] = d["pred"].isin(["attack", "disguised_attack"])
    t = d.groupby(["experience", "source", "target", "scenario"]).agg(
        n=("ok", "size"), rappel=("ok", "mean"), alert=("alert", "mean")).reset_index()
    t5 = t.pivot_table(index=["experience", "source", "target"], columns="scenario", values="rappel")
    n5 = t.groupby(["experience", "scenario"])["n"].sum().unstack()
    print("\n## T5 — recall per scenario (strict, actor rows; lgbm, two stages)\n")
    print(table(t5.reset_index()))
    print("\nTest counts (actor rows, all folds and targets combined):\n")
    print(table(n5.reset_index().fillna(0).astype({c: int for c in n5.columns}), 0))


if __name__ == "__main__":
    main()
