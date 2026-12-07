#!/usr/bin/env python3
"""Freeze: A7 and A8 baselines learned on ALL development data, inventory of serialized models and
reproduction check of A4.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

FORMAT_A7 = "a7-process-v1"
FORMAT_A8 = "a8-list-v1"
LISTS_FREEZE = ("L2", "L3")
ALL = -1


def sha256(f: Path) -> str:
    h = hashlib.sha256()
    with open(f, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _write_json(f: Path, d: dict) -> None:
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps(d, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    tmp.replace(f)


def state_a7(m) -> dict:
    return {"format": FORMAT_A7, "observables": bool(m.observables), "coef": m.coef, "scale": m.scale,
            "env": m.env}


def load_a7(f: Path):
    """Process baseline ready to score and its state."""
    import joblib
    import process_baseline as A7
    from frozen_state import english_state      # frozen models keep the names of the original code
    e = english_state(joblib.load(f))
    if e.get("format") != FORMAT_A7:
        raise ValueError(f"{f} : format {e.get('format')!r} unexpected")
    m = A7.Process(e["observables"])
    m.coef, m.scale, m.env = e["coef"], e["scale"], e["env"]
    return m, e


def a7(o) -> dict:
    import joblib
    import numpy as np
    import pandas as pd
    import process_baseline as A7
    import anomaly_detectors as P62
    t0 = time.time()
    o.output.mkdir(parents=True, exist_ok=True)
    data, _ = A7.prepare(o)
    pools = pd.concat([data["pool-P"], data["pool-R"]], ignore_index=True)
    batches = pd.concat([data["P"], data["R"]], ignore_index=True)
    m = A7.Process(True).fit(pools)
    calib = batches[A7.normal_outside_change(batches)]
    s_cal = m.score(calib)[0]
    v, q, p_eg = P62.threshold(s_cal, A7.RATE)
    f, fs = o.output / "a7_observables.joblib", o.output / "thresholds-a7_observables.json"
    tmp = f.with_suffix(".tmp")
    joblib.dump(state_a7(m), tmp, compress=3)
    tmp.replace(f)
    thresholds = {"format": FORMAT_A7, "model": f.name, "quantities": "observables", "source": "P+R", "fold": "all",
              "calibration": "batches (normal outside changes)", "rate": A7.RATE, "threshold": v, "q_equality": q,
              "part_equality": p_eg, "n_app": int(len(pools)), "n_calib": int(len(calib)),
              "fa_calib": float(P62.alert(s_cal, v, q).mean()),
              "n_app_par_unite": {u: int(len(data[u])) for u in ("pool-P", "pool-R")},
              "n_calib_par_unite": {u: int(((calib.unite == u)).sum()) for u in ("P", "R")}}
    _write_json(fs, thresholds)
    m2, _ = load_a7(f)
    all_ = pd.concat([batches, pools], ignore_index=True)
    (s1, c1), (s2, c2) = m.score(all_), m2.score(all_)
    if not (np.array_equal(s1, s2) and np.array_equal(c1, c2)):
        raise SystemExit(f"{f.name}: reloaded scores differ")
    s3 = english(json.loads(fs.read_text(encoding="utf-8")))
    if (s3["threshold"], s3["q_equality"]) != (v, q):
        raise SystemExit(f"{fs.name}: reread threshold differs")
    r = {"a7": {"file": f.name, "thresholds": fs.name, "sha256": sha256(f), "sha256_thresholds": sha256(fs),
                "n_check": int(len(all_)), "rechargement_identique": True, "threshold": v, "q_equality": q,
                "duration_s": round(time.time() - t0, 1)}}
    print(json.dumps(r, indent=2, ensure_ascii=False))
    return r


def load_a8(f: Path):
    """Allowed entries with value ranges, in the types used by the allowlist judge."""
    import pandas as pd
    import write_allowlist as A8
    from frozen_state import read_csv          # frozen lists keep the names of the original code
    return read_csv(f, keep_default_na=False, na_values=[""],
                       dtype={"zone": str, "orig_h": str, "resp_h": str, "fc": "int64", "address": str,
                              "quantity": str, "v_lo": "float64", "v_hi": "float64"}) \
        .assign(address=lambda x: x.address.fillna(""), quantity=lambda x: x.quantity.fillna("")) \
        [A8.KEY_INLET + ["v_lo", "v_hi"]]


def a8(o) -> dict:
    import numpy as np
    import write_allowlist as A8
    t0 = time.time()
    o.output.mkdir(parents=True, exist_ok=True)
    F, W, ctl = A8.prepare(o)
    F1 = F.assign(fold=0)
    res = {"format": FORMAT_A8, "source": "P+R", "fold": "all", "key_inlet": A8.KEY_INLET,
           "n_windows": {u: int((F.unite == u).sum()) for u in A8.UNITS},
           "n_writes": int(W.n.sum()), "rattachement": ctl.to_dict("records"), "lists": {}}
    for list_ in LISTS_FREEZE:
        A = A8.training(F, W, ALL, list_).sort_values(A8.KEY_INLET).reset_index(drop=True)
        A["fc"] = A.fc.astype("int64")
        A["v_lo"], A["v_hi"] = A.v_lo.astype("float64"), A.v_hi.astype("float64")
        f = o.output / f"a8_{list_}.csv"
        tmp = f.with_suffix(".tmp")
        A.to_csv(tmp, index=False)
        tmp.replace(f)
        A2 = load_a8(f)
        t1, _ = A8.judge(F1, W, 0, A, list_)
        t2, _ = A8.judge(F1, W, 0, A2, list_)
        if not (len(A2) == len(A) and np.array_equal(t1.alert.to_numpy(), t2.alert.to_numpy())):
            raise SystemExit(f"{f.name}: reloaded alerts differ")
        n = t1["class"] == "normal"
        res["lists"][list_] = {"file": f.name, "sha256": sha256(f), "inputs": int(len(A)),
                                "range_used": list_ == "L3", "n_check": int(len(t1)),
                                "rechargement_identique": True,
                                "alerts_normal_training": int(t1.alert[n].sum())}
    res["duration_s"] = round(time.time() - t0, 1)
    _write_json(o.output / "a8.json", res)
    print(json.dumps({k: res[k] for k in ("lists", "n_writes", "duration_s")}, indent=2, ensure_ascii=False))
    return res


def _journal(f: Path) -> list[dict]:
    return [english(json.loads(x)) for x in f.read_text(encoding="utf-8").splitlines() if x.strip()] if f.exists() else []


def config(o) -> dict:
    r = o.root
    files = sorted(p for p in r.iterdir() if p.is_file() and p.name != "config.json"
                      and p.suffix in (".joblib", ".json", ".csv"))
    freeze, errors = [], []
    for name in ("p61", "p62"):
        for x in _journal(r / "calcul" / name / "journal.jsonl"):
            if "freeze" in x:
                freeze.append(dict(script=name, **{k: x.get(k) for k in ("experience", "variant", "detector", "dataset",
                                                                     "source", "fold", "n_app", "duration_s")},
                                columns=x.get("columns"), **x["freeze"]))
    for g in freeze:
        f = r / g["file"]
        if not f.exists():
            errors.append(f"absent : {g['file']}")
        elif sha256(f) != g["sha256"]:
            errors.append(f"digest changed since computation: {g['file']}")
        if not g.get("rechargement_identique"):
            errors.append(f"reload not checked: {g['file']}")
    dets = ("ae", "if", "ocsvm", "lof", "stump")
    for motif, n, k in (("lgbm_*.joblib", o.n_lgbm, len(list(r.glob("lgbm_*.joblib")))),
                        ("<detector>_*.joblib", o.n_det, sum(len(list(r.glob(f"{d}_*.joblib"))) for d in dets)),
                        ("thresholds-<detector>_*.json", o.n_det, sum(len(list(r.glob(f"thresholds-{d}_*.json"))) for d in dets))):
        if n is not None and k != n:
            errors.append(f"{motif} : {k} files, {n} expected")
    cfg = {name: english(json.loads((r / "calcul" / name / "config.json").read_text(encoding="utf-8")))
           for name in ("p61", "p62") if (r / "calcul" / name / "config.json").exists()}
    out = {"commit": o.commit, "image": o.image, "image_id": o.image_id, "seed_k": o.k,
           "seeds": {n: c.get("seed") for n, c in cfg.items()},
           "versions": {n: c.get("versions") for n, c in cfg.items()},
           "configuration": cfg, "models": freeze,
           "files": {p.name: sha256(p) for p in files}, "errors": errors,
           "cree_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    _write_json(r / "config.json", out)
    print(f"{len(files)} files, {len(freeze)} models checked on reload, {len(errors)} error(s)")
    for e in errors:
        print("  ERROR:", e)
    if errors:
        sys.exit(1)
    return out


COMPARISONS = [
    ("p61/metrics.csv", "p6.1/eval/metrics.csv", ["experience", "dataset", "schema", "model", "source", "fold", "target", "mode"]),
    ("p61/pools.csv", "p6.1/eval/pools.csv", ["experience", "dataset", "schema", "model", "source", "fold", "target"]),
    ("p62/metrics.csv", "p6.2/eval/metrics.csv", ["variant", "detector", "dataset", "source", "fold", "target", "part",
                                                       "calibration", "mode", "rate"]),
    ("p62/thresholds.csv", "p6.2/eval/thresholds.csv", ["variant", "detector", "dataset", "source", "fold", "calibration", "rate"]),
]
IGNORED = {"duration_s"}


def compare_tables(g, a, keys: list[str]) -> dict:
    import numpy as np
    import pandas as pd
    g, a = g[g.fold.astype(str) == "all"].copy(), a.copy()
    for d in (g, a):
        for c in keys:
            d[c] = d[c].astype(str)
    if g.duplicated(keys).any():
        raise SystemExit(f"duplicate keys in the freeze: {keys}")
    m = g.merge(a.drop_duplicates(keys, keep="last"), on=keys, how="left", suffixes=("", "_a4"), indicator=True)
    missing = int((m._merge == "left_only").sum())
    diff, gap = {}, 0.0
    for c in g.columns:
        if c in keys or c in IGNORED or f"{c}_a4" not in m:
            continue
        x, y = m[c], m[f"{c}_a4"]
        if pd.api.types.is_numeric_dtype(x) and pd.api.types.is_numeric_dtype(y):
            xa, ya = x.to_numpy(float), y.to_numpy(float)
            equal = (xa == ya) | (np.isnan(xa) & np.isnan(ya))
            if (~equal).any():
                gap = max(gap, float(np.nanmax(np.abs(xa - ya))))
        else:
            equal = (x.astype(str) == y.astype(str)).to_numpy()
        equal = equal | (m._merge == "left_only").to_numpy()
        if (~equal).any():
            diff[c] = int((~equal).sum())
    return {"rows_freeze": int(len(g)), "absentes_a4": missing, "columns_differentes": diff, "gap_max": gap,
            "identique": missing == 0 and not diff and len(g) > 0}


def compare(o) -> dict:
    import pandas as pd
    res = {}
    for fg, fa, keys in COMPARISONS:
        g, a = o.freeze / "calcul" / fg, o.a4 / fa
        if not g.exists() or not a.exists():
            res[fg] = {"identique": False, "absent": str(g if not g.exists() else a)}
            continue
        res[fg] = compare_tables(pd.read_csv(g, keep_default_na=False, na_values=[""]),
                                  pd.read_csv(a, keep_default_na=False, na_values=[""]), keys)
    ok = all(r["identique"] for r in res.values())
    _write_json(o.freeze / "comparison-a4.json", {"a4": str(o.a4), "identique": ok, "tables": res})
    for k, r in res.items():
        print(f"{'OK ' if r['identique'] else 'MISMATCH'} {k} : " + json.dumps({x: y for x, y in r.items() if x != 'identique'},
                                                                        ensure_ascii=False))
    print("A4 reproduction:", "IDENTICAL" if ok else "NON IDENTIQUE")
    if not ok:
        sys.exit(1)
    return res


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="command", required=True)
    x = sp.add_parser("a7")
    x.add_argument("--windows", type=Path, required=True, help="folder of the A7 windows-<unit>.csv.gz")
    x.add_argument("--dataset", type=Path, required=True, help="dataset-v3-pub (folds)")
    x.add_argument("--partition", type=Path, default=HERE / "v3" / "partition-pools.json")
    x.add_argument("--output", type=Path, required=True)
    x = sp.add_parser("a8")
    x.add_argument("--dataset", type=Path, required=True, help="dataset-v3-pub (windows/, folds/)")
    x.add_argument("--writes", type=Path, required=True)
    x.add_argument("--partition", type=Path, default=HERE / "v3" / "partition-pools.json")
    x.add_argument("--output", type=Path, required=True)
    x = sp.add_parser("config")
    x.add_argument("--root", type=Path, required=True)
    x.add_argument("--commit", default="")
    x.add_argument("--image", default="")
    x.add_argument("--image-id", default="")
    x.add_argument("--k", type=int, default=None, help="seed number (0-4)")
    x.add_argument("--n-lgbm", type=int, default=None, help="number of expected lgbm_*.joblib")
    x.add_argument("--n-det", type=int, default=None, help="expected number of detectors")
    x = sp.add_parser("comparer")
    x.add_argument("--freeze", type=Path, required=True, help="g0 folder of the freeze")
    x.add_argument("--a4", type=Path, required=True, help="runs/a4/g0")
    o = ap.parse_args(argv)
    {"a7": a7, "a8": a8, "config": config, "comparer": compare}[o.command](o)


if __name__ == "__main__":
    main()
