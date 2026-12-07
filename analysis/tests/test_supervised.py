"""Tests of the supervised evaluation on a fake dataset that contains the "short flow = attack" shortcut."""
from __future__ import annotations

import gzip
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
A = HERE.parent
MISSING_LIBS = [m for m in ("pandas", "sklearn", "lightgbm", "xgboost", "imblearn")
          if importlib.util.find_spec(m) is None]

if not MISSING_LIBS:
    import numpy as np
    import pandas as pd
    sys.path.insert(0, str(A))
    import ids_data as D

T0 = 1_792_000_000_000
SCEN = {"legit_change": "B1", "attack": "C1", "disguised_attack": "D1"}


def iso(ms: float) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fake_batch(rng, regime: str, n_exec: int = 10, by_exec: int = 30, n_background: int = 300,
             suffix: str = "", normal_only: bool = False, t0: float = T0) -> pd.DataFrame:
    lines = []
    def line(cl, eid, t):
        short = cl != "normal" or regime == "R"
        r = {c: rng.normal(5, 1) for c in D.J1}
        r.update(protocol=6, capture_file="f.pcap", src_ip=f"172.30.20.{rng.integers(2, 250)}",
                 dst_ip="172.30.10.11", src_port=int(rng.integers(1024, 65000)), dst_port=502,
                 transit=0, bidirectional_first_seen_ms=t, bidirectional_last_seen_ms=t + 1000,
                 **{"class": cl}, execution_id=eid, scenario=SCEN.get(cl, "B1" if eid else ""),
                 phase="active" if cl != "normal" else ("pre" if eid else ""))
        for d in D.DIRS:
            r[f"{d}_duration_ms"] = rng.normal(200, 20) if short else rng.normal(300_000, 1000)
            r[f"{d}_packets"] = rng.normal(12, 1) if short else rng.normal(1800, 50)
            r[f"{d}_max_ps"] = {"normal": 80, "legit_change": 120, "attack": 200,
                                "disguised_attack": 160}[cl] + rng.normal(0, 25)
        return r
    t = t0
    if not normal_only:
        for k in range(n_exec):
            for cl in D.CHANGES:
                eid = f"{SCEN[cl]}-{k:03d}{suffix}"
                for _ in range(by_exec):
                    lines.append(line(cl, eid, t)); t += 1000
                for _ in range(by_exec // 3):
                    lines.append(line("normal", eid, t)); t += 1000
    for _ in range(n_background):
        lines.append(line("normal", "", t)); t += 60_000
    df = pd.DataFrame(lines)
    df.insert(1, "id", range(len(df)))
    return df


def fake_split(df: pd.DataFrame, batch: str, ref: dict | None = None) -> pd.DataFrame:
    g = np.where(df["execution_id"] != "", df["execution_id"],
                 "pool-" + batch + "-" + (df["bidirectional_first_seen_ms"] // 3_600_000 * 3_600_000)
                 .map(iso))
    uniq = sorted(set(g))
    fold = {u: (ref.get(u.removesuffix("-R"), i % 5) if ref else i % 5) for i, u in enumerate(uniq)}
    return pd.DataFrame({"row": range(len(df)), "capture_file": df["capture_file"], "id": df["id"],
                         "group": g, "fold": [fold[x] for x in g]})


def fake_windows(batch: pd.DataFrame, regime: str, rng) -> pd.DataFrame:
    """One window per flow, mb_* depending on the class only, cx_* depending on the regime."""
    r = pd.DataFrame({"start_ms": batch["bidirectional_first_seen_ms"].astype(int),
                      "end_ms": batch["bidirectional_first_seen_ms"].astype(int) + 10_000,
                      "zone": "supervision", "orig_h": batch["src_ip"], "resp_h": batch["dst_ip"],
                      "has_modbus": 1, "spans_boundary": 0, "class": batch["class"], "scenario": batch["scenario"],
                      "execution_id": batch["execution_id"], "phase": batch["phase"], "baseline_id": 1,
                      "difficulty": "", "ticket_id": "", "involves_actor": batch["involves_actor"],
                      "label_rule": "contained"})
    code = batch["class"].map({"normal": 0, "legit_change": 1, "attack": 2, "disguised_attack": 3})
    for c in D.J4:
        r[c] = rng.normal(0, 1, len(r))
    r["mb_writes"] = code + rng.normal(0, 0.2, len(r))
    r["mb_share_fc16"] = (code == 3) * 0.5 + rng.normal(0, 0.05, len(r))
    for c in D.CX:
        r[c] = (10 if regime == "R" else 1) + rng.normal(0, 0.5, len(r))
    return r


def build(d: Path) -> None:
    rng = np.random.default_rng(1)
    ds, q, fe = d / "dataset", d / "dataset" / "quality", d / "windows"
    for x in (q / "p6.0", fe):
        x.mkdir(parents=True, exist_ok=True)
    p4 = fake_batch(rng, "P")
    p6 = fake_batch(rng, "R", suffix="-R", t0=T0 + 10 * 86_400_000)
    p35 = fake_batch(rng, "P", n_exec=3, t0=T0 - 5 * 86_400_000)
    f41 = fake_batch(rng, "P", normal_only=True, n_background=400, t0=T0 - 20 * 86_400_000)
    f60 = fake_batch(rng, "R", normal_only=True, n_background=400, t0=T0 + 20 * 86_400_000)
    for batch in (p4, p6, p35):
        batch["involves_actor"] = np.where(batch["class"] == "normal", "",
                                          np.where(rng.random(len(batch)) < 0.5, "1", "0"))
    for batch in (f41, f60):
        batch["involves_actor"] = ""
    for name, batch in (("batch-P4", p4), ("batch-P3.5", p35)):
        batch.drop(columns="involves_actor").to_csv(ds / f"{name.replace('batch-', 'flows-')}.csv", index=False)
        batch[["id", "capture_file", "involves_actor"]].assign(row=range(len(batch))) \
            .to_csv(ds / f"{name}.involved.csv", index=False)
    p6.to_csv(ds / "flows-P6.0.csv", index=False)
    f41.to_csv(ds / "flows-pool-P4.1.csv", index=False)
    f60.to_csv(ds / "flows-pool-P6.0.csv", index=False)
    s4 = fake_split(p4, "batch-P4")
    s4.to_csv(q / "folds-P4.csv", index=False)
    ref = dict(zip(s4["group"], s4["fold"]))
    fake_split(p6, "batch-P6.0", ref).to_csv(q / "p6.0" / "folds-P6.0-paired.csv", index=False)
    for name, batch, reg in (("batch-P4", p4, "P"), ("batch-P6.0", p6, "R"), ("batch-P3.5", p35, "P"),
                          ("pool-P4.1", f41, "P"), ("pool-P6.0", f60, "R")):
        with gzip.open(fe / f"windows-{name}.label.csv.gz", "wt", newline="") as fh:
            fake_windows(batch, reg, rng).to_csv(fh, index=False)


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class Evaluator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        build(d)
        cls.output = d / "eval"
        r = subprocess.run([sys.executable, str(A / "supervised.py"), "--dataset", str(d / "dataset"),
                            "--windows", str(d / "windows"), "--output", str(cls.output),
                            "--experiments", "J1,J1-window,J2,J5,J6,stump-duration", "--folds", "0,1,all",
                            "--n-jobs", "2", "--n-trees", "20", "--n-trees-setting", "10",
                            "--cap-windows", "200"],
                           capture_output=True, text=True)
        if r.returncode:
            raise AssertionError(r.stdout + r.stderr)
        cls.m = pd.read_csv(cls.output / "metrics.csv")
        cls.p = pd.read_csv(cls.output / "pools.csv")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def fa_pool(self, exp, source, pool, model="lgbm", col="non_normal"):
        x = self.p[(self.p.experience == exp) & (self.p.source == source) & (self.p.target == pool)
                   & (self.p.model == model) & (self.p.schema == "etages") & (self.p.fold != "all")]
        return x[col].mean()

    def test_outputs(self):
        for f in ("metrics.csv", "pools.csv", "predictions.csv.gz", "journal.jsonl", "config.json"):
            self.assertTrue((self.output / f).exists(), f)
        self.assertEqual(set(self.m.target), {"P", "R", "P3.5"})
        self.assertEqual(set(self.m["mode"]), {"window", "strict"})
        j1 = self.m[(self.m.experience == "J1") & (self.m.source == "P")]
        self.assertTrue({"rf", "et", "xgb", "lgbm", "vote", "stacking"} <= set(j1.model))
        self.assertTrue({"etages", "plat"} <= set(j1.schema))

    def test_shortcut_detected_then_removed(self):
        j1 = self.fa_pool("J1", "P", "pool-R")
        j2 = self.fa_pool("J2", "P", "pool-R")
        intra = self.fa_pool("J1", "R", "pool-R")
        self.assertGreater(j1, 0.5, "P→R J1 would take the short normal of R for events")
        self.assertLess(j2, 0.2, "without connection counters, no more shortcut")
        self.assertLess(intra, 0.2)
        x = self.p[(self.p.experience == "J1") & (self.p.source == "P") & (self.p.target == "pool-R")]
        self.assertGreater(x["det_part_short"].dropna().mean(), 0.9)

    def test_windows_and_stub(self):
        self.assertLess(self.fa_pool("J5", "P", "pool-R"), 0.2)
        s = self.p[(self.p.experience == "stump-duration") & (self.p.source == "P")
                   & (self.p.target == "pool-R") & (self.p.fold != "all")]
        self.assertGreater(s["non_normal"].mean(), 0.5)

    def test_aligned_columns(self):
        import supervised as E
        self.assertEqual(list(self.m.columns), E.COLS_METRICS)
        self.assertEqual(list(self.p.columns), E.COLS_POOLS)
        j5 = self.p[self.p.experience == "J5"]
        self.assertTrue(j5["det_duration_med_ms"].isna().all())
        self.assertTrue(j5["non_normal"].between(0, 1).all())
        j1 = self.p[(self.p.experience == "J1") & (self.p.target == "pool-R") & (self.p.source == "P")]
        self.assertTrue((j1["det_duration_med_ms"] < 1000).all())
        self.assertTrue(self.m["experience"].isin(["J1", "J1-window", "J2", "J5", "J6", "stump-duration"]).all())

    def test_strict_training_by_default(self):
        import json
        j = [json.loads(x) for x in (self.output / "journal.jsonl").read_text().splitlines()]
        n = {(r["experience"], r["source"], r["fold"]): r["n_app"] for r in j}
        for src in ("P", "R", "P+R"):
            self.assertLess(n[("J1", src, "0")], n[("J1-window", src, "0")])

    @unittest.skipUnless((A / "p61_figures.py").exists(), "P6.1 figures: script not part of the public release")
    def test_figures(self):
        output = self.output.parent / "figures"
        r = subprocess.run([sys.executable, str(A / "p61_figures.py"), "--eval", str(self.output),
                            "--adversarial", str(self.output / "absent.csv"), "--output", str(output)],
                           capture_output=True, text=True)
        if r.returncode:
            raise AssertionError(r.stdout + r.stderr)
        for f in ("F1-shortcut", "F2-transfert", "F4-scenarios"):
            self.assertTrue((output / f"{f}.png").stat().st_size > 10_000, f)
            self.assertTrue((output / f"{f}.csv").exists(), f)

    def test_summary(self):
        r = subprocess.run([sys.executable, str(A / "eval_summary.py"), str(self.output)],
                           capture_output=True, text=True)
        if r.returncode:
            raise AssertionError(r.stdout + r.stderr)
        for t in ("T1", "T2", "T3", "T4", "T5"):
            self.assertIn(f"## {t}", r.stdout)
        self.assertIn("stump", r.stdout)

    def test_strict_reduces_test(self):
        m = self.m[(self.m.experience == "J1") & (self.m.model == "lgbm") & (self.m.target == "P")
                   & (self.m.source == "P") & (self.m.schema == "etages")]
        n = m.groupby("mode")["n"].sum()
        self.assertLess(n["strict"], n["window"])


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
@unittest.skipUnless((A / "p61_adversarial.py").exists(), "P6.1 adversarial validation: script not part of the public release")
class Adversarial(unittest.TestCase):
    def test_controlled_ablation(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            build(d)
            r = subprocess.run([sys.executable, str(A / "p61_adversarial.py"), "--dataset", str(d / "dataset"),
                                "--windows", str(d / "windows"), "--output", str(d / "adv"),
                                "--datasets", "J1,J2,J4,J4+", "--n-trees", "30"], capture_output=True, text=True)
            if r.returncode:
                raise AssertionError(r.stdout + r.stderr)
            a = pd.read_csv(d / "adv" / "adversarial-J1_J2_J4_J4p.csv").set_index(["dataset", "comparison"])["auc_moy"]
        self.assertGreater(a[("J1", "pools")], 0.9)
        self.assertLess(a[("J2", "pools")], 0.65)
        self.assertLess(a[("J4", "batch-normal")], 0.65)
        self.assertGreater(a[("J4+", "pools")], 0.9)

    def test_greedy(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            build(d)
            r = subprocess.run([sys.executable, str(A / "p61_adversarial.py"), "--dataset", str(d / "dataset"),
                                "--windows", str(d / "windows"), "--output", str(d / "adv"),
                                "--glouton", "J4+", "--n-trees", "30"], capture_output=True, text=True)
            if r.returncode:
                raise AssertionError(r.stdout + r.stderr)
            g = pd.read_csv(d / "adv" / "adversarial-glouton-J4+.csv")
        end = g.iloc[-1]
        self.assertLessEqual(end["auc_pools"], 0.60)
        self.assertFalse(any(c in str(end["remaining"]).split() for c in D.CX))
        self.assertIn("mb_writes", str(end["remaining"]).split())
