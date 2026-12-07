"""Tests of the anomaly detectors on the fake dataset of the supervised evaluation."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
A = HERE.parent
MISSING_LIBS = [m for m in ("pandas", "sklearn") if importlib.util.find_spec(m) is None]

if not MISSING_LIBS:
    import numpy as np
    import pandas as pd
    sys.path.insert(0, str(A))
    sys.path.insert(0, str(HERE))
    import ids_data as D
    import anomaly_detectors as E
    from test_supervised import build


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class Split(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        build(d)
        cls.d = d
        cls.src = D.Sources(d / "dataset", d / "windows", d / "dataset" / "quality")
        cls.batches = cls.src.batches("J1")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @staticmethod
    def keys(b):
        return set(zip(b.group, b.X.iloc[:, 1].round(6), b.X.iloc[:, 2].round(6)))

    def test_disjoint_without_event(self):
        for v in ("A", "B"):
            for s in ("P", "R", "P+R"):
                for k in (0, 3):
                    dec = E.split(self.batches, v, s, k, 7)
                    cal = dec.calib["batches"]
                    self.assertEqual(set(dec.calib), {"batches", "pool"} if v == "A" else {"batches"})
                    self.assertTrue((dec.app.y == "normal").all() and (cal.y == "normal").all())
                    self.assertTrue(len(dec.app) and len(cal))
                    self.assertFalse((cal.fold == k).any(), (v, s, k))
                    if v == "B":
                        self.assertFalse((dec.app.fold == k).any())
                        self.assertFalse(set(dec.app.group) & set(cal.group))
                    else:
                        cp = dec.calib["pool"]
                        self.assertTrue((E.fold_pool(cp) == k).all())
                        self.assertFalse(set(cp.group) & set(dec.app.group))
                        self.assertTrue(all(str(g).startswith("pool-") for g in dec.app.group))
                        self.assertFalse((E.fold_pool(dec.app) == k).any())
                    for c, (b, portion) in dec.targets.items():
                        if c in ("P", "R"):
                            self.assertTrue((b.fold == k).all())
                        elif v == "A" and c[-1] in s:
                            self.assertEqual(portion, f"blocks{k}")
                            self.assertFalse(set(b.group) & set(dec.app.group))
                        else:
                            self.assertEqual(portion, "entier")

    def test_all_tested_p35(self):
        dec = E.split(self.batches, "A", "P", "all", 7)
        self.assertEqual(list(dec.targets), ["P3.5"])

    def test_threshold_and_preprocessing(self):
        rng = np.random.default_rng(0)
        s = rng.normal(size=10_000)
        for t in (0.001, 0.01, 0.05):
            v, q, _ = E.threshold(s, t)
            self.assertAlmostEqual(E.alert(s, v, q).mean(), t, places=4)
        p = np.r_[rng.uniform(0, 0.6, 9600), np.full(400, 0.67353)]
        v, q, part = E.threshold(p, 0.01)
        self.assertEqual(v, 0.67353)
        self.assertAlmostEqual(part, 0.04)
        self.assertAlmostEqual(q, 0.25)
        self.assertEqual((p > v).mean(), 0.0)
        self.assertAlmostEqual(E.alert(p, v, q).mean(), 0.01)
        r = E.measures(np.array(["normal"] * 4 + ["attack"] * 2), np.array([0.1, 0.2, 0.67353, 0.67353, 0.67353, 0.9]),
                      np.array([""] * 4 + ["1"] * 2), "strict", v, q)
        self.assertAlmostEqual(r["false_alarm_normal"], 0.125)
        self.assertAlmostEqual(r["rappel_attack"], 0.625)
        X = rng.normal(5, 1, (200, 3))
        X[:10, 1] = D.MISSING
        p = E.Preprocessing().fit(X)
        Z = p.transform(np.vstack([X, [[1e12, D.MISSING, -1e12]]]))
        self.assertEqual(Z.shape[1], 4)
        self.assertTrue(np.isfinite(Z).all() and np.abs(Z).max() <= 50)
        self.assertEqual(Z[-1, 3], 1.0)


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        build(d)
        cls.output = d / "output"
        cmd = [sys.executable, str(A / "anomaly_detectors.py"), "--dataset", str(d / "dataset"),
               "--windows", str(d / "windows"), "--output", str(cls.output),
               "--variants", "A,B", "--detectors", "A=if,ocsvm,lof,ae,stump;B=if",
               "--datasets", "J1,J4+", "--sources", "P,P+R", "--folds", "0,1,all", "--n-jobs", "2"]
        cls.r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_execution(self):
        self.assertEqual(self.r.returncode, 0, self.r.stderr[-3000:])
        for f in ("metrics.csv", "pools.csv", "thresholds.csv", "scores.csv.gz", "config.json"):
            self.assertTrue((self.output / f).exists(), f)

    def test_fixed_columns(self):
        for f, cols in (("metrics.csv", E.COLS_METRICS), ("pools.csv", E.COLS_POOLS),
                        ("thresholds.csv", E.COLS_THRESHOLDS)):
            self.assertEqual(list(pd.read_csv(self.output / f, nrows=0).columns), cols)

    def test_false_alarms_calibration(self):
        s = pd.read_csv(self.output / "thresholds.csv")
        self.assertTrue(((s.fa_calib - s.rate).abs() < 1e-9).all())
        self.assertEqual(set(s[s.variant == "A"].calibration), {"batches", "pool"})
        self.assertEqual(set(s[s.variant == "B"].calibration), {"batches"})
        self.assertFalse(((s.calibration == "pool") & (s.fold == "all")).any())
        self.assertEqual(set(s.detector), {"if", "ocsvm", "lof", "ae", "stump"})
        self.assertFalse(((s.detector == "stump") & (s.dataset != "J1")).any())

    def test_flow_shortcut(self):
        m = pd.read_csv(self.output / "metrics.csv", dtype={"fold": str})
        m = m[(m.variant == "A") & (m.dataset == "J1") & (m["mode"] == "strict") & (m.rate == 0.01)
              & (m.target == "R") & (m.calibration == "batches")]
        for det in ("if", "stump"):
            p = m[(m.detector == det) & (m.source == "P")].false_alarm_normal.mean()
            pr = m[(m.detector == det) & (m.source == "P+R")].false_alarm_normal.mean()
            self.assertGreater(p, 0.6, det)
            self.assertLess(pr, 0.2, det)
        p = pd.read_csv(self.output / "pools.csv", dtype={"fold": str})
        q = p[(p.variant == "A") & (p.dataset == "J1") & (p.detector == "if") & (p.source == "P")
              & (p.target == "pool-R") & (p.rate == 0.01) & (p.calibration == "batches")]
        self.assertFalse(((p.calibration == "pool") & (p.source == "P") & (p.target == "pool-P")).any())
        self.assertTrue((q.part == "entier").all() and q.fa.mean() > 0.6)
        self.assertLess(q.alert_duration_med_ms.median(), 1000)

    def test_attacks_detected(self):
        m = pd.read_csv(self.output / "metrics.csv", dtype={"fold": str})
        m = m[(m.variant == "A") & (m.source == "P") & (m.target == "P") & (m["mode"] == "strict")
              & (m.calibration == "batches")
              & (m.detector == "if") & (m.dataset == "J1")]
        self.assertGreater(m.auc_normal_cd.mean(), 0.9)


if __name__ == "__main__":
    unittest.main()
