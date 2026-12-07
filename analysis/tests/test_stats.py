"""Tests of the statistics: cluster bootstrap (stratified weights, weighted AUC, Holm, McNemar) and end-to-end runs."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
A = HERE.parent
MISSING_LIBS = [m for m in ("pandas", "sklearn", "lightgbm", "xgboost", "imblearn", "matplotlib")
          if importlib.util.find_spec(m) is None]

if not MISSING_LIBS:
    import numpy as np
    import pandas as pd
    sys.path.insert(0, str(A))
    sys.path.insert(0, str(HERE))
    import stats as S
    from test_supervised import build
    try:                       # P6.3 fixtures, only needed by the end-to-end test (not in the public release)
        from test_p63 import truths_and_plans
    except ImportError:
        truths_and_plans = None


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class Helpers(unittest.TestCase):
    def test_stratified_weights(self):
        st = np.array(["a"] * 3 + ["b"] * 5 + ["pool"] * 2, dtype=object)
        W = S.weights(st, 500, np.random.default_rng(1))
        self.assertEqual(W.shape, (500, 10))
        for s, m in (("a", 3), ("b", 5), ("pool", 2)):
            self.assertTrue((W[:, st == s].sum(1) == m).all())

    def test_weighted_auc(self):
        from sklearn.metrics import roc_auc_score
        rng = np.random.default_rng(2)
        sD, sB = np.round(rng.normal(1, 1, 40), 1), np.round(rng.normal(0, 1, 50), 1)
        a = S.auc_weighted(sD, sB, np.ones((1, 40)), np.ones((1, 50)))[0]
        b = roc_auc_score(np.r_[np.ones(40), np.zeros(50)], np.r_[sD, sB])
        self.assertAlmostEqual(a, b, places=10)
        w = np.ones((1, 40))
        w[0, 0] = 2
        a2 = S.auc_weighted(sD, sB, w, np.ones((1, 50)))[0]
        b2 = roc_auc_score(np.r_[np.ones(41), np.zeros(50)], np.r_[sD, sD[:1], sB])
        self.assertAlmostEqual(a2, b2, places=10)

    def test_holm_mcnemar(self):
        h = S.holm(pd.Series([0.01, 0.04, 0.03]))
        self.assertEqual([round(v, 4) for v in h], [0.03, 0.06, 0.06])
        self.assertAlmostEqual(S.mcnemar_exact(0, 0), 1.0)
        self.assertAlmostEqual(S.mcnemar_exact(0, 5), 0.0625)

    def test_ci_covers(self):
        """Binomial clusters: the 95 % CI of the rate covers the true value in about 95 % of cases."""
        rng = np.random.default_rng(3)
        covered = 0
        for _ in range(100):
            n = rng.integers(5, 30, 60).astype(float)
            p = np.clip(rng.normal(0.2, 0.08, 60), 0, 1)
            k = rng.binomial(n.astype(int), p).astype(float)
            W = S.weights(np.zeros(60, dtype=object), 400, rng)
            lo, hi = S.ci(S.ratio(W, k, n))
            covered += lo <= 0.2 <= hi
        self.assertGreater(covered, 85)


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
@unittest.skipUnless((A / "p64_clusters.py").exists(), "P6.4 end-to-end test: script not part of the public release")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        build(d)
        truths_and_plans(d)
        cls.d = d
        com = ["--dataset", str(d / "dataset"), "--windows", str(d / "windows")]
        cls.launch = staticmethod(lambda args: cls._launch(args))
        small = ["--n-trees", "20", "--n-trees-setting", "10", "--cap-windows", "200"]
        cls._launch([str(A / "anomaly_detectors.py"), *com, "--output", str(d / "p62"), "--variants", "A",
                     "--detectors", "A=if,ae,lof", "--datasets", "J1,J6", "--folds", "0,1", "--save", "if,ae,lof",
                     "--n-jobs", "2"])
        cls._launch([str(A / "supervised.py"), *com, "--output", str(d / "p61"), "--experiments", "J1,J6",
                     "--folds", "0,1", "--n-jobs", "2", *small])
        cls._launch([str(A / "alert_attribution.py"), *com, "--engine", str(d / "orchestrator"),
                     "--plans", str(d / "plans"), "--p62", str(d / "p62"), "--p61", str(d / "p61"),
                     "--output", str(d / "p63"), "--targets", "P,R"])
        base = ["--dataset", str(d / "dataset"), "--engine", str(d / "orchestrator"), "--plans", str(d / "plans")]
        cls._launch([str(A / "p64_clusters.py"), *base, "--p63", str(d / "p63"), "--p62", str(d / "p62"),
                     "--p61", str(d / "p61"), "--output", str(d / "g")])
        cls.pools = cls._launch([str(A / "p64_pools.py"), *com, "--p61", str(d / "p61"), "--output", str(d / "pools"),
                                 "--folds", "0,1", "--n-jobs", "2", *small])
        cls._launch([str(A / "p64_dependance.py"), *com, "--plans", str(d / "plans"), "--output", str(d / "dep"),
                     "--folds", "0", "--scenarios", "B1,D1", "--vmax", "20", "--step", "5", "--n-jobs", "1", *small])
        cls.stats = cls._launch([str(A / "stats.py"), "--clusters", str(d / "g"), "--p63", str(d / "p63"),
                                 "--pools", str(d / "pools"), "--output", str(d / "s"), "--rep", "200", "--draws", "20"])
        cls._launch([str(A / "p64_figures.py"), "--stats", str(d / "s"), "--p61", str(d / "p61"), "--p63", str(d / "p63"),
                     "--output", str(d / "f")])

    @staticmethod
    def _launch(args, ok=True):
        r = subprocess.run([sys.executable] + args, capture_output=True, text=True)
        if ok and r.returncode:
            raise AssertionError(" ".join(Path(a).name for a in args[:1]) + "\n" + r.stdout[-3000:] + r.stderr[-3000:])
        return r if not ok else r.stdout

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_outputs(self):
        for f in ("g/clusters.csv.gz", "g/actors.csv.gz", "pools/pools-clusters.csv", "dep/dependance.csv",
                  "s/stats-config.csv", "s/stats-pairs.csv", "s/tests-matched.csv", "s/a3-shortcut.csv",
                  "s/a4-cap.csv", "s/a6-drift.csv", "s/table-principal.md",
                  "f/Fig1-shortcut.png", "f/Fig2-B-D-executions.png", "f/Fig3-pairs.png", "f/Fig4-cap-J6.png"):
            self.assertTrue((self.d / f).exists(), f)
        self.assertIn("Main table", self.stats)

    def test_option_c_identical_p61(self):
        a = pd.read_csv(self.d / "pools" / "accord.csv")
        self.assertAlmostEqual(a.accord.min(), 1.0)
        c = pd.read_csv(self.d / "pools" / "comparison-p61.csv")
        self.assertLess(c.gap.max(), 1e-12)
        t = pd.read_csv(self.d / "s" / "a3-shortcut.csv")
        x = t[(t.pool == "pool-R") & (t.measure == "events")].set_index("source")
        self.assertGreater(x.loc["P", "estimate"], 0.5)
        self.assertLess(x.loc["P+R", "estimate"], 0.2)
        self.assertLessEqual(x.loc["P", "ci_low"], x.loc["P", "estimate"])

    def test_consistent_statistics(self):
        s = pd.read_csv(self.d / "s" / "stats-config.csv")
        x = s[s.statistic.isin(["B_execution", "D_execution", "false_alarm_normal", "auc_D_B"])].dropna(subset=["estimate"])
        self.assertTrue(x.estimate.between(0, 1).all())
        self.assertTrue((x.ci_low <= x.estimate + 1e-9).all() and (x.estimate <= x.ci_high + 1e-9).all())
        e = pd.read_csv(self.d / "p63" / "executions.csv.gz", keep_default_na=False)
        k = (e.model == "ae") & (e.dataset == "J6") & (e.source == "P+R") & (e.target == "R") & (e.calibration == "batches")
        expected = e[k & (e.classe == "disguised_attack")].p_at_least_one.mean()
        v = s[(s.model == "ae") & (s.dataset == "J6") & (s.source == "P+R") & (s.target == "R") & (s.calibration == "batches")
              & (s.statistic == "D_execution")].estimate.iloc[0]
        self.assertAlmostEqual(v, expected)

    def test_chunks_without_effect(self):
        """Small reading chunks: no false duplicate, same counts per cluster."""
        d = self.d
        self._launch([str(A / "p64_clusters.py"), "--dataset", str(d / "dataset"), "--engine", str(d / "orchestrator"),
                      "--plans", str(d / "plans"), "--p63", str(d / "p63"), "--p62", str(d / "p62"), "--p61", str(d / "p61"),
                      "--output", str(d / "g-chunks"), "--chunk", "97"])
        k = ["family", "model", "dataset", "source", "target", "calibration", "cluster", "position", "coupe"]
        a = pd.read_csv(d / "g" / "clusters.csv.gz", keep_default_na=False).sort_values(k).reset_index(drop=True)
        b = pd.read_csv(d / "g-chunks" / "clusters.csv.gz", keep_default_na=False).sort_values(k).reset_index(drop=True)
        self.assertEqual(len(a), len(b))
        self.assertTrue(np.allclose(a.alerts, b.alerts) and (a.n == b.n).all())

    def test_duplicate_scores_stop(self):
        d = self.d
        fake = d / "p62-double"
        fake.mkdir(exist_ok=True)
        sc = pd.read_csv(d / "p62" / "scores.csv.gz", keep_default_na=False, dtype={"fold": str})
        pd.concat([sc, sc[(sc.target == "P") & (sc.fold == "0")].head(50)]).to_csv(fake / "scores.csv.gz", index=False)
        (fake / "thresholds.csv").write_text((d / "p62" / "thresholds.csv").read_text())
        r = self._launch([str(A / "p64_clusters.py"), "--dataset", str(d / "dataset"), "--engine", str(d / "orchestrator"),
                          "--plans", str(d / "plans"), "--p63", str(d / "p63"), "--p62", str(fake),
                          "--output", str(d / "g-double")], ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("en double", r.stdout + r.stderr)

    def test_dependence(self):
        d = pd.read_csv(self.d / "dep" / "dependance.csv")
        self.assertEqual(set(d.v), {0.0, 5.0, 10.0, 15.0, 20.0})
        self.assertTrue(d.p_alert.between(0, 1).all())

    def test_duplicates_stop(self):
        e = pd.read_csv(self.d / "p63" / "executions.csv.gz", keep_default_na=False)
        fake = self.d / "p63-double"
        fake.mkdir(exist_ok=True)
        pd.concat([e, e.iloc[:3]]).to_csv(fake / "executions.csv.gz", index=False)
        r = self._launch([str(A / "stats.py"), "--clusters", str(self.d / "g"), "--p63", str(fake),
                          "--output", str(self.d / "s2"), "--rep", "20"], ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("en double", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
