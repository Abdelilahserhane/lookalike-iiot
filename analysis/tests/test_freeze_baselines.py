"""Tests of the serialized freeze models on the fake datasets of the supervised evaluation, A7 and A8."""
from __future__ import annotations

import gzip
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
A = HERE.parent
sys.path.insert(0, str(A))
sys.path.insert(0, str(HERE))
MISSING_LIBS = [m for m in ("pandas", "sklearn", "lightgbm", "xgboost", "imblearn", "joblib")
          if importlib.util.find_spec(m) is None]
SIM = (A.parent / "testbed" / "process" / "sim").exists() or importlib.util.find_spec("model") is not None

if not MISSING_LIBS:
    import numpy as np
    import pandas as pd
    import ids_data as D
    from test_supervised import build


def launch(args, expected=0):
    r = subprocess.run([sys.executable] + [str(x) for x in args], capture_output=True, text=True, timeout=1800)
    if r.returncode != expected:
        raise AssertionError(f"code {r.returncode} (expected {expected})\n" + r.stdout[-3000:] + r.stderr[-3000:])
    return r.stdout


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class ModelsP61P62(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        build(d)
        cls.G = d / "freeze" / "g0"
        base = ["--dataset", d / "dataset", "--windows", d / "windows", "--n-jobs", "2"]
        p61 = [A / "supervised.py", *base, "--experiments", "J1,J6", "--sources", "P+R,P", "--folds", "all",
               "--n-trees", "20", "--n-trees-setting", "10", "--cap-windows", "200", "--save", "lgbm",
               "--seed", "20261107"]
        p62 = [A / "anomaly_detectors.py", *base, "--variants", "A", "--detectors", "A=if,ae,ocsvm,lof",
               "--datasets", "J1,J6", "--sources", "P+R", "--folds", "all", "--save", "if,ae,lof,ocsvm",
               "--seed", "20261108"]
        launch(p61 + ["--output", cls.G / "calcul" / "p61", "--models-dir", cls.G])
        launch(p62 + ["--output", cls.G / "calcul" / "p62", "--models-dir", cls.G])
        cls.R = d / "a4" / "g0"
        launch(p61 + ["--output", cls.R / "p6.1" / "eval"])
        launch(p62 + ["--output", cls.R / "p6.2" / "eval"])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_expected_files(self):
        names = {p.name for p in self.G.iterdir() if p.is_file()}
        lg = {f"lgbm_{e}_{s}_g20261107.joblib" for e in ("J1", "J6") for s in ("P+R", "P")}
        self.assertEqual({n for n in names if n.startswith("lgbm_")}, lg)
        dets = {f"{x}_{j}_P+R_g20261108" for x in ("if", "ae", "ocsvm", "lof") for j in ("J1", "J6")}
        self.assertEqual({n[:-7] for n in names if n.endswith(".joblib") and not n.startswith("lgbm_")}, dets)
        self.assertEqual({n[len("thresholds-"):-5] for n in names if n.startswith("thresholds-")}, dets)
        self.assertFalse([n for n in names if n.endswith(".tmp")])

    def test_metrics_unchanged_by_option(self):
        for g, r in (("p61/metrics.csv", "p6.1/eval/metrics.csv"), ("p61/pools.csv", "p6.1/eval/pools.csv"),
                     ("p62/metrics.csv", "p6.2/eval/metrics.csv")):
            a = pd.read_csv(self.G / "calcul" / g)
            b = pd.read_csv(self.R / r)
            pd.testing.assert_frame_equal(a, b, check_exact=True, obj=g)
        a = pd.read_csv(self.G / "calcul" / "p62/thresholds.csv").drop(columns="duration_s")
        b = pd.read_csv(self.R / "p6.2/eval/thresholds.csv").drop(columns="duration_s")
        pd.testing.assert_frame_equal(a, b, check_exact=True)

    def test_reloaded_lgbm_equals_predictions(self):
        import supervised as P61
        src = D.Sources(self.d / "dataset", self.d / "windows", self.d / "dataset" / "quality")
        pr = pd.read_csv(self.G / "calcul" / "p61" / "predictions.csv.gz", keep_default_na=False)
        for exp in ("J1", "J6"):
            b = src.batches(exp)["P3.5"]
            for s in ("P+R", "P"):
                e = P61.load_lgbm(self.G / f"lgbm_{exp}_{s}_g20261107.joblib")
                self.assertEqual((e["experience"], e["source"], e["etage1"]["name"]), (exp, s, "lgbm"))
                self.assertEqual(e["etage2"]["classes_task"], D.CHANGES)
                pred, score, al = P61.predict_lgbm(e, b.X)
                x = pr[(pr.experience == exp) & (pr.source == s) & (pr.schema == "etages") & (pr.model == "lgbm")
                       & (pr.target == "P3.5")].sort_values("idx")
                self.assertEqual(len(x), len(b))
                np.testing.assert_array_equal(pred, x.pred.to_numpy())
                np.testing.assert_allclose(score.round(5), x.score_alert.to_numpy(), atol=1e-12)
                np.testing.assert_array_equal(al, np.isin(pred, list(D.ALERT)))

    def test_reloaded_detectors_and_thresholds(self):
        import anomaly_detectors as P62
        src = D.Sources(self.d / "dataset", self.d / "windows", self.d / "dataset" / "quality")
        sc = pd.read_csv(self.G / "calcul" / "p62" / "scores.csv.gz", keep_default_na=False)
        su = pd.read_csv(self.G / "calcul" / "p62" / "thresholds.csv")
        for dset in ("J1", "J6"):
            b = src.batches(dset)["P3.5"]
            for det in ("if", "ae", "ocsvm", "lof"):
                base = f"{det}_{dset}_P+R_g20261108"
                m, e = P62.load_detector(self.G / f"{base}.joblib")
                self.assertEqual(e["columns"], list(b.X.columns))
                s = m.score(b.X[e["columns"]].to_numpy(dtype=float))
                x = sc[(sc.detector == det) & (sc.dataset == dset) & (sc.target == "P3.5")].sort_values("idx")
                np.testing.assert_allclose(s, x.score.to_numpy(), rtol=1e-9)
                thresholds = P62.load_thresholds(self.G / f"thresholds-{base}.json")
                self.assertEqual(sorted(thresholds), [0.001, 0.01, 0.05])
                ref = su[(su.detector == det) & (su.dataset == dset) & (su.calibration == "batches")]
                for _, r in ref.iterrows():
                    np.testing.assert_allclose(thresholds[r.rate], (r.threshold, r.q_equality), rtol=1e-14, atol=1e-15)
                al = P62.alert(s, *thresholds[0.01])
                self.assertTrue(((al >= 0) & (al <= 1)).all())

    def test_log_and_config(self):
        import freeze_baselines as GB
        j = [json.loads(x) for x in (self.G / "calcul" / "p61" / "journal.jsonl").read_text().splitlines()]
        self.assertEqual(sum("freeze" in x for x in j), 4)
        self.assertTrue(all(x["freeze"]["rechargement_identique"] for x in j if "freeze" in x))
        launch([A / "freeze_baselines.py", "config", "--root", self.G, "--commit", "abc", "--image", "img", "--k", "0",
                "--n-lgbm", "4", "--n-det", "8"])
        c = json.loads((self.G / "config.json").read_text())
        self.assertEqual(len(c["models"]), 12)
        self.assertEqual(c["seeds"], {"p61": 20261107, "p62": 20261108})
        self.assertEqual(c["files"][f"lgbm_J1_P+R_g20261107.joblib"],
                         GB.sha256(self.G / "lgbm_J1_P+R_g20261107.joblib"))
        self.assertEqual(c["errors"], [])
        cp = self.d / "copie"
        shutil.copytree(self.G, cp)
        (cp / "lgbm_J6_P_g20261107.joblib").unlink()
        out = launch([A / "freeze_baselines.py", "config", "--root", cp, "--n-lgbm", "4", "--n-det", "8"], expected=1)
        self.assertIn("absent : lgbm_J6_P_g20261107.joblib", out)

    def test_compare_a4(self):
        out = launch([A / "freeze_baselines.py", "comparer", "--freeze", self.G, "--a4", self.R])
        self.assertIn("IDENTICAL", out)
        fake = self.d / "a4-false" / "g0"
        shutil.copytree(self.R, fake)
        f = fake / "p6.1" / "eval" / "metrics.csv"
        m = pd.read_csv(f)
        m.loc[(m.fold == "all") & (m.model == "lgbm"), "f1_macro"] += 1e-9
        m.to_csv(f, index=False)
        out = launch([A / "freeze_baselines.py", "comparer", "--freeze", self.G, "--a4", fake], expected=1)
        self.assertIn("NON IDENTIQUE", out)
        self.assertIn("f1_macro", out)


@unittest.skipIf(MISSING_LIBS or not SIM, "missing modules or testbed/process/sim missing")
class BaselineA7(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_process_baseline import simulate
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        simulate(d)
        cls.win = d / "windows"
        for u in ("P4", "P6.0", "pool-P4.1", "pool-P6.0"):
            launch([A / "process_baseline.py", "extract", "--unite", u, "--process-truth", d / "verite", "--repo", d / "depot",
                    "--base", d / "base", "--step", "1", "--hz", "1", "--output", cls.win / f"windows-{u}.csv.gz"])
        cls.S = d / "baselines"
        launch([A / "freeze_baselines.py", "a7", "--windows", cls.win, "--dataset", d / "ds",
                "--partition", d / "partition.json", "--output", cls.S])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_reload_and_threshold(self):
        import freeze_baselines as GB
        import process_baseline as A7
        import anomaly_detectors as P62
        m, e = GB.load_a7(self.S / "a7_observables.joblib")
        self.assertTrue(e["observables"])
        s = json.loads((self.S / "thresholds-a7_observables.json").read_text())
        self.assertEqual((s["rate"], s["fold"]), (0.01, "all"))
        self.assertAlmostEqual(s["fa_calib"], 0.01, delta=0.005)
        class O:
            windows, dataset, partition = self.win, self.d / "ds", self.d / "partition.json"
        data, _ = A7.prepare(O)
        pools = pd.concat([data["pool-P"], data["pool-R"]], ignore_index=True)
        batches = pd.concat([data["P"], data["R"]], ignore_index=True)
        ref = A7.Process(True).fit(pools)
        v, q, _ = P62.threshold(ref.score(batches[A7.normal_outside_change(batches)])[0], A7.RATE)
        self.assertEqual((s["threshold"], s["q_equality"]), (v, q))
        np.testing.assert_array_equal(m.score(batches)[0], ref.score(batches)[0])
        _, names = m.components(pools)
        self.assertFalse(set(names) & A7.COMPONENTS_NON_OBSERVABLES)


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class BaselineA8(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_write_allowlist import build as build_a8
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        build_a8(d)
        launch([A / "write_allowlist.py", "extract", "--modbus", d / "mb", "--instrumentation", d / "instr",
                "--output", d / "write"])
        cls.S = d / "baselines"
        launch([A / "freeze_baselines.py", "a8", "--dataset", d / "ds", "--writes", d / "write",
                "--partition", d / "partition.json", "--output", cls.S])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_lists(self):
        import freeze_baselines as GB
        r = json.loads((self.S / "a8.json").read_text())
        self.assertEqual(set(r["lists"]), {"L2", "L3"})
        for x in r["lists"].values():
            self.assertTrue(x["rechargement_identique"])
            self.assertEqual(x["alerts_normal_training"], 0)
        L2, L3 = GB.load_a8(self.S / "a8_L2.csv"), GB.load_a8(self.S / "a8_L3.csv")
        self.assertEqual(len(L2), len(L3))
        ews = L3[L3.orig_h == "172.30.20.30"]
        self.assertEqual(len(ews), 1)
        self.assertEqual((ews.v_lo.iloc[0], ews.v_hi.iloc[0]), (250.0, 250.0))


if __name__ == "__main__":
    unittest.main()
