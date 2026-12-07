"""Exploratory false alarm analysis on fake data (models in the freeze format)."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
MISSING_LIBS = [m for m in ("pandas", "sklearn", "lightgbm", "joblib", "scipy") if importlib.util.find_spec(m) is None]
if not MISSING_LIBS:
    import numpy as np
    import pandas as pd
    import false_alarm_drift as RB
    import test_confirmatory_eval as T1


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class Drift(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        rng = np.random.default_rng(11)
        cls.cv3, _, _ = T1.build_batch(d, rng)
        cls.freeze = T1.build_freeze(d, rng)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def dev(self, o, dset):
        """Fake development normal: the cv3 normal shifted by +1 on the first feature for R."""
        g = RB.load_cv3(o, dset)
        Xp, bp = g["cv3-P"]
        Xr, br = g["cv3-R"]
        Xr = Xr.copy()
        Xr.iloc[:, 0] = Xr.iloc[:, 0] + 1.0
        return {"dev-batches-P": (Xp, bp), "dev-batches-R": (Xr, br), "dev-pools-P": (Xp, bp), "dev-pools-R": (Xr, br)}

    def test_evaluate(self):
        s = self.d / "rc1b"
        a = ["evaluate", "--cv3", str(self.cv3), "--freeze", str(self.freeze), "--dataset-dev", str(self.d / "dev"),
             "--output", str(s), "--n", "5000"]
        with mock.patch.object(RB, "load_dev", self.dev):
            RB.main(a)
            for f in ("profiles.csv", "ks.csv", "z.csv", "ae.csv", "lgbm.csv", "rate.csv", "rates.csv", "summary.md",
                      "preprocessings.json", "journal.json"):
                self.assertTrue((s / f).exists(), f)
            ks = pd.read_csv(s / "ks.csv")
            same = ks[(ks.group == "cv3-P") & (ks.reference == "dev-batches-P")]
            self.assertTrue((same.ks.abs() < 1e-12).all())
            r = ks[(ks.group == "cv3-R") & (ks.reference == "dev-batches-R")]
            self.assertGreater(r.ks.iloc[0], 0.2)
            ae = pd.read_csv(s / "ae.csv")
            for (j, g), x in ae.groupby(["dataset", "group"]):
                self.assertAlmostEqual(x.part_error.sum(), 1.0, places=6)
            t = pd.read_csv(s / "rate.csv")
            self.assertEqual(set(t.model), {"ae_J1", "ae_J6", "ocsvm_J6", "if_J6", "lof_J6", "lgbm_J1", "lgbm_J6"})
            self.assertIn("(base)", set(pd.read_csv(s / "lgbm.csv").variable))
            with self.assertRaises(SystemExit):
                RB.main(a)

    def test_md(self):
        self.assertIn("| a | b |", RB.md(pd.DataFrame({"a": [1], "b": [float("nan")]}), False))


if __name__ == "__main__":
    unittest.main()
