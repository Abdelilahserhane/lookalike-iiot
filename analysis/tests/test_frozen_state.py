"""Reading a freeze written with the names of the original code (frozen_state.py).

    python3 -m pytest -q analysis/tests/test_frozen_state.py
"""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
A = HERE.parent
sys.path.insert(0, str(A))
MISSING_LIBS = [m for m in ("numpy", "pandas", "sklearn", "joblib") if importlib.util.find_spec(m) is None]

import frozen_state as FS  # noqa: E402

BACK_KEYS = {v: k for k, v in FS.KEYS.items()}
BACK_VALUES = {v: k for k, v in FS.VALUES.items()}
BACK_FORMATS = {v: k for k, v in FS.FORMATS.items()}


def original_names(obj):
    """Inverse of english_state: the object as the original code wrote it."""
    if isinstance(obj, dict):
        out = {BACK_KEYS.get(k, k) if isinstance(k, str) else k: original_names(v) for k, v in obj.items()}
        if isinstance(out.get("format"), str):
            out["format"] = BACK_FORMATS.get(out["format"], out["format"])
        return out
    if isinstance(obj, list):
        return [original_names(v) for v in obj]
    if isinstance(obj, str):
        return BACK_VALUES.get(obj, obj)
    return obj


class Tables(unittest.TestCase):
    def test_keys_values_and_format(self):
        e = FS.english_state({"format": "p62-detecteur-v1", "seuils": [{"taux": 0.01, "calibration": "lots"}],
                              "parametres": {"algo": "souche"}, "fichiers": {"seuils-if_J1.json": "ab"}})
        self.assertEqual(e, {"format": "p62-detector-v1", "thresholds": [{"rate": 0.01, "calibration": "batches"}],
                             "params": {"algo": "stump"}, "files": {"seuils-if_J1.json": "ab"}})

    def test_idempotent(self):
        e = FS.english_state({"seuils": [{"seuil": 1.0}], "env": {("m_niveau", 3): (0.0, 1.0)}})
        self.assertEqual(FS.english_state(e), e)
        self.assertIn(("m_level", 3), e["env"])

    def test_tables_are_one_to_one(self):
        self.assertEqual(len(set(FS.VALUES.values())), len(FS.VALUES))
        clash = {v for v in FS.KEYS.values() if v in FS.KEYS}
        self.assertFalse(clash)

    @unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
    def test_window_columns_of_a_model(self):
        import ids_data as D
        back = {v: k for k, v in FS.COLUMNS.items()}
        self.assertEqual(len(back), len(FS.COLUMNS))
        public = set().union(*(getattr(D, n) for n in ("J1", "J4", "J4P", "J5", "J6", "J6V3")))
        self.assertLessEqual(set(FS.COLUMNS.values()), public)
        for n in ("J1", "J6", "J6V3"):
            frozen = {"colonnes": [back.get(c, c) for c in getattr(D, n)], "jeu": n}
            e = FS.english_state(frozen)
            self.assertEqual(e["columns"], list(getattr(D, n)), n)
            self.assertEqual(FS.english_state(e), e)
        self.assertEqual(FS.english_state({"colonnes": ("mb_requetes", 3)})["columns"], ("mb_requests", 3))

    def test_frozen_file_name(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "seuils-if_J1_P+R_g1.json"
            f.write_text("{}")
            self.assertEqual(FS.frozen_file(Path(d) / "thresholds-if_J1_P+R_g1.json"), f)
            self.assertEqual(FS.frozen_file(Path(d) / "other.json"), Path(d) / "other.json")


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class OriginalFreeze(unittest.TestCase):
    def test_detector_and_thresholds(self):
        import joblib
        import numpy as np
        import anomaly_detectors as P62
        rng = np.random.default_rng(1)
        X = np.abs(rng.normal(0, 1, (400, 5)))
        for algo in ("if", "stump"):
            m = P62.Detector(algo, 0).fit(X)
            state = P62.state_detector(m, [f"c{i}" for i in range(5)], detector=algo, dataset="J1", source="P+R", seed=0)
            with tempfile.TemporaryDirectory() as d:
                d = Path(d)
                joblib.dump(original_names(state), d / f"{algo}.joblib")
                (d / f"seuils-{algo}.json").write_text(json.dumps(original_names(
                    {"format": P62.FORMAT_DET, "thresholds": [{"rate": 0.01, "threshold": 2.5, "q_equality": 0.25,
                                                                "calibration": "batches"}]})))
                m2, e = P62.load_detector(d / f"{algo}.joblib")
                self.assertTrue(np.array_equal(m.score(X), m2.score(X)))
                self.assertEqual(e["dataset"], "J1")
                self.assertEqual(P62.load_thresholds(d / f"thresholds-{algo}.json"), {0.01: (2.5, 0.25)})

    def test_allowlist(self):
        import freeze_baselines as GB
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a8_L2.csv"
            f.write_text("zone,orig_h,resp_h,fc,adresse,quantite,v_lo,v_hi\n"
                         "terrain,172.30.20.30,172.30.10.11,6,1,,0.0,10.0\n")
            a = GB.load_a8(f)
            self.assertEqual(a.iloc[0][["zone", "address", "quantity"]].tolist(), ["field", "1", ""])


if __name__ == "__main__":
    unittest.main()
