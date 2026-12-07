"""Tests of the false alarms per day: measurement block hours, episodes, alerts per day, complete pool without instrumentation, end to end."""
from __future__ import annotations

import csv
import gzip
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
A = HERE.parent
sys.path.insert(0, str(A))
sys.path.insert(0, str(HERE))
MISSING_LIBS = [m for m in ("pandas", "sklearn", "lightgbm", "xgboost", "imblearn") if importlib.util.find_spec(m) is None]

if not MISSING_LIBS:
    import pandas as pd
    import false_alarms as A6
    from test_supervised import build


def launch(args):
    r = subprocess.run([sys.executable] + [str(x) for x in args], capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(Path(str(args[0])).name + "\n" + r.stdout[-3000:] + r.stderr[-3000:])
    return r.stdout


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class Helpers(unittest.TestCase):
    @unittest.skipUnless((A.parent / "plans").is_dir(), "plans/ missing (image: mount plans on /opt/plans)")
    def test_partition_hours(self):
        h = A6.hours_partition(A / "v3" / "partition-pools.json", A.parent / "plans", "pool-P4.1")
        self.assertEqual(len(h), 113)
        self.assertTrue(all(0 < x <= 1 for x in h.values()))
        r = A6.hours_partition(A / "v3" / "partition-pools.json", A.parent / "plans", "pool-P6.0")
        self.assertGreater(len(r), 20)
        self.assertLess(sum(r.values()), 48)

    def test_episodes(self):
        t = [0, 60_000, 400_000, 3_700_000, 3_700_001]
        self.assertEqual(list(A6.episodes(t)), [0, 400_000, 3_700_000])
        self.assertEqual(len(A6.episodes([])), 0)

    def test_summary_per_day(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            pd.DataFrame([dict(model="ae", dataset="J6", target="pool-P", domain="all", fold=0, block=10, n=100,
                               alerts=2.0, alerts_drawn=2),
                          dict(model="ae", dataset="J6", target="pool-P", domain="all", fold=1, block=11, n=100,
                               alerts=0.5, alerts_drawn=0)]).to_csv(d / "fa-blocks.csv", index=False)
            pd.DataFrame([dict(target="pool-P", block=10, hours=1.0), dict(target="pool-P", block=11, hours=0.5),
                          dict(target="pool-P", block=12, hours=1.0)]).to_csv(d / "blocks.csv", index=False)
            pd.DataFrame([dict(model="ae", dataset="J6", target="pool-P", domain="all", t_ms=10 * 3_600_000 + k)
                          for k in (0, 1000)]).to_csv(d / "alerts.csv.gz", index=False)
            r = A6.summarise(Namespace(output=d, rep=200, seed_bootstrap=1)).iloc[0]
            self.assertAlmostEqual(r.alerts_day, 24 * 2.5 / 2.5)
            self.assertAlmostEqual(r.episodes_day, 24 * 1 / 2.5)
            self.assertAlmostEqual(r.rows_day, 24 * 200 / 2.5)
            self.assertAlmostEqual(r.part_hours_without_alert, 2 / 3)
            self.assertLessEqual(r.alerts_day_ci_low, r.alerts_day_ci_high)
            self.assertTrue((d / "table-a6.md").exists())


def Namespace(**k):
    from argparse import Namespace as N
    return N(**k)


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class FullPool(unittest.TestCase):
    def test_chunked_loader_equals_load_flows(self):
        import numpy as np
        import ids_data as D
        from test_supervised import fake_batch
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "c.csv"
            x = fake_batch(np.random.default_rng(3), "R", normal_only=True, n_background=250)
            x.loc[3, "bidirectional_max_ps"] = np.nan
            x.loc[4, "transit"] = 1
            x.to_csv(f, index=False)
            ref = D.load_flows(f, "r", "R", "J1")
            b, read, gap = A6.load_pool_complete(f, None, chunk=37)
            self.assertEqual((read, gap, len(b)), (250, 0, len(ref)))
            self.assertTrue(np.array_equal(b.X.to_numpy(), ref.X.to_numpy()))
            self.assertEqual(list(b.group), list(ref.group))
            self.assertTrue(np.array_equal(b.brut["t_start_ms"], ref.brut["t_start_ms"]))
            bl = (ref.brut["t_start_ms"] // D.BLOCK_MS).astype(int)
            roles = {int(k): ("measure" if k % 2 else "selection") for k in set(bl)}
            b2, _, e2 = A6.load_pool_complete(f, roles, chunk=37)
            self.assertEqual(len(b2) + e2, len(ref))
            self.assertTrue(all(int(g[5:]) % 2 for g in b2.group))

    def test_instrumentation_retiree(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            ins = d / "ins"
            ins.mkdir()
            with (ins / "windows-instrumentation.csv").open("w", newline="") as h:
                w = csv.writer(h)
                w.writerow(["journal", "execution_id", "nature", "d_ms", "f_ms"])
                w.writerow(["j", "B1-000", "signature_before", 1000, 2000])
            with gzip.open(ins / "pool-P6.0.connections.csv.gz", "wt", newline="") as h:
                w = csv.writer(h)
                w.writerow(["zone", "cx", "orig_h", "orig_p", "resp_h", "resp_p", "start", "execution_id", "nature"])
                w.writerow(["field", "c1", "172.30.20.22", "40000", "172.30.10.11", "502", "1.5", "B1-000", "x"])
            cols = ["src_ip", "src_port", "dst_ip", "dst_port", "bidirectional_first_seen_ms", "class"]
            with (d / "complete.csv").open("w", newline="") as h:
                w = csv.writer(h)
                w.writerow(cols)
                w.writerow(["172.30.20.22", "40000", "172.30.10.11", "502", "1500", "normal"])
                w.writerow(["172.30.20.22", "40001", "172.30.10.11", "502", "1800", "normal"])
                w.writerow(["172.30.20.30", "40002", "172.30.10.11", "502", "1500", "normal"])
            out = launch([A / "false_alarms.py", "pool-complete", "--complete", d / "complete.csv",
                          "--instrumentation", ins, "--output", d / "without.csv"])
            b = json.loads((d / "without.summary.json").read_text())
            self.assertEqual((b["source_rows"], b["rows_gardees"]), (3, 1))
            self.assertEqual((b["instrumentation_connection"], b["instrumentation_temps"]), (1, 1))
            self.assertIn("sha256", out)


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
@unittest.skipUnless((A / "p64_pools.py").exists(), "reproduction of the P6.4 pools: script not part of the public release")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        build(d)
        com = ["--dataset", d / "dataset", "--windows", d / "windows"]
        small = ["--n-trees", "20", "--n-trees-setting", "10", "--cap-windows", "200"]
        ref = d / "ref"
        launch([A / "anomaly_detectors.py", *com, "--output", ref / "p6.2" / "eval", "--variants", "A",
                "--detectors", "A=if,ae,lof,ocsvm", "--datasets", "J1,J6", "--sources", "P+R", "--folds", "0,1",
                "--save", "", "--n-jobs", "2"])
        launch([A / "supervised.py", *com, "--output", ref / "p6.1" / "eval", "--experiments", "J1,J6",
                "--folds", "0,1", "--n-jobs", "2", *small])
        launch([A / "p64_pools.py", *com, "--output", ref / "p6.4" / "pools", "--folds", "0,1", "--n-jobs", "2", *small])
        f = pd.read_csv(d / "dataset" / "flows-pool-P6.0.csv")
        c = pd.concat([f, f.assign(id=f["id"] + 100_000, bidirectional_first_seen_ms=f.bidirectional_first_seen_ms + 1)])
        c.to_csv(d / "complete.csv", index=False)
        cls.output = d / "a6"
        cls.calc = launch([A / "false_alarms.py", "compute", *com, "--pool-r-complete", d / "complete.csv",
                           "--ref-a4", ref, "--output", cls.output, "--folds", "0,1", "--n-jobs", "2", *small])
        cls.res = launch([A / "false_alarms.py", "resumer", "--output", cls.output, "--rep", "300"])
        cls.d = d

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_reproduction_checks(self):
        c = pd.read_csv(self.output / "checks.csv")
        self.assertTrue(c.compliant.all(), c.to_string())
        names = " ".join(c.check)
        for x in ("pools.csv de P6.2", "predictions.csv.gz de P6.1", "P6.4 pools-grappes.csv", "published sample"):
            self.assertIn(x, names)
        self.assertEqual(len(c[c.check.str.contains("P6.2")]), 5)

    def test_seven_models_per_pool(self):
        r = pd.read_csv(self.output / "false-alarms-per-day.csv")
        p = r[(r.target == "pool-P") & (r.domain == "all")]
        self.assertEqual(len(p), 7)
        self.assertEqual(set(r.target), {"pool-P", "pool-R", "pool-R-scale", "pool-R-complete", "batch-P", "batch-R"})
        self.assertFalse(((r.target == "batch-R") & (r.dataset == "J1")).any())
        self.assertTrue((r.alerts_day_ci_low <= r.alerts_day + 1e-9).all())
        self.assertTrue((r.alerts_day <= r.alerts_day_ci_high + 1e-9).all())

    def test_complete_doubles_the_sample(self):
        b = pd.read_csv(self.output / "fa-blocks.csv")
        x = b[(b.model == "ae") & (b.dataset == "J1") & (b.domain == "all")].groupby("target").n.sum()
        self.assertEqual(x["pool-R-complete"], 2 * x["pool-R-scale"])
        r = pd.read_csv(self.output / "false-alarms-per-day.csv").set_index(["model", "dataset", "target", "domain"])
        self.assertAlmostEqual(r.loc[("ae", "J1", "pool-R-complete", "all"), "rows_day"],
                               2 * r.loc[("ae", "J1", "pool-R-scale", "all"), "rows_day"])

    def test_blocks_of_judged_folds(self):
        b = pd.read_csv(self.output / "fa-blocks.csv")
        p = b[b.target.str.startswith("pool")]
        self.assertTrue(set(p.block % 5) <= {0, 1})
        self.assertTrue(((p.block % 5) == p.fold).all())

    def test_table(self):
        t = (self.output / "table-a6.md").read_text()
        self.assertIn("Alerts/day", t)
        self.assertIn("pool-R-complete", t)


if __name__ == "__main__":
    unittest.main()
