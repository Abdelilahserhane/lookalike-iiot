"""Tests of the write allowlist: write extraction, attachment to published windows, lists L1, L2, L3 and metrics on a fake testbed."""
from __future__ import annotations

import csv
import gzip
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
A = HERE.parent
sys.path.insert(0, str(A))
MISSING_LIBS = [m for m in ("numpy", "pandas") if importlib.util.find_spec(m) is None]
T0 = int(datetime(2026, 10, 20, tzinfo=timezone.utc).timestamp() * 1000)
H = 3_600_000
PLC, PROC, HMI, EWS = "172.30.10.11", "172.30.10.10", "172.30.20.21", "172.30.20.30"
COL_TR = ["ts_req", "ts_rep", "zone", "cx", "orig_h", "orig_p", "resp_h", "resp_p", "tid", "uid", "fc", "address",
          "quantity", "values", "exception", "status", "echo", "rtt_ms", "rep_src", "rep_cx"]
COL_F = ["start_ms", "zone", "orig_h", "resp_h", "class", "execution_id", "scenario", "involves_actor",
         "label_rule", "mb_writes"]


def iso(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def launch(args):
    r = subprocess.run([sys.executable] + [str(x) for x in args], capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stdout[-3000:] + r.stderr[-3000:])
    return r.stdout


def tr(ts, zone, cx, a, b, fc, addr, q, val, status="apparie"):
    return [ts / 1000, ts / 1000 + 0.01, zone, cx, a, 40000, b, 502, 1, "", fc, addr, q, val, "", status, "", 1, f"{b}:502", cx]


def build(d: Path):
    """4 units of 5 h: the field PLC writes 4 registers each window, the HMI reads; the actor writes on some windows of the batches."""
    units = {"pool-P4.1": T0, "pool-P6.0": T0 + 5 * H, "P4": T0 + 10 * H, "P6.0": T0 + 15 * H}
    (d / "ds" / "windows").mkdir(parents=True)
    (d / "ds" / "folds").mkdir()
    (d / "plans").mkdir()
    (d / "instr").mkdir()
    part = {"pools": {}}
    for u, t0 in units.items():
        batch = not u.startswith("pool")
        actor = {}
        ids = []
        if batch:
            for i in range(10):
                sc = ["B2", "D2", "D1", "B2", "D2"][i % 5]
                eid = f"x{u[1:]}{i:02d}"
                ids.append(eid)
                t = t0 + 20 * 60_000 + i * 25 * 60_000
                for j in range(6):
                    actor[t + j * 10_000] = (sc, eid)
        win, trs = [], {"field": [], "supervision": []}
        for w in range(5 * 360):
            ts = t0 + w * 10_000
            sc, eid = actor.get(ts, ("", ""))
            cl = {"B": "legit_change", "D": "disguised_attack"}.get(sc[:1], "normal")
            trs["field"].append(tr(ts + 100, "field", "c1", PLC, PROC, 16, 0, 4, "1;2;3;4"))
            trs["supervision"].append(tr(ts + 200, "supervision", "c2", HMI, PLC, 3, 0, 10, ""))
            win.append([ts, "field", PLC, PROC, cl, eid, sc, "0" if sc else "", "", 1])
            win.append([ts, "supervision", HMI, PLC, cl, eid, sc, "0" if sc else "", "", 0])
            if sc:
                v = {"B2": ("6", "1", "", "250"), "D2": ("6", "1", "", "410"), "D1": ("16", "50", "2", "7;8")}[sc]
                trs["supervision"].append(tr(ts + 300, "supervision", "c3", EWS, PLC, v[0], v[1], v[2], v[3]))
                win.append([ts, "supervision", EWS, PLC, cl, eid, sc, "1", "", 1])
            if batch and w == 5:
                trs["supervision"].append(tr(ts + 400, "supervision", "c9", EWS, PLC, 6, 9, "", "1"))
                trs["supervision"].append(tr(ts + 500, "supervision", "c2", "172.30.10.99", PLC, 6, 9, "", "1"))
        dm = d / "mb" / u
        dm.mkdir(parents=True)
        for z, rows in trs.items():
            with gzip.open(dm / f"{z}.transactions.csv.gz", "wt", newline="") as h:
                w_ = csv.writer(h)
                w_.writerow(COL_TR)
                w_.writerows(rows)
        with gzip.open(d / "ds" / "windows" / f"windows-{u}.csv.gz", "wt", newline="") as h:
            w_ = csv.writer(h)
            w_.writerow(COL_F)
            w_.writerows(win)
        with gzip.open(d / "instr" / f"{u}.connections.csv.gz", "wt", newline="") as h:
            w_ = csv.writer(h)
            w_.writerow(["zone", "cx"])
            if batch:
                w_.writerow(["supervision", "c9"])
        if batch:
            name = "folds-P4.csv" if u == "P4" else "folds-P6.0-paired.csv"
            with (d / "ds" / "folds" / name).open("w", newline="") as h:
                w_ = csv.writer(h)
                w_.writerow(["group", "fold"])
                w_.writerows([[e, i % 5] for i, e in enumerate(ids)])
        else:
            (d / "plans" / f"{u}.json").write_text(json.dumps({"effective_start_utc": iso(t0), "actual_end_utc": iso(t0 + 5 * H)}))
            part["pools"][u] = {"period": f"plans/{u}.json", "roles": {str(t0 // H + k): "measure" for k in range(5)}}
    (d / "partition.json").write_text(json.dumps(part))


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        build(d)
        cls.ext = launch([A / "write_allowlist.py", "extract", "--modbus", d / "mb", "--instrumentation", d / "instr",
                          "--output", d / "write"])
        cls.output = d / "a8"
        r = subprocess.run([sys.executable, A / "write_allowlist.py", "evaluate", "--dataset", d / "ds", "--writes", d / "write",
                            "--partition", d / "partition.json", "--plans", d / "plans", "--rep", "200",
                            "--output", cls.output], capture_output=True, text=True)
        cls.code, cls.out = r.returncode, r.stdout + r.stderr

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_extraction(self):
        b = json.loads((self.d / "write" / "writes-P4.summary.json").read_text())
        self.assertEqual(b["writes_instrumentation"], 1)
        self.assertEqual(b["copies_outside_zone"], 1)
        self.assertEqual(b["writes"], 5 * 360 + 60)

    def test_checks(self):
        import pandas as pd
        self.assertEqual(self.code, 0, self.out)
        c = pd.read_csv(self.output / "checks.csv")
        self.assertTrue(c.compliant.all(), c.to_string())

    def test_lists(self):
        import pandas as pd
        m = pd.read_csv(self.output / "metrics.csv").set_index(["list", "target"])
        for u in ("P", "R"):
            self.assertEqual(m.loc[("L1", u), "B_part"], 1.0)
            self.assertEqual(m.loc[("L1", u), "D_part"], 1.0)
            self.assertEqual(m.loc[("L2", u), "B_part"], 0.0)
            self.assertAlmostEqual(m.loc[("L2", u), "D_part"], 2 / 6)
            self.assertEqual(m.loc[("L3", u), "D_part"], 1.0)
            self.assertEqual(m.loc[("L3", u), "B_part"], 0.0)
            self.assertEqual(m.loc[("L2", u), "fa_normal_batch"], 0.0)
        p = pd.read_csv(self.output / "L2" / "par-scenario.csv").set_index(["unite", "scenario"])
        self.assertEqual(p.loc[("P", "D1"), "share"], 1.0)
        self.assertEqual(p.loc[("P", "D2"), "share"], 0.0)

    def test_table(self):
        t = (self.output / "table-a8.md").read_text()
        self.assertIn("## L2 (main)", t)
        self.assertIn("entries outside the list", t)


if __name__ == "__main__":
    unittest.main()
