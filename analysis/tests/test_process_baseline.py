"""Tests of the process baseline: windows and slopes, sensor noise and register rounding, network loader, physical invariants on the simulated process, end to end."""
from __future__ import annotations

import csv
import gzip
import importlib.util
import json
import random
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
A = HERE.parent
sys.path.insert(0, str(A))
sys.path.insert(0, str(A.parent / "testbed" / "process" / "sim"))
import process_baseline as A7

MISSING_LIBS = [m for m in ("numpy", "pandas", "sklearn") if importlib.util.find_spec(m) is None]
if importlib.util.find_spec("model") is None:
    MISSING_LIBS.append("testbed/process/sim/model.py")
T0 = int(datetime(2026, 10, 20, tzinfo=timezone.utc).timestamp() * 1000)
H = 3_600_000


def iso(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def launch(args):
    r = subprocess.run([sys.executable] + [str(x) for x in args], capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stdout[-3000:] + r.stderr[-3000:])
    return r.stdout


class Helpers(unittest.TestCase):
    @unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
    def test_command_judged_if_stable(self):
        import numpy as np
        x = {"h": np.ones(3), "c_p1": np.array([1.0, 0.5, 0.0]), "perm_p": np.ones(3), "sp_p1": np.full(3, 100.0),
             "v_p1": np.array([100.0, 40.0, 0.0]), "c_p2": np.zeros(3), "sp_p2": np.zeros(3), "v_p2": np.zeros(3),
             "drain": np.zeros(3), "valve": np.full(3, 50.0), "sp_valve": np.full(3, 50.0), "c_ch": np.zeros(3),
             "perm_ch": np.ones(3), "sp_ch": np.zeros(3), "P": np.zeros(3)}
        r = A7._expected_commands(x)["cmd_p1"]
        self.assertEqual(r[0], 0.0)
        self.assertTrue(np.isnan(r[1]))
        self.assertEqual(r[2], 0.0)

    @unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
    def test_chance_pseudo_executions(self):
        import numpy as np
        import pandas as pd
        d = np.arange(0, 3600 * 1000, 10_000)
        z = np.zeros(len(d)); z[::36] = 10.0
        sc = pd.DataFrame({"unite": "pool-P", "fold": 0, "start_ms": d, "score": z})
        g = pd.DataFrame({"unite": ["P", "P"], "fold": [0, 0], "n_windows": [36, 1]})
        h = A7.random_draws(g, sc, {0: (5.0, 0.0)}, 300, 1)
        self.assertEqual(h[0], 1.0)
        self.assertAlmostEqual(h[1], 1 / 36, delta=0.03)
    def test_exact_slope(self):
        f = A7.Windows()
        for i in range(20):
            f.add(T0 + 500 * i, {"level": 1000 + 1.5 * i})
        a = f.f[T0 // A7.WIN_MS]["level"]
        self.assertAlmostEqual(A7.Windows.slope(a), 3.0)
        self.assertAlmostEqual(A7.Windows.mean_of(a), 1000 + 1.5 * 9.5)

    def test_noise_and_registers(self):
        rec = {"level_m": 1.23456, "q_in_lmin": 120.0, "q_out_lmin": 90.0, "q_request_lmin": 10.0,
               "pump_speed": 1.0, "pump2_speed": 0.0, "valve_pos": 0.5, "temp_c": 20.04, "heater_kw": 49.96,
               "t_in_c": 15.0, "cmd": {"pump_run": True, "pump_speed_sp": 1.0, "valve_sp": 0.5},
               "sis": {"trip": False}}
        a = A7.sample(rec, random.Random(1))
        b = A7.sample(rec, random.Random(1))
        self.assertEqual(a, b)
        self.assertEqual(a["level"], round(a["level"]))
        self.assertEqual((a["v_p1"], a["valve"], a["heater"], a["c_p1"], a["sp_valve"]), (100.0, 50.0, 50.0, 1.0, 50.0))
        n = [A7.sample(rec, random.Random(k))["level2"] - 1234.56 for k in range(2000)]
        self.assertAlmostEqual(sum(n) / len(n), 4.0, delta=0.3)

    def test_network_loader(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "field.transactions.csv.gz"
            col = ["ts_req", "ts_rep", "resp_h", "fc", "address", "values", "exception", "status", "values_lues"]
            lines = [(T0 / 1000 + 1, T0 / 1000 + 1.01, A7.PROCESS, 4, 0, "", "", "apparie", "1067;1200;930"),
                      (T0 / 1000 + 2, T0 / 1000 + 2.01, A7.PROCESS, 5, 2, "1", "", "apparie", ""),
                      (T0 / 1000 + 3, T0 / 1000 + 3.01, A7.PROCESS, 6, 1, "600", "", "apparie", ""),
                      (T0 / 1000 + 4, T0 / 1000 + 4.01, "172.30.10.11", 4, 0, "", "", "apparie", "1"),
                      (T0 / 1000 + 5, "", A7.PROCESS, 4, 0, "", "", "without_response", "")]
            with gzip.open(f, "wt", newline="") as h:
                w = csv.writer(h)
                w.writerow(col)
                w.writerows(lines)
            win, b = A7.Windows(), A7.Counter()
            A7.read_network([f], T0, T0 + 10_000, win, b)
            d0 = win.f[T0 // A7.WIN_MS]
            self.assertEqual((d0["level"][2], d0["q_in"][2], d0["q_out"][2]), (1067, 120.0, 93.0))
            self.assertEqual((d0["c_ch"][2], round(d0["sp_valve"][2], 6)), (1.0, 60.0))
            self.assertEqual(d0["level"][0], 1)


def simulate(d: Path):
    """24 h simulated at 1 Hz with the real process model and a simple controller; pools and two batches with B1, D1 and D3 executions."""
    import model as M
    p = M.Params(demand_base_m3s=0.0004)
    proc = M.TankProcess(p, level0_m=1.0, seed=3)
    ver = d / "verite"
    ver.mkdir()
    plan = {}
    ex = []
    for batch, start in (("P4", T0 + 10 * H), ("P6.0", T0 + 15 * H)):
        dossier = d / "base" / "runs" / ("orch_p4" if batch == "P4" else "orch_p6")
        dossier.mkdir(parents=True)
        for i in range(10):
            sc = ["B1", "D1", "D3", "B1", "D1", "B1", "D3", "B1", "D1", "B1"][i]
            cl = {"B": "legit_change", "D": "disguised_attack"}[sc[0]]
            eid = f"{sc}-{i:03d}" + ("-R" if batch == "P6.0" else "")
            t = start + 10 * 60_000 + i * 28 * 60_000
            ph = [("pre", t, t + 4 * 60_000, "normal"), ("active", t + 4 * 60_000, t + 9 * 60_000, cl),
                  ("post", t + 9 * 60_000, t + 17 * 60_000, "normal"),
                  ("transition", t + 17 * 60_000, t + 20 * 60_000, "normal")]
            with (dossier / f"{eid}.truth.jsonl").open("w") as h:
                for phase, a, b, c in ph:
                    h.write(json.dumps({"type": "interval", "phase": phase, "t_start": iso(a), "t_end": iso(b),
                                        "class": c, "scenario": sc, "execution_id": eid}) + "\n")
            ex.append((batch, eid, sc))
            for s in range((t + 4 * 60_000) // 1000, (t + 17 * 60_000) // 1000):
                plan[s] = sc
    files = {}
    pump, heater = False, False
    for s in range(T0 // 1000, (T0 + 20 * H) // 1000):
        sc = plan.get(s)
        c = proc.cmd
        if proc.s.level_m < 0.6:
            pump = True
        elif proc.s.level_m > 1.5:
            pump = False
        c.valve_sp = {"B1": 0.55, "D1": 0.2}.get(sc, 0.5)
        heater = proc.s.temp_c < (22 if heater else 21)
        cmd_view = {"pump_run": pump, "pump_speed_sp": 1.0, "valve_sp": c.valve_sp, "pump2_run": False,
                   "pump2_speed_sp": 1.0, "heater_run": heater, "heater_sp": 1.0,
                   "sis_pumps_permit": True, "sis_heater_permit": True, "sis_drain_open": False}
        c.pump_run = pump and sc != "D3"
        c.heater_run = heater and sc != "D3"
        proc.step(1.0)
        st = proc.s
        rec = {"ts": iso(s * 1000), "level_m": st.level_m, "q_in_lmin": st.q_in_m3s * 60_000,
               "q_out_lmin": st.q_out_m3s * 60_000, "pump_speed": st.pump_speed, "valve_pos": st.valve_pos,
               "cmd": cmd_view, "pump2_speed": st.pump2_speed, "q_request_lmin": st.q_request_m3s * 60_000,
               "temp_c": st.temp_c, "heater_kw": st.heater_w / 1000, "t_in_c": st.t_in_c,
               "sis": {"trip": sc == "D3"}}
        dkey = datetime.fromtimestamp(s, tz=timezone.utc).strftime("%Y%m%dT%H")
        if dkey not in files:
            day = ver / dkey[:8]
            day.mkdir(exist_ok=True)
            files[dkey] = (day / f"process_truth_{dkey}.jsonl").open("w")
        files[dkey].write(json.dumps(rec) + "\n")
    for h in files.values():
        h.close()
    (d / "depot" / "analysis" / "v3").mkdir(parents=True)
    (d / "depot" / "plans").mkdir()
    (d / "depot" / "analysis" / "v3" / "batches.json").write_text(json.dumps({
        "P4": {"truth": "runs/orch_p4"}, "P6.0": {"truth": "runs/orch_p6"},
        "pool-P4.1": {"window": "plans/f41.json"}, "pool-P6.0": {"window": "plans/f60.json"}}))
    part = {"pools": {}}
    for name, f, a in (("pool-P4.1", "f41.json", T0), ("pool-P6.0", "f60.json", T0 + 5 * H)):
        (d / "depot" / "plans" / f).write_text(json.dumps({"effective_start_utc": iso(a), "actual_end_utc": iso(a + 5 * H),
                                                           "exclusions": []}))
        part["pools"][name] = {"period": f"plans/{f}", "roles": {str(a // H + k): "measure" for k in range(5)}}
    (d / "partition.json").write_text(json.dumps(part))
    (d / "ds" / "folds").mkdir(parents=True)
    for batch, name in (("P4", "folds-P4.csv"), ("P6.0", "folds-P6.0-paired.csv")):
        with (d / "ds" / "folds" / name).open("w", newline="") as h:
            w = csv.writer(h)
            w.writerow(["group", "fold"])
            for k, (l, eid, sc) in enumerate(x for x in ex if x[0] == batch):
                w.writerow([eid, k % 5])
    return ex


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        cls.ex = simulate(d)
        cls.win = d / "windows"
        for u in ("P4", "P6.0", "pool-P4.1", "pool-P6.0"):
            launch([A / "process_baseline.py", "extract", "--unite", u, "--process-truth", d / "verite", "--repo", d / "depot",
                    "--base", d / "base", "--step", "1", "--hz", "1", "--output", cls.win / f"windows-{u}.csv.gz"])
        cls.output = d / "a7"
        r = subprocess.run([sys.executable, A / "process_baseline.py", "evaluate", "--windows", cls.win, "--dataset", d / "ds",
                            "--partition", d / "partition.json", "--plans", d / "depot" / "plans", "--rep", "300",
                            "--output", cls.output], capture_output=True, text=True)
        cls.code, cls.out = r.returncode, r.stdout + r.stderr

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_extraction(self):
        import pandas as pd
        x = pd.read_csv(self.win / "windows-P4.csv.gz", keep_default_na=False)
        b = json.loads((self.win / "windows-P4.summary.json").read_text())
        self.assertEqual(len(x), int(b["end_ms"] // 10_000) - int(-(-b["start_ms"] // 10_000)))
        self.assertFalse(any("tod" in c or "hour" in c for c in x.columns))
        self.assertEqual(b["coverage"], 1.0)
        p = pd.read_csv(self.win / "windows-pool-P4.1.csv.gz", keep_default_na=False)
        self.assertEqual(len(p), 5 * 360)
        self.assertEqual(set(x.phase) - {""}, {"pre", "active", "post", "transition"})

    def test_checks_and_metrics(self):
        import pandas as pd
        self.assertEqual(self.code, 0, self.out)
        c = pd.read_csv(self.output / "checks.csv")
        self.assertTrue(c.compliant.all(), c.to_string())
        m = pd.read_csv(self.output / "metrics.csv").set_index("target")
        for u in ("P", "R"):
            self.assertEqual(m.loc[u, "D_rule"], 1.0)
            self.assertGreater(m.loc[u, "D_minus_B_rule"], 0)
            self.assertGreater(m.loc[u, "D_part"], m.loc[u, "B_part"])
            self.assertLessEqual(m.loc[u, "D_minus_B_part_ci_low"], m.loc[u, "D_minus_B_part"])
            self.assertLess(m.loc[u, "D_random"], 0.5)
            self.assertAlmostEqual(m.loc[u, "D_excess"], m.loc[u, "D_rule"] - m.loc[u, "D_random"])
        e = pd.read_csv(self.output / "executions.csv", keep_default_na=False)
        self.assertEqual(len(e), 20)
        self.assertTrue(set(e.component[e.scenario == "D3"]) & {"cmd_p1", "cmd_heater", "pompes", "env_m_q_in"})

    def test_variant_observables(self):
        import pandas as pd
        x = pd.read_csv(self.win / "windows-pool-P4.1.csv.gz", keep_default_na=False)
        _, names = A7.Process(True).fit(x).components(x)
        _, all_ = A7.Process(False).fit(x).components(x)
        self.assertFalse(set(names) & A7.COMPONENTS_NON_OBSERVABLES)
        self.assertTrue({"thermique", "cmd_heater", "env_m_t_in"} <= set(all_))
        self.assertTrue({"masse", "valve", "pompes", "cmd_p1", "level_redundancy"} <= set(names))

    def test_alerts_per_day_and_table(self):
        import pandas as pd
        fj = pd.read_csv(self.output / "fa-day" / "false-alarms-per-day.csv")
        self.assertEqual(set(fj.target), {"pool-P", "pool-R", "batch-P", "batch-R"})
        p = fj[fj.target.str.startswith("pool")]
        self.assertTrue((p.hours == 5).all())
        t = (self.output / "table-a7.md").read_text()
        self.assertIn("Main, comparable to P6.4", t)
        self.assertIn("chance", t)
        self.assertIn("Attribution", t)


if __name__ == "__main__":
    unittest.main()
