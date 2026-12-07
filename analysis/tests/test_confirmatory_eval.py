"""Confirmatory evaluation on fake data (models in the freeze format, fake cv3 batch)."""
from __future__ import annotations

import csv
import gzip
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
A = HERE.parent
sys.path.insert(0, str(A))
MISSING_LIBS = [m for m in ("pandas", "sklearn", "lightgbm", "joblib") if importlib.util.find_spec(m) is None]
if not MISSING_LIBS:
    import numpy as np
    import pandas as pd
    import ids_data as D
    import confirmatory_eval as RC

T0 = 1_795_132_800_000
H = 3_600_000


def iso(ms: float) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha(f: Path) -> str:
    return hashlib.sha256(f.read_bytes()).hexdigest()


def executions():
    """(id, scenario, pair, level, form, regime, expected group)."""
    ex = [("n-00000001", "normal", "", "", "", "P", "normal")]
    k = 0
    for sc, pair, lvl, form, n in (("B2", "2", "", "", 6), ("D2", "2", "n1", "", 3), ("D2", "2", "n2", "", 3),
                                     ("D4", "4", "n2", "", 2), ("C3", "", "", "", 2), ("C5", "", "", "", 1),
                                     ("CE2", "2", "", "", 1), ("D6", "6", "n3", "6b", 1)):
        for i in range(n):
            k += 1
            ex.append((f"x{k:02d}-{k:08x}", sc, pair, lvl, form, "P" if i % 2 == 0 else "R", None))
    ex.append(("n-00000002", "normal", "", "", "", "R", "normal"))
    return ex


def build_batch(d: Path, rng):
    J1, J6 = D.J1, D.J6V3
    cv3 = d / "cv3"
    cv3.mkdir()
    orch = d / "orch"
    orch.mkdir()
    exec_rows, flow_rows, win, a7, write = [], [], [], [], []
    t = T0
    for eid, sc, pair, lvl, form, reg, _ in executions():
        dur = 2 * H if sc == "normal" else 20 * 60_000
        begin, end = t, t + dur
        t = end + 60_000
        exec_rows.append(dict(execution_id=eid, block="normal" if sc == "normal" else "s1", scenario=sc,
                              **{"class": ""}, pair=pair, variant="", level=lvl, form=form, regime=reg, segment="1",
                              d6_n3b=int(sc == "D6" and lvl == "n3" and form == "6b"), actor="", start=begin / 1000,
                              end=end / 1000, flows=0, actor_active_flows=0, compliant=1, reasons=""))
        cl = {"B": "legit_change", "C": "attack"}.get(sc[0], "disguised_attack") if sc != "normal" else "normal"
        if sc == "normal":
            ivs = [("normal", begin, end, "normal")]
        else:
            ivs = [("restore", begin - 50_000, begin - 10_000, "normal"), ("pre", begin, begin + 5 * 60_000, "normal"), ("active", begin + 5 * 60_000, begin + 10 * 60_000, cl),
                   ("post", begin + 10 * 60_000, end, cl)]
        with (orch / f"{eid}.truth.jsonl").open("w") as h:
            for ph, a, b, c in ivs:
                h.write(json.dumps({"type": "interval", "phase": ph, "t_start": iso(a), "t_end": iso(b), "class": c,
                                    "scenario": sc, "execution_id": eid}) + "\n")
        n_norm = 400 if sc == "normal" else 40
        for i in range(n_norm):
            ts = begin + rng.random() * dur
            flow_rows.append((eid if sc == "normal" and i % 2 else ("" if sc == "normal" else eid), "normal", "0", sc, ts, reg, 0.0))
        if sc not in ("normal", "C5"):
            for i in range(15):
                ts = begin + 5 * 60_000 + rng.random() * 10 * 60_000
                bias = 3.0 if cl == "disguised_attack" else (1.0 if cl == "legit_change" else 5.0)
                flow_rows.append((eid, cl, "1", sc, ts, reg, bias))
        n_fn = 1000 if sc == "normal" else 30
        for i in range(n_fn):
            w = (begin + i * WIN) // WIN * WIN if sc == "normal" else (begin + rng.integers(0, 120) * WIN) // WIN * WIN
            win.append((eid if sc == "normal" else eid, "normal", "0", sc, w, reg, 0.0, int(rng.random() < 0.9)))
        if sc not in ("normal", "C5"):
            for i in range(8):
                w = (begin + 5 * 60_000 + i * WIN) // WIN * WIN
                bias = 3.0 if cl == "disguised_attack" else (1.0 if cl == "legit_change" else 5.0)
                win.append((eid, cl, "1", sc, w, reg, bias, int(sc not in ("D4",))))
                if sc.startswith(("D", "B")):
                    write.append(("field", "172.30.10.20", "172.30.10.11", w, 6, "4" if cl == "legit_change" else "9", "1",
                                1, 50, 50))
        for ph, a, b, c in ivs:
            for w in range(int(a // WIN), int(b // WIN)):
                a7.append((w * WIN, c, sc if sc != "normal" else "", eid if sc != "normal" else "", ph,
                           (2.0 if c == "disguised_attack" else 0.5) + rng.random()))
    with (cv3 / "executions.csv").open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=list(exec_rows[0]))
        w.writeheader()
        w.writerows(exec_rows)
    rows = []
    for j, (eid, cl, imp, sc, ts, reg, b) in enumerate(flow_rows):
        r = {c: float(rng.normal(b, 1.0)) for c in J1}
        r["protocol"] = 6
        r.update(bidirectional_first_seen_ms=int(ts), bidirectional_last_seen_ms=int(ts + 500), **{"class": cl},
                 execution_id=eid, scenario=sc if sc != "normal" else "", transit="0", involves_actor=imp,
                 capture_file="x.pcap", id=j, regime=reg, segment="1")
        rows.append(r)
    pd.DataFrame(rows).to_csv(cv3 / "flows.csv", index=False)
    rows = []
    for eid, cl, imp, sc, w, reg, b, mb in win:
        r = {c: float(abs(rng.normal(b, 1.0))) for c in J6}
        r.update(start_ms=int(w), end_ms=int(w + WIN), **{"class": cl}, execution_id=eid,
                 scenario=sc if sc != "normal" else "", involves_actor=imp, has_modbus=mb, label_rule="",
                 zone="field", orig_h="172.30.10.20", resp_h="172.30.10.11", regime=reg, segment="1")
        r["mb_writes"] = sum(1 for e in write if e[3] == int(w))
        rows.append(r)
    pd.DataFrame(rows).drop_duplicates(subset=["start_ms", "zone", "orig_h", "resp_h"]).to_csv(
        cv3 / "windows.csv.gz", index=False)
    prep = d / "prep"
    prep.mkdir()
    import process_baseline as A7
    with gzip.open(prep / "a7-windows.csv.gz", "wt", newline="") as h:
        w = csv.DictWriter(h, fieldnames=A7.COLUMNS)
        w.writeheader()
        for dm, cl, sc, eid, ph, v in a7:
            r = {c: "" for c in A7.COLUMNS}
            r.update(start_ms=dm, n=20, m_level=v, **{"class": cl}, scenario=sc, execution_id=eid, phase=ph)
            w.writerow(r)
    import write_allowlist as A8
    agg = {}
    for e in write:
        k = e[:7]
        agg[k] = agg.get(k, 0) + 1
    with gzip.open(prep / "a8-writes.csv.gz", "wt", newline="") as h:
        w = csv.writer(h)
        w.writerow(A8.COL_WRITE)
        for k, n in sorted(agg.items()):
            w.writerow(list(k) + [n, 50, 50])
    return cv3, prep, orch


WIN = 10_000


def build_freeze(d: Path, rng, columns_j6=None):
    import joblib
    from lightgbm import LGBMClassifier
    import supervised as P61
    import anomaly_detectors as P62
    freeze = d / "freeze"
    J = {"J1": list(D.J1), "J6": list(columns_j6 or D.J6V3)}
    for k in range(5):
        g = freeze / f"g{k}"
        g.mkdir(parents=True)
        for dset, src in (("J1", "P+R"), ("J1", "P"), ("J6", "P+R")):
            c = J[dset]
            X = rng.normal(0, 1, (600, len(c)))
            y = np.array(["normal"] * 300 + ["legit_change"] * 100 + ["attack"] * 100 + ["disguised_attack"] * 100)
            X[300:] += 2.0 + k * 0.01

            def stage(Xs, ys, classes_task):
                classes = sorted(set(ys))
                m = LGBMClassifier(n_estimators=10, verbose=-1, random_state=k).fit(Xs, np.searchsorted(classes, ys))
                return {"name": "lgbm", "params": {}, "columns": list(range(len(c))), "classes": classes,
                        "classes_task": classes_task, "selection": list(range(len(c))), "model": m}
            y1 = np.where(y == "normal", "normal", "event")
            state = {"format": P61.FORMAT_LGBM, "columns": c, "classes": list(D.CLASSES), "alert": sorted(D.ALERT),
                    "etage1": stage(X, y1, ["normal", "event"]),
                    "etage2": stage(X[y != "normal"], y[y != "normal"], list(D.CHANGES)),
                    "experience": dset, "source": src, "seed": 20261107 + 1000 * k}
            joblib.dump(state, g / f"lgbm_{dset}_{src}_g{20261107 + 1000 * k}.joblib")
        for det, dset in (("ae", "J1"), ("ae", "J6"), ("ocsvm", "J6"), ("if", "J6"), ("lof", "J6")):
            c = J[dset]
            Xn = np.abs(rng.normal(0, 1, (500, len(c))))
            m = P62.Detector(det, k).fit(Xn)
            base = f"{det}_{dset}_P+R_g{20261108 + 1000 * k}"
            joblib.dump(P62.state_detector(m, c, detector=det, dset=dset, source="P+R", seed=k), g / f"{base}.joblib")
            v, q, _ = P62.threshold(m.score(Xn), 0.01)
            (g / f"thresholds-{base}.json").write_text(json.dumps({"format": P62.FORMAT_DET, "thresholds": [
                {"rate": 0.01, "threshold": v, "q_equality": q, "calibration": "batches"}]}))
    b = freeze / "baselines"
    b.mkdir()
    (b / "a7_observables.joblib").write_bytes(b"factice")
    (b / "thresholds-a7_observables.json").write_text(json.dumps({"threshold": 2.0, "q_equality": 0.0}))
    import write_allowlist as A8
    for list_ in ("L2", "L3"):
        with (b / f"a8_{list_}.csv").open("w", newline="") as h:
            w = csv.writer(h)
            w.writerow(A8.KEY_INLET + ["v_lo", "v_hi"])
            w.writerow(["field", "172.30.10.20", "172.30.10.11", 6, "4", "1", 50, 50])
    for g in [freeze / f"g{k}" for k in range(5)] + [b]:
        (g / "config.json").write_text(json.dumps({"files": {p.name: sha(p) for p in g.iterdir()
                                                                 if p.name != "config.json"}}))
    return freeze


class Stub7:
    def score(self, df):
        s = pd.to_numeric(df["m_level"]).to_numpy(float)
        return s, np.array(["env_level"] * len(s), dtype=object)


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
class Helpers(unittest.TestCase):
    def test_auc_equals_weighted_auc(self):
        from stats import auc_weighted, weights
        rng = np.random.default_rng(1)
        G = 12
        W = weights(np.arange(G) % 3, 50, rng)
        gD, gB = rng.integers(0, 6, 40), rng.integers(6, 12, 30)
        sD, sB = np.round(rng.normal(0.3, 1, 40), 1), np.round(rng.normal(0, 1, 30), 1)
        e, r = RC.auc_clusters(sD, gD, sB, gB, W)
        e2 = auc_weighted(sD, sB, np.ones((1, 40)), np.ones((1, 30)))[0]
        r2 = auc_weighted(sD, sB, W[:, gD], W[:, gB])
        self.assertAlmostEqual(e, e2, places=12)
        np.testing.assert_allclose(r, r2, rtol=1e-12)

    def test_p_at_least_one(self):
        n, s, p = RC.p_at_least_one(np.array([0, 0, 1, 2]), np.array([0.5, 0.5, 1.0, 0.0]), 4)
        np.testing.assert_allclose(p, [0.75, 1.0, 0.0, 0.0])
        np.testing.assert_allclose(n, [2, 1, 1, 0])

    def test_groups(self):
        f = RC.group
        self.assertEqual(f({"scenario": "normal", "block": "normal"}), "normal")
        self.assertEqual(f({"scenario": "CE4"}), "CE")
        self.assertEqual(f({"scenario": "C5"}), "C5")
        self.assertEqual(f({"scenario": "C3"}), "C")
        self.assertEqual(f({"scenario": "D6", "d6_n3b": "1"}), "D6n3b")
        self.assertEqual(f({"scenario": "D6", "d6_n3b": "0"}), "D")
        self.assertEqual(f({"scenario": "B4"}), "B")

    def test_verdicts(self):
        rng = np.random.default_rng(0)
        Hs = {}
        for n, centre, side, threshold in (("H1", 30, "lower", 10), ("H2a", 0.5, "upper", 0.75), ("H3", 20, "lower", 40),
                                       ("H4", 79, "lower", 80), ("H6", 1.0, "upper", 3.0)):
            h = RC.Hypothesis(n)
            h.add("c", centre, rng.normal(centre, 2 if centre > 1 else 0.05, 1000), side, threshold)
            for k in range(5):
                h.seed(k, [centre])
            Hs[n] = h
        Hs["H1"].seeds[3] = [5.0]
        Hs["H1"].seeds[4] = [5.0]
        lines, res = RC.verdicts(Hs)
        self.assertEqual(res["H1"]["verdict"], "criterion not met")
        self.assertEqual(res["H2a"]["verdict"], "confirmed")
        self.assertEqual(res["H3"]["verdict"], "disconfirmed")
        self.assertEqual(res["H4"]["verdict"], "criterion not met")
        self.assertTrue(res["H6"]["appendix"])
        self.assertIsNone(res["H6"]["p_holm"])
        self.assertLessEqual(res["H2a"]["p"], res["H2a"]["p_holm"])
        self.assertEqual(len(lines), 5)

    def test_instants_executions(self):
        self.assertEqual(RC.ms_iso("1795008554.783"), 1795008554783.0)
        self.assertEqual(RC.ms_iso("2026-11-18T13:29:14.783Z"), 1795008554783.0)

    def test_input_types(self):
        """Inputs in float64 as in training; float32 refused before application."""
        fl = SimpleNamespace(X=pd.DataFrame({"a": [1, 2]}))
        self.assertTrue(all(x.dtype == np.float64 for x in RC.inputs(fl, fl).values()))
        with self.assertRaises(SystemExit):
            RC.apply(("ae_J1", "ae", "J1", "P+R"), Path("x"), None, np.zeros((2, 1), "float32"), ["a"], 0.01)

    def test_constant_variable_and_float32(self):
        """Constant development feature with a tiny frozen scale: zero gap in float64, bounded in float32."""
        import anomaly_detectors as P62
        X = np.column_stack([np.full(1000, 6.0), np.random.default_rng(0).normal(10, 1, 1000)])
        pre = P62.Preprocessing().fit(X)
        self.assertLess(pre.scale[0], 1e-6)
        self.assertEqual(float(np.abs(pre.transform(X)[:, 0]).max()), 0.0)
        z32 = np.abs(pre.transform(X.astype("float32"))[:, 0])
        self.assertGreaterEqual(float(z32.max()), 49.999)

    def test_p_condition_counts_nan(self):
        self.assertGreater(RC.p_condition(np.array([np.nan] * 9 + [20.0]), "lower", 10.0), 1.0 - 1e-9)


class Preparations(unittest.TestCase):
    """a7 and a8: standard library only."""

    def test_a7_and_missing_hour(self):
        sys.path.insert(0, str(A))
        import confirmatory_eval as R
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "orch").mkdir()
            (d / "ver").mkdir()
            eid = "x01-00000001"
            with (d / "orch" / f"{eid}.truth.jsonl").open("w") as h:
                for ph, a, b, c in (("pre", T0, T0 + 60_000, "normal"), ("active", T0 + 60_000, T0 + 120_000, "legit_change")):
                    h.write(json.dumps({"type": "interval", "phase": ph, "t_start": iso(a), "t_end": iso(b), "class": c,
                                        "scenario": "B2", "execution_id": eid}) + "\n")
            rec = {"level_m": 1.0, "q_in_lmin": 10, "q_out_lmin": 10, "pump_speed": 1, "pump2_speed": 0, "valve_pos": 0.5,
                   "q_request_lmin": 10, "temp_c": 20, "heater_kw": 0, "t_in_c": 15, "cmd": {}, "sis": {}}
            with (d / "ver" / "process_truth_20261120T00.jsonl").open("w") as h:
                for i in range(0, 120_000, 100):
                    h.write(json.dumps(dict(rec, ts=iso(T0 + i))) + "\n")
            R.main(["a7", "--truth", str(d / "orch"), "--process-truth", str(d / "ver"), "--output", str(d / "a7.csv.gz")])
            with gzip.open(d / "a7.csv.gz", "rt") as h:
                r = list(csv.DictReader(h))
            self.assertEqual(len(r), 12)
            self.assertEqual({x["phase"] for x in r}, {"pre", "active"})
            self.assertEqual(r[-1]["execution_id"], eid)
            with (d / "orch" / f"{eid}.truth.jsonl").open("a") as h:
                h.write(json.dumps({"type": "interval", "phase": "post", "t_start": iso(T0 + 120_000),
                                    "t_end": iso(T0 + H + 60_000), "class": "legit_change", "scenario": "B2",
                                    "execution_id": eid}) + "\n")
            with self.assertRaises(SystemExit):
                R.main(["a7", "--truth", str(d / "orch"), "--process-truth", str(d / "ver"), "--output", str(d / "b.csv.gz")])

    def test_write_allowlist(self):
        sys.path.insert(0, str(A))
        import confirmatory_eval as R
        import modbus_parser as M
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            with gzip.open(d / "field.transactions.csv.gz", "wt", newline="") as h:
                w = csv.DictWriter(h, fieldnames=M.COL_TR)
                w.writeheader()
                base = {c: "" for c in M.COL_TR}
                for i, fc in enumerate((6, 6, 3)):
                    w.writerow(dict(base, cx="1", orig_h="172.30.10.20", resp_h="172.30.10.11", fc=fc, address="4",
                                    quantity="1", values="50", status="apparie", ts_req=str(T0 / 1000 + i)))
            R.main(["a8", "--extraction", str(d), "--output", str(d / "e.csv.gz")])
            with gzip.open(d / "e.csv.gz", "rt") as h:
                r = list(csv.DictReader(h))
            self.assertEqual(len(r), 1)
            self.assertEqual(r[0]["n"], "2")


@unittest.skipIf(MISSING_LIBS, f"missing modules: {MISSING_LIBS}")
@unittest.skipUnless((A.parent / "protocol" / "RC1-procedure.json").exists(), "needs the repository (protocol/): run from a clone")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        rng = np.random.default_rng(7)
        cls.cv3, cls.prep, cls.orch = build_batch(d, rng)
        cls.freeze = build_freeze(d, rng)
        (d / "seed.json").write_text(json.dumps({"seed": "66ec9624e1ba2d21649bd82ad6c263924583d356fc9463e18a1cffef8b53e556"}))
        cls.proc = A.parent / "protocol" / "RC1-procedure.json"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def args(self, cmd, output, freeze=None):
        a = [cmd, "--cv3", self.cv3, "--freeze", freeze or self.freeze, "--prep", self.prep, "--procedure", self.proc,
             "--output", output]
        if cmd == "evaluate":
            a += ["--seed-freeze", self.d / "seed.json", "--dataset-dev", self.d / "dev", "--engine", self.orch,
                  "--n-jobs", "1"]
        return [str(x) for x in a]

    def test_1_j6_columns_trap(self):
        f = self.cv3 / "windows.csv.gz"
        self.assertEqual(len(D.load_windows(f, "x", "", "J6").X.columns), len(D.J6V3))     # published file: "J6" is J6V3
        fl, fe = RC.load_batch(SimpleNamespace(cv3=self.cv3))
        self.assertEqual(fe.columns, list(D.J6V3))
        self.assertEqual(fl.columns, list(D.J1))

    def test_2_check(self):
        RC.main(self.args("check", self.d / "ctl"))
        c = json.loads((self.d / "ctl" / "check.json").read_text())
        self.assertEqual(c["errors"], [])
        self.assertEqual(c["models"], 40)
        rng = np.random.default_rng(3)
        d2 = self.d / "autre"
        d2.mkdir()
        gel2 = build_freeze(d2, rng, columns_j6=list(D.J6))
        with self.assertRaises(SystemExit):
            RC.main(self.args("check", self.d / "ctl2", gel2))
        e = json.loads((self.d / "ctl2" / "check.json").read_text())["errors"]
        self.assertTrue(any("saved columns" in x for x in e))
        f = next((gel2 / "g0").glob("ae_J1_*.joblib"))
        f.write_bytes(f.read_bytes() + b"x")
        with self.assertRaises(SystemExit):
            RC.main(self.args("check", self.d / "ctl3", gel2))
        e = json.loads((self.d / "ctl3" / "check.json").read_text())["errors"]
        self.assertTrue(any("digest" in x for x in e))

    def test_3_evaluate(self):
        import alert_attribution as T
        X = pd.DataFrame(np.abs(np.random.default_rng(5).normal(0, 1, (2000, len(D.J6V3)))), columns=D.J6V3)

        def tails(o):
            T.VIS_VARS = D.J6V3
            return T.Reference([SimpleNamespace(X=X)]), {"pool-P": 2000}
        s = self.d / "res"
        with mock.patch.object(RC, "tails_dev", tails), \
             mock.patch("freeze_baselines.load_a7", lambda f: (Stub7(), {})):
            RC.main(self.args("evaluate", s))
            v = json.loads((s / "verdicts.json").read_text())
            self.assertEqual(sorted(v), sorted(RC.FAMILY + ["H6"]))
            for n in RC.FAMILY:
                self.assertIn(v[n]["verdict"], ("confirmed", "disconfirmed", "criterion not met"))
                self.assertIsNotNone(v[n]["p_holm"])
            h = pd.read_csv(s / "hypotheses.csv")
            self.assertEqual(len(h[h.hypothesis == "H5"]), 6)
            self.assertEqual(len(h[h.hypothesis == "H2a"]), 4)
            self.assertTrue(h.g4.notna().all() or h[h.hypothesis.isin(["H4", "H7", "H8"])].g4.isna().all())
            m = pd.read_csv(s / "models.csv")
            self.assertEqual(set(m.subset), {"all", "P", "R", "without_D4n2"})
            self.assertEqual(set(m.seed), {0, 1, 2, 3, 4})
            dt = pd.read_csv(s / "details.csv")
            self.assertIn("C5", set(dt.group))
            j = json.loads((s / "journal.json").read_text())
            self.assertEqual(j["executions"]["C5"], 1)
            for f in ("summary-VII.md", "a7.csv", "a8.csv", "h3.csv", "h4.csv", "h5.csv", "false-alarms-per-day.csv",
                      "executions.csv.gz", "scores-g0.npz"):
                self.assertTrue((s / f).exists(), f)
            with self.assertRaises(SystemExit):
                RC.main(self.args("evaluate", s))


if __name__ == "__main__":
    unittest.main()
