"""Tests of the reference-count mode of the subsampling on fake data."""
from __future__ import annotations

import csv
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import subsample as se

SCRIPT = HERE.parent / "subsample.py"
T0 = 1_790_000_000_000.0
COLS = ["capture_file", "id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
        "bidirectional_first_seen_ms", "class", "scenario", "execution_id", "phase",
        "baseline_id", "difficulty", "ticket_id", "zone", "transit", "involves_actor"]


def iso(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t / 1000, tz=timezone.utc).isoformat(timespec="milliseconds") \
        .replace("+00:00", "Z")


class TestSplit(unittest.TestCase):
    def test_split(self):
        q = se.shared_equitable({"a": 3, "b": 100, "c": 50, "d": 5}, 40)
        self.assertEqual(sum(q.values()), 40)
        self.assertEqual((q["a"], q["d"]), (3, 5))
        self.assertEqual(sorted((q["b"], q["c"])), [16, 16])
        self.assertEqual(se.shared_equitable({"a": 3, "b": 4}, 10), {"a": 3, "b": 4})
        self.assertEqual(se.shared_equitable({"a": 3}, 0), {"a": 0})


class TestNested(unittest.TestCase):
    def test_all_executions_served(self):
        counts = {}
        for e in range(15):
            for r in range(3):
                counts[(f"C1-{e:03d}-R", ("supervision", "6", "172.30.20.21", f"172.30.20.1{r + 1}", "502"))] = 2000
            for port in range(3000):
                counts[(f"C1-{e:03d}-R", ("supervision", "6", f"172.30.20.{100 + e}", "172.30.20.11", str(port)))] = 1
        q = se.shared_nested(counts, 2199, seed=5)
        self.assertEqual(sum(q.values()), 2199)
        by_exec = Counter()
        for (e, _), n in q.items():
            by_exec[e] += n
        self.assertEqual(len(by_exec), 15)
        self.assertLessEqual(max(by_exec.values()) - min(by_exec.values()), 1)
        ports = sorted(int(l[4]) for (e, l), n in q.items() if n and e == "C1-000-R" and l[2] != "172.30.20.21")
        self.assertGreater(max(ports), 2000)
        self.assertEqual(q, se.shared_nested(counts, 2199, seed=5))


class TestReference(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.truth, self.flow_rows, self.output = d / "orch", d / "lab", d / "out"
        for p in (self.truth, self.flow_rows):
            p.mkdir()
        plan = ["ordre,execution_id,scenario,classe"]
        rnd = random.Random(3)
        lines = []
        for e, (scen, cl) in enumerate([("C1", "attack"), ("C1", "attack"), ("B2", "legit_change")]):
            eid = f"{scen}-{e:03d}-R"
            plan.append(f"{e},{eid},{scen},{cl}")
            t = T0 + e * 1_000_000
            recs = [{"type": "interval", "phase": "active", "t_start": iso(t), "t_end": iso(t + 600_000),
                     "class": cl, "scenario": scen, "execution_id": eid}]
            (self.truth / f"{eid}.truth.jsonl").write_text("\n".join(map(json.dumps, recs)))
            for i in range(300):
                lines.append(("supervision", "172.30.20.21", "172.30.20.11", t + rnd.uniform(0, 6e5),
                               cl, scen, eid))
            for i in range(4):
                lines.append(("field", "172.30.10.11", "172.30.10.10", t + rnd.uniform(0, 6e5),
                               cl, scen, eid))
        for i in range(500):
            t = T0 + rnd.uniform(0, 2_600_000)
            lines.append(("supervision", "172.30.20.33", "172.30.20.12", t, "normal", "", ""))
        lines.append(("supervision", "172.30.20.21", "172.30.20.11", T0 + 5000, "attack", "C1", "C1-999"))
        (d / "plan.csv").write_text("\n".join(plan) + "\n")
        self.plan = d / "plan.csv"
        rnd.shuffle(lines)
        for k in range(3):
            with (self.flow_rows / f"supervision_{k}.labeled.csv").open("w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=COLS)
                w.writeheader()
                for j, (z, s, dd, t, cl, scen, eid) in enumerate(lines[k::3]):
                    w.writerow({"capture_file": "x", "id": j, "src_ip": s, "src_port": rnd.randint(1, 9999),
                                "dst_ip": dd, "dst_port": 502, "protocol": 6,
                                "bidirectional_first_seen_ms": t, "class": cl, "scenario": scen,
                                "execution_id": eid, "zone": z, "transit": 0})
        self.ref = d / "ref.csv"
        with self.ref.open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["class", "scenario", "transit"])
            w.writeheader()
            for cl, scen, n in (("attack", "C1", 50), ("legit_change", "B2", 20), ("normal", "", 30)):
                w.writerows({"class": cl, "scenario": scen, "transit": 0} for _ in range(n))

    def tearDown(self):
        self.tmp.cleanup()

    def launch(self, *extra, output=None):
        cmd = [sys.executable, str(SCRIPT), "--flow-rows", str(self.flow_rows), "--output", str(output or self.output),
               "--plan", str(self.plan), "--truth", str(self.truth), "--seed", "11", *extra]
        return subprocess.run(cmd, capture_output=True, text=True, check=True)

    def result(self, d):
        rows = []
        for p in sorted(d.glob("*.balanced.csv")):
            with p.open() as fh:
                rows += [(p.name, r["id"], r["class"], r["scenario"], r["zone"]) for r in csv.DictReader(fh)]
        return rows

    def test_counts_and_strata(self):
        self.launch("--counts-ref", str(self.ref))
        rows = self.result(self.output)
        c = Counter((r[2], r[3]) for r in rows)
        self.assertEqual(c, Counter({("attack", "C1"): 50, ("legit_change", "B2"): 20, ("normal", ""): 30}))
        field = Counter((r[2], r[3]) for r in rows if r[4] == "field")
        self.assertEqual(field[("attack", "C1")], 8)
        self.assertEqual(field[("legit_change", "B2")], 4)
        man = json.loads((self.output / "sub_echantillonnage.manifest.json").read_text())
        self.assertEqual(man["classes_after"], {"attack": 50, "legit_change": 20, "normal": 30})
        self.assertEqual(man["scope"]["execution_ids_seen"], 3)

    def test_deterministic(self):
        self.launch("--counts-ref", str(self.ref))
        self.launch("--counts-ref", str(self.ref), output=self.output.with_name("out2"))
        self.assertEqual(self.result(self.output), self.result(self.output.with_name("out2")))

    def test_transitions_excluded(self):
        self.launch("--counts-ref", str(self.ref))
        rows = self.result(self.output)
        kept = set((r[0].replace(".balanced", ".labeled"), r[1]) for r in rows if r[2] == "normal")
        for p in self.flow_rows.glob("*.labeled.csv"):
            with p.open() as fh:
                for r in csv.DictReader(fh):
                    if (p.name, r["id"]) in kept:
                        t = float(r["bidirectional_first_seen_ms"]) - T0
                        self.assertTrue(any(e * 1e6 <= t <= e * 1e6 + 6e5 for e in range(3)), t)

    def test_schemas_melanges(self):
        src = self.flow_rows / "supervision_1.labeled.csv"
        rows = list(csv.DictReader(src.open()))
        cols = [c for c in COLS if c != "involves_actor"]
        with src.open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        (self.flow_rows / "iiot_20200101T000000Z.labeled.csv").write_text("a,b\n1,2\n")
        self.launch("--counts-ref", str(self.ref))
        headers = {p.read_text().splitlines()[0] for p in self.output.glob("*.balanced.csv")}
        self.assertEqual(len(headers), 1)
        self.assertIn("involves_actor", headers.pop())
        self.assertEqual(sum(1 for _ in self.result(self.output)), 100)

    def test_name_prefilter(self):
        import subsample as m
        d = Path(self.tmp.name) / "pf"
        d.mkdir()
        for n in ("supervision_20261102T120000Z", "supervision_20261001T000000Z", "field_sansdate"):
            (d / f"{n}.labeled.csv").write_text("x\n")
        from datetime import datetime, timezone
        t = datetime(2026, 11, 2, 12, 30, tzinfo=timezone.utc).timestamp() * 1000
        names = [p.name for p in m.files_period(d, t, t + 3.6e6)]
        self.assertEqual(sorted(names), sorted(["supervision_20261102T120000Z.labeled.csv",
                                               "field_sansdate.labeled.csv"]))

    @unittest.skipUnless(os.environ.get("Sub_V1"), "SOUS_V1 not provided")
    def test_default_mode_unchanged(self):
        self.launch()
        v1 = self.output.with_name("v1")
        subprocess.run([sys.executable, os.environ["Sub_V1"], "--flow-rows", str(self.flow_rows), "--output", str(v1),
                        "--plan", str(self.plan), "--truth", str(self.truth), "--seed", "11"],
                       capture_output=True, text=True, check=True)
        self.assertEqual(self.result(self.output), self.result(v1))
        for p in v1.glob("*.balanced.csv"):
            self.assertEqual(p.read_bytes(), (self.output / p.name).read_bytes())


if __name__ == "__main__":
    unittest.main()


class TestActorPriority(unittest.TestCase):
    """Actor flows are taken before routine flows; the group count is unchanged."""

    def test_retain(self):
        lines = [{"execution_id": "D3-001", "_src": "f", "_row": i, "class": "disguised_attack",
                   "involves_actor": "1" if i % 20 == 0 else "0"} for i in range(100)]
        r = se.keep(lines, 10, seed=1, selector=lambda x: True)
        self.assertEqual(len(r), 10)
        self.assertTrue({("f", i) for i in range(0, 100, 20)} <= r)
        r = se.keep(lines, 3, seed=1, selector=lambda x: True)
        self.assertEqual(len(r), 3)
        self.assertTrue(all(i % 20 == 0 for _, i in r))
        se.PRIORITY_ACTOR = False
        try:
            r = se.keep(lines, 10, seed=1, selector=lambda x: True)
            self.assertEqual(len(r), 10)
        finally:
            se.PRIORITY_ACTOR = True


class TestPriorityReference(TestReference):
    def setUp(self):
        super().setUp()
        self.actions = set()
        for p in sorted(self.flow_rows.glob("*.labeled.csv")):
            with p.open() as fh:
                rows = list(csv.DictReader(fh))
            for r in rows:
                if r["scenario"] == "B2" and r["zone"] == "supervision" and len(self.actions) < 3:
                    r["involves_actor"] = "1"
                    self.actions.add((p.name.replace(".labeled.csv", ".balanced.csv"), r["id"]))
            with p.open("w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=COLS)
                w.writeheader()
                w.writerows(rows)

    def test_actions_kept(self):
        self.launch("--counts-ref", str(self.ref))
        res = self.result(self.output)
        kept_pairs = {(f, i) for f, i, cl, sc, z in res}
        self.assertTrue(self.actions <= kept_pairs)
        self.assertEqual(sum(1 for r in res if r[3] == "B2"), 20)
        m = json.loads((self.output / "sub_echantillonnage.manifest.json").read_text())
        self.assertEqual(m["flows_actor"]["legit_change/B2"], {"seen": 3, "kept": 3})
