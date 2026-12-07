"""v3 plan loop on a simulated testbed: regimes, normal blocks, decoys, n3 tickets, refusal and replay, resumption."""
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import plan_generator as g
import engine as orch
import run_plan as v2
import run_plan_v3 as rp
import tickets as tk

ENV = {"grandeur": "x", "bornes": [0, 1], "delai_s": 60}
SCEN = {
    1: {"cible": "plc1", "action": {"type": "televerser_programme", "acteur": "ews",
                                     "programme": "plc1_niveau_v4.st", "enveloppe": ENV}},
    2: {"cible": "plc2", "action": {"type": "ecrire_hmi", "acteur": "hmi",
                                     "objet_attendu": {"tags": ["t"]}, "enveloppe": ENV},
        "variantes": {"c": {"objet_attendu": {"tags": ["t", "h"]}}}},
    3: {"cible": "plc1", "action": {"type": "runtime_plc", "acteur": "ews",
                                     "objet_attendu": {"sequence": "s"}, "enveloppe": ENV}},
    4: {"cible": "broker", "action": {"type": "ajouter_capteur", "acteur": "iiot",
                                       "objet_attendu": {"id": "i"}, "enveloppe": ENV}},
    5: {"cible": "broker", "action": {"type": "mettre_a_jour_image", "acteur": "iiot",
                                       "objet_attendu": {"v": "0.2"}, "enveloppe": ENV}},
    6: {"cible": "plc1", "action": {"type": "lire_massif", "acteur": "ews",
                                     "objet_attendu": {"p": "tous"}, "enveloppe": ENV}},
}


def value(cmd, opt):
    return cmd[cmd.index(opt) + 1] if opt in cmd else None


class SimulatedBench:
    """Answers the commands of the loop as the testbed would."""

    def __init__(self, collection: tk.Collection, refuse=(), fail_on=()):
        self.col, self.refuse, self.fail_on = collection, set(refuse), set(fail_on)
        self.regimes, self.orch, self.cadences = [], [], []

    def __call__(self, cmd, **_kw):
        if "regime.sh" in " ".join(cmd):
            if cmd[2] != "cadence":
                self.regimes.append(cmd[2])
            if "--hmi-ms" in cmd:
                self.cadences.append((value(cmd, "--hmi-ms"), value(cmd, "--opcua-s")))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        eid, scen = value(cmd, "--execution-id"), value(cmd, "--scenario")
        self.orch.append(cmd)
        if eid in self.refuse:
            self.refuse.discard(eid)
            return subprocess.CompletedProcess(cmd, rp.CODE_REFUSAL, "", "refused")
        if eid in self.fail_on:
            self.fail_on.discard(eid)
            return subprocess.CompletedProcess(cmd, 1, json.dumps({"restauration_ok": False}), "")
        if scen.startswith("B"):
            t = tk.build(workstation="ews", target="plc1", nature="consigne",
                              object_expected={"o": 1}, envelope=ENV,
                              t_action=datetime.now(timezone.utc), rng=__import__("random").Random(),
                              prefix="tst")
            self.col.emit(t, execution_id=eid, pair=int(value(cmd, "--pair")),
                             variant=value(cmd, "--variant"), regime=value(cmd, "--regime"))
        b = int(value(cmd, "--baseline-id"))
        tally = {"execution_id": eid, "restauration_ok": True,
                 "baseline_id_suivant": b + 1 if scen.startswith("B") else b}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(tally) + "\n", "")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.TemporaryDirectory()
        r = Path(cls.d.name)
        cls.scen_dir = r / "scenarios"
        cls.scen_dir.mkdir()
        for p, s in SCEN.items():
            (cls.scen_dir / f"B{p}.yaml").write_text(json.dumps(s), encoding="utf-8")
        plan = g.build(g.load_composition(), hashlib.sha256(b"b8b").hexdigest(), "tst")
        cls.plan_csv = r / "plan.csv"
        cls.plan_csv.write_text(g.csv_text(plan, "# essai\n"), encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.d.cleanup()

    def options(self, root: Path, dry=False):
        return Namespace(collection=root / "collecte", prefix="tst", output=root / "runs",
                         compose_dir=root, scen_dir=self.scen_dir, accel=1, boot_s=0,
                         transition_s=900, baseline_id=0, continue_on_error=False, dry_run=dry)

    def loop(self, root: Path, bench=None, dry=False):
        o = self.options(root, dry)
        o.output.mkdir(parents=True, exist_ok=True)
        col = tk.Collection(o.collection, "tst")
        bench = bench or SimulatedBench(col)
        b = rp.Looper(o, run=bench, sleep=lambda s: None)
        with mock.patch.object(v2.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 0, "", "")), \
                redirect_stdout(io.StringIO()):
            res = b.loop(v2.read_plan(self.plan_csv))
        return res, bench, col, o


class TestLoop(Base):
    def test_complete_plan(self):
        with tempfile.TemporaryDirectory() as d:
            res, bench, col, o = self.loop(Path(d))
            self.assertEqual(bench.regimes, ["P", "R", "P", "R"])
            self.assertEqual((res["joues"], res["normaux"], res["leurres"], res["refus"]),
                             (560, 24, 24, 0))
            ctl = tk.check(col)
            self.assertTrue(ctl["conforme"], ctl["erreurs"])
            self.assertEqual((ctl["tickets"], ctl["leurres"]), (242 + 24, 24))
            private = {r["execution_id"]: r["ticket_id"] for r in tk.Collection._read(col.tickets)}
            plan = {r["identifiant"]: r for r in v2.read_plan(self.plan_csv) if r["identifiant"]}
            n = 0
            for cmd in bench.orch:
                row = plan[value(cmd, "--execution-id")]
                if row["ticket"] == "fenetre_b":
                    self.assertEqual(value(cmd, "--ticket"), private[row["source_b"]])
                    n += 1
                else:
                    self.assertIsNone(value(cmd, "--ticket"))
                if row["amplitude_eng"]:
                    self.assertEqual(value(cmd, "--amplitude"), row["amplitude_eng"])
            self.assertEqual(n, 140)
            self.assertEqual(res["baseline_id_final"], 242)
            normals = sorted(o.output.glob("*.truth.jsonl"))
            truths = [json.loads(l) for f in normals for l in f.read_text().splitlines()]
            self.assertEqual(sum(v["class"] == "normal" for v in truths), 24)

    def test_cadences_per_normal_block(self):
        """Each normal block runs at ITS polling rates."""
        with tempfile.TemporaryDirectory() as d:
            res, bench, col, o = self.loop(Path(d))
            normals = [r for r in v2.read_plan(self.plan_csv) if r["bloc"] == "normal"]
            wanted = [(r["cadence_hmi_ms"], r["cadence_opcua_s"]) for r in normals]
            expected = [c for i, c in enumerate(wanted) if i == 0 or c != wanted[i - 1]
                       or normals[i]["segment"] != normals[i - 1]["segment"]]
            self.assertEqual(bench.cadences, expected)
            prog = [json.loads(l) for l in (o.output / "plan.progress.jsonl").read_text().splitlines()]
            views = [tuple(r["cadence"]) for r in prog if r.get("type") == "normal"]
            self.assertEqual(views, wanted)

    def test_refusal_then_replay(self):
        plan = v2.read_plan(self.plan_csv)
        d_id = next(r["identifiant"] for r in plan if r["bloc"] == "n3" and r["segment"] == "1")
        with tempfile.TemporaryDirectory() as d:
            o = self.options(Path(d))
            bench = SimulatedBench(tk.Collection(o.collection, "tst"), refuse={d_id})
            res, bench, col, o = self.loop(Path(d), bench)
            self.assertEqual((res["refus"], res["rejoues"], res["abandons"]), (1, 1, 0))
            self.assertEqual(res["joues"], 561)
            datasets = [c for c in bench.orch if value(c, "--execution-id") == d_id]
            self.assertEqual(len(datasets), 2)
            added_id = value(bench.orch[bench.orch.index(datasets[1]) - 1], "--execution-id")
            self.assertNotIn(added_id, {r["identifiant"] for r in plan})
            private = {r["execution_id"]: r["ticket_id"] for r in tk.Collection._read(col.tickets)}
            self.assertEqual(value(datasets[1], "--ticket"), private[added_id])
            table = (o.collection / "prive" / "identifiants.csv").read_text()
            self.assertIn(added_id, table)
            first_seg2 = next(r["identifiant"] for r in plan
                                if r["segment"] == "2" and r["bloc"] not in ("normal", "leurre"))
            order = [value(c, "--execution-id") for c in bench.orch]
            self.assertLess(order.index(d_id, order.index(d_id) + 1), order.index(first_seg2))

    def test_reprise(self):
        plan = v2.read_plan(self.plan_csv)
        broken = [r["identifiant"] for r in plan if r["bloc"] == "C"][3]
        with tempfile.TemporaryDirectory() as d:
            o = self.options(Path(d))
            bench = SimulatedBench(tk.Collection(o.collection, "tst"), fail_on={broken})
            with self.assertRaises(SystemExit):
                self.loop(Path(d), bench)
            n1 = len(bench.orch)
            res, banc2, _c, _o = self.loop(Path(d), bench)
            played = [value(c, "--execution-id") for c in bench.orch[n1:]]
            self.assertEqual(played[0], broken)
            self.assertEqual(len(set(value(c, "--execution-id") for c in bench.orch)), 560)
            self.assertEqual(bench.regimes.count("P"), 2)

    def test_max_failures(self):
        """Failure threshold: 2 failures tolerated with a limit of 2, the 3rd one stops."""
        plan = v2.read_plan(self.plan_csv)
        cs = [r["identifiant"] for r in plan if r["bloc"] == "C"][:3]
        with tempfile.TemporaryDirectory() as d:
            o = self.options(Path(d))
            o.max_failures = 2
            o.output.mkdir(parents=True, exist_ok=True)
            bench = SimulatedBench(tk.Collection(o.collection, "tst"), fail_on=set(cs))
            b = rp.Looper(o, run=bench, sleep=lambda s: None)
            with mock.patch.object(v2.subprocess, "run",
                                   return_value=subprocess.CompletedProcess([], 0, "", "")), \
                    redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as e:
                b.loop(v2.read_plan(self.plan_csv))
            self.assertIn("3 failure(s)", str(e.exception))
            self.assertEqual(b.tally["echecs"], 3)
            played = [value(c, "--execution-id") for c in bench.orch]
            self.assertEqual(played[-1], [x for x in played if x in cs][-1])

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            res, bench, col, o = self.loop(Path(d), dry=True)
            self.assertEqual((res["joues"], bench.orch, bench.regimes), (560, [], []))
            self.assertFalse(col.public.exists())
            self.assertFalse((o.output / "plan.progress.jsonl").exists())


class TestOrchestrateur(unittest.TestCase):
    def test_amplitude(self):
        scen_b = {"amplitude": {"champ": "valeur", "facteur": 1}}
        self.assertEqual(orch.surcharge_amplitude(scen_b, {}, 24.3), "valeur=24")
        d = {"amplitude_champ": "valeur", "amplitude_facteur": 10}
        self.assertEqual(orch.surcharge_amplitude({}, d, 45.6), "valeur=456")
        self.assertIsNone(orch.surcharge_amplitude({}, {}, 1.0))

    def test_refusal_code_3(self):
        with tempfile.TemporaryDirectory() as d:
            o = Namespace(collection=Path(d), prefix="tst", regime="P", variant="a", pair=2,
                          execution_id="tst-0000000d", ticket=None)
            with self.assertRaises(SystemExit) as e, redirect_stdout(io.StringIO()), \
                    mock.patch("sys.stderr", io.StringIO()):
                orch.ticket_v3(o, {"cible": "plc2"}, {"ticket": "fenetre_b"}, datetime.now(timezone.utc))
            self.assertEqual(e.exception.code, rp.CODE_REFUSAL)

    def test_decoy_declaration(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            for p, s in SCEN.items():
                (sd / f"B{p}.yaml").write_text(json.dumps(s), encoding="utf-8")
            dec = rp.declaration_b(1, "a", sd)
            self.assertEqual(len(dec["objet"]["sha256"]), 64)
            self.assertEqual(rp.declaration_b(2, "c", sd)["objet"], {"tags": ["t", "h"]})


if __name__ == "__main__":
    unittest.main()
