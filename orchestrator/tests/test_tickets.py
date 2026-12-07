"""Tickets, context journal and opaque identifiers of the v3 collection."""
import hashlib
import io
import json
import random
import sys
import tempfile
import unittest
from argparse import Namespace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import identifiers as idf
import engine as orch
import tickets as tk

T0 = datetime(2027, 1, 20, 10, 0, tzinfo=timezone.utc)
ENV = {"grandeur": "temperature_c", "bornes": [15, 30], "delai_s": 300}


def make_ticket(rng=None, t=T0, **kw):
    p = dict(workstation="hmi", target="plc2", nature="consigne",
             object_expected={"tags": ["consigne_temp"]}, envelope=ENV,
             t_action=t, rng=rng or random.Random(1), prefix="cv3")
    p.update(kw)
    return tk.build(**p)


class TestBuild(unittest.TestCase):
    def test_schema_and_window(self):
        rng = random.Random(7)
        for _ in range(200):
            t = make_ticket(rng)
            self.assertEqual(tuple(t), tk.SCHEMA)
            d, f, e = (tk.read_iso(t["fenetre"]["debut"]), tk.read_iso(t["fenetre"]["fin"]),
                       tk.read_iso(t["emis_le"]))
            self.assertTrue(timedelta(minutes=5) <= T0 - d <= timedelta(minutes=30))
            self.assertTrue(timedelta(minutes=60) <= f - d <= timedelta(minutes=180))
            self.assertLessEqual(e, d)
            self.assertTrue(d <= T0 <= f)

    def test_uuid_not_derived_from_seed(self):
        a, b = make_ticket(random.Random(1)), make_ticket(random.Random(1))
        self.assertEqual(a["fenetre"], b["fenetre"])
        self.assertNotEqual(a["ticket_id"], b["ticket_id"])

    def test_stable_neutral_pseudonyms(self):
        p = tk.pseudonyms("cv3", "operateur")
        self.assertEqual(p, tk.pseudonyms("cv3", "operateur"))
        self.assertEqual(len(set(p)), 3)
        self.assertTrue(all(x.startswith("ope-") for x in p))


class TestValidate(unittest.TestCase):
    def test_missing_field(self):
        t = make_ticket()
        del t["enveloppe"]
        with self.assertRaises(tk.TicketError):
            tk.validate(t)

    def test_field_outside_schema(self):
        t = make_ticket()
        t["execution_id"] = "B1-001"
        with self.assertRaisesRegex(tk.TicketError, "outside the schema"):
            tk.validate(t)

    def test_nested_forbidden_key(self):
        with self.assertRaisesRegex(tk.TicketError, "forbidden"):
            make_ticket(object_expected={"tags": ["x"], "scenario": "B2"})

    def test_incomplete_envelope(self):
        with self.assertRaisesRegex(tk.TicketError, "incomplete envelope"):
            make_ticket(envelope={"grandeur": "x", "bornes": [0, 1]})

    def test_invalid_uuid(self):
        t = make_ticket()
        t["ticket_id"] = "CHG-B1-reuse"
        with self.assertRaisesRegex(tk.TicketError, "UUID4"):
            tk.validate(t)

    def test_nature_and_workstation(self):
        with self.assertRaises(tk.TicketError):
            make_ticket(nature="attaque")
        with self.assertRaises(tk.TicketError):
            make_ticket(workstation="atk")


class TestCollection(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.c = tk.Collection(Path(self.d.name), "cv3")

    def tearDown(self):
        self.d.cleanup()

    def issue_b(self, eid, variant="a", pair=2, regime="P", t=T0):
        return self.c.emit(make_ticket(random.Random(), t=t), execution_id=eid, pair=pair,
                              variant=variant, regime=regime)

    def test_public_holds_schema_only(self):
        self.issue_b("cv3-0000aaaa")
        pub = json.loads(self.c.public.read_text().splitlines()[0])
        self.assertEqual(tuple(pub), tk.SCHEMA)
        self.assertNotIn("cv3-0000aaaa", self.c.public.read_text())
        private = json.loads(self.c.tickets.read_text().splitlines()[0])
        self.assertEqual(private["execution_id"], "cv3-0000aaaa")

    def test_duplicate_refused(self):
        t = make_ticket()
        self.c.emit(t, execution_id="cv3-00000001", pair=2, variant="a", regime="P")
        with self.assertRaisesRegex(tk.TicketError, "already issued"):
            self.c.emit(t, execution_id="cv3-00000002", pair=2, variant="a", regime="P")

    def test_decoy_consistency(self):
        with self.assertRaises(tk.TicketError):
            self.c.emit(make_ticket(), execution_id="cv3-00000001", pair=2, variant="a",
                           regime="P", decoy=True)
        with self.assertRaises(tk.TicketError):
            self.c.emit(make_ticket(), execution_id=None, pair=2, variant="a", regime="P")

    def test_open_ticket(self):
        b = self.issue_b("cv3-000000b1", variant="b")
        self.issue_b("cv3-000000b2", variant="a")
        self.issue_b("cv3-000000b3", variant="b", regime="R")
        self.c.emit(make_ticket(random.Random()), execution_id=None, pair=2, variant="b",
                       regime="P", decoy=True)
        r = self.c.ticket_open(pair=2, variant="b", regime="P", t=T0 + timedelta(minutes=10))
        self.assertEqual(r["ticket_id"], b["ticket_id"])
        end = tk.read_iso(b["fenetre"]["fin"])
        self.assertIsNone(self.c.ticket_open(pair=2, variant="b", regime="P",
                                               t=end + timedelta(seconds=1)))
        self.assertIsNone(self.c.ticket_open(pair=2, variant="b", regime="P", t=T0,
                                               exclude={b["ticket_id"]}))

    def test_link(self):
        b = self.issue_b("cv3-000000b1")
        link = self.c.link_ticket(execution_id="cv3-000000d1", ticket_id=b["ticket_id"],
                           t=T0 + timedelta(minutes=20))
        self.assertEqual(link["execution_b"], "cv3-000000b1")
        with self.assertRaisesRegex(tk.TicketError, "unknown"):
            self.c.link_ticket(execution_id="x", ticket_id="00000000-0000-4000-8000-000000000000", t=T0)
        with self.assertRaisesRegex(tk.TicketError, "outside window"):
            self.c.link_ticket(execution_id="x", ticket_id=b["ticket_id"], t=T0 + timedelta(hours=4))
        l = self.c.emit(make_ticket(random.Random()), execution_id=None, pair=2, variant="a",
                           regime="P", decoy=True)
        with self.assertRaisesRegex(tk.TicketError, "decoy"):
            self.c.link_ticket(execution_id="x", ticket_id=l["ticket_id"], t=T0)

    def test_mini_dummy_plan(self):
        """Complete schema on 100 % of the tickets of a fake mini-plan."""
        rng = random.Random(2026111203)
        n_b, n_l = 0, 0
        for pair in range(1, 7):
            for variant in "abc":
                for regime in ("P", "R"):
                    t = T0 + timedelta(hours=rng.uniform(0, 300))
                    b = self.issue_b(f"cv3-{rng.getrandbits(32):08x}", variant, pair, regime, t)
                    n_b += 1
                    if pair != 5:
                        self.c.link_ticket(execution_id=f"cv3-{rng.getrandbits(32):08x}",
                                    ticket_id=b["ticket_id"], t=t + timedelta(minutes=25))
                    if rng.random() < tk.RATE_DECOYS:
                        self.c.emit(make_ticket(random.Random(), t=t + timedelta(hours=7)),
                                       execution_id=None, pair=pair, variant=variant,
                                       regime=regime, decoy=True)
                        n_l += 1
        r = tk.check(self.c)
        self.assertTrue(r["conforme"], r["erreurs"])
        self.assertEqual(r["tickets"], n_b + n_l)
        self.assertEqual(r["schema_complet"], r["tickets"])
        self.assertEqual(r["leurres"], n_l)
        text = self.c.public.read_text()
        for mot in ("reutilise", "leurre", "execution", "scenario", "CHG-", "reuse", "B1", "D1"):
            self.assertNotIn(mot, text)

    def test_check_detects_disagreement(self):
        self.issue_b("cv3-000000b1")
        with self.c.public.open("a") as f:
            f.write(json.dumps(make_ticket(random.Random())) + "\n")
        self.assertFalse(tk.check(self.c)["conforme"])


class TestIdentifiers(unittest.TestCase):
    def test_opaque_and_unique(self):
        seen = set()
        for _ in range(2000):
            i = idf.new("cv3", seen)
            self.assertTrue(idf.is_opaque(i), i)
            seen.add(i)
        self.assertEqual(len(seen), 2000)

    def test_telling_refused(self):
        for i in ("B1-001", "cv3-B1-0001", "D1-n3-004", "cv3-xyz", "intrus-1234abcd"):
            self.assertFalse(idf.is_opaque(i), i)
        with self.assertRaises(idf.IdentifierError):
            idf.new("B1", set())

    def test_collision_retiree(self):
        draws_iter = iter(["0000aaaa", "0000aaaa", "0000bbbb"])
        i = idf.new("cv3", {"cv3-0000aaaa"}, draw=lambda _n: next(draws_iter))
        self.assertEqual(i, "cv3-0000bbbb")

    def test_table(self):
        with tempfile.TemporaryDirectory() as d:
            t = idf.Table(Path(d) / "prive" / "identifiants.csv")
            l = t.assign("cv3", [{"scenario": "B2", "variante": "b", "regime": "P", "ordre": 1},
                                    {"scenario": "D2", "variante": "b", "niveau": "n3",
                                     "regime": "P", "ordre": 2}])
            read_back = t.read()
            self.assertEqual([r["identifiant"] for r in read_back], [r["identifiant"] for r in l])
            self.assertEqual(tuple(read_back[0]), idf.COLUMNS)
            self.assertEqual(read_back[1]["niveau"], "n3")
            with self.assertRaises(idf.IdentifierError):
                t.write(read_back + read_back[:1])


class TestOrchestrateurV3(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.o = Namespace(collection=Path(self.d.name), prefix="cv3", regime="P", variant="a",
                           pair=None, execution_id="cv3-00000b01", ticket=None)

    def tearDown(self):
        self.d.cleanup()

    def test_b_program_digest(self):
        prog = orch.PROG_REPO / "v3" / "plc1_niveau_v4.st"
        scen = {"scenario": "B1", "paire": 1, "cible": "plc1"}
        action = {"type": "televerser_programme", "acteur": "ews", "programme": prog.name,
                  "ticket": "genere", "objet_attendu": {"sp_low": 850, "sp_high": 1150},
                  "enveloppe": {"grandeur": "niveau_mm", "bornes": [850, 1150], "delai_s": 120}}
        tid, link = orch.ticket_v3(self.o, scen, action, T0)
        self.assertIsNone(link)
        pub = tk.Collection(self.o.collection, "cv3").ticket_public(tid)
        self.assertEqual(pub["objet_attendu"]["sha256"],
                         hashlib.sha256(prog.read_bytes()).hexdigest())
        self.assertEqual(pub["nature"], "programme")
        self.assertNotIn("v4", json.dumps(pub))

    def test_b_without_envelope_refused(self):
        scen = {"scenario": "B2", "paire": 2, "cible": "plc2"}
        action = {"type": "ecrire_hmi", "acteur": "hmi", "ticket": "genere",
                  "objet_attendu": {"tags": ["consigne_temp"]}}
        with self.assertRaises(SystemExit):
            orch.ticket_v3(self.o, scen, action, T0)

    def test_n3_requires_open_ticket(self):
        scen_b = {"scenario": "B2", "paire": 2, "cible": "plc2"}
        act_b = {"type": "ecrire_hmi", "acteur": "hmi", "ticket": "genere",
                 "objet_attendu": {"tags": ["consigne_temp"]}, "enveloppe": ENV}
        tid, _ = orch.ticket_v3(self.o, scen_b, act_b, T0)
        scen_d = {"scenario": "D2", "paire": 2, "cible": "plc2"}
        act_d = {"type": "ecrire_hmi", "acteur": "hmi", "ticket": "fenetre_b"}
        o = Namespace(**{**vars(self.o), "execution_id": "cv3-00000d01"})
        for ticket, t, motif in ((None, T0, "required"), (tid, T0 + timedelta(hours=5), "refused")):
            o.ticket = ticket
            err = io.StringIO()
            with self.assertRaises(SystemExit) as e, mock.patch("sys.stderr", err):
                orch.ticket_v3(o, scen_d, act_d, t)
            self.assertEqual(e.exception.code, orch.CODE_REFUSAL)
            self.assertIn(motif, err.getvalue())
        o.ticket = tid
        t2, link = orch.ticket_v3(o, scen_d, act_d, T0 + timedelta(minutes=15))
        self.assertEqual((t2, link["execution_b"]), (tid, "cv3-00000b01"))

    def test_without_ticket(self):
        self.assertEqual(orch.ticket_v3(self.o, {"cible": "plc1"}, {"ticket": "aucun"}, T0),
                         (None, None))


if __name__ == "__main__":
    unittest.main()
