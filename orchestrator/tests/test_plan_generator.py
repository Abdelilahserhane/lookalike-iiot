"""v3 plan generator: replayability, composition, sequences, segments."""
import copy
import hashlib
import sys
import unittest
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import plan_generator as g
import identifiers as idf

SEED = hashlib.sha256(b"essai-recette").hexdigest()
COMP = g.load_composition()


def plan(seed=SEED, comp=COMP):
    return g.build(copy.deepcopy(comp), seed, "tst")


class TestSeed(unittest.TestCase):
    def test_vector(self):
        block = "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"
        expected = hashlib.sha256(b"manifeste\n" + block.encode()).hexdigest()
        self.assertEqual(g.seed_freeze(b"manifeste\n", block), expected)
        self.assertEqual(g.seed_freeze(b"manifeste\n", block.upper()), expected)

    def test_invalid_hash(self):
        with self.assertRaises(ValueError):
            g.seed_freeze(b"m", "1234")


class TestPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = plan()

    def test_replayable_byte_for_byte(self):
        a = g.csv_text(self.p, "#\n")
        self.assertEqual(a, g.csv_text(plan(), "#\n"))
        self.assertNotEqual(a, g.csv_text(plan(hashlib.sha256(b"autre").hexdigest()), "#\n"))

    def test_check_compliant(self):
        c = g.check(self.p, COMP)
        self.assertTrue(c["conforme"], c["erreurs"])
        self.assertEqual(c["par_regime"], {"P": 280, "R": 280})
        self.assertEqual(c["blocs_normaux"], 24)
        self.assertEqual(c["n3_ce"], 140)

    def test_counts_per_regime(self):
        r = [l for l in self.p if l["regime"] == "P" and l["bloc"] not in ("normal", "leurre")]
        n = Counter(l["bloc"] for l in r)
        self.assertEqual(n, {"B": 111, "n1": 20, "n2": 24, "n3": 48, "CE": 12,
                             "post_long": 20, "C": 45})
        b2 = Counter(l["variante"] for l in r if l["bloc"] == "B" and l["paire"] == 2)
        self.assertEqual(b2, {"a": 7, "b": 7, "c": 7})

    def test_alternating_balanced_segments(self):
        segs = Counter((l["segment"], l["regime"]) for l in self.p
                       if l["bloc"] not in ("normal", "leurre"))
        self.assertEqual(sorted(segs), [(1, "P"), (2, "R"), (3, "P"), (4, "R")])
        self.assertEqual(segs[(1, "P")] + segs[(3, "P")], 280)
        self.assertLessEqual(abs(segs[(1, "P")] - segs[(3, "P")]), 10)

    def test_strata_split_in_two(self):
        per = defaultdict(Counter)
        for l in self.p:
            if l["bloc"] in ("normal", "leurre"):
                continue
            per[(l["regime"], l["bloc"], l["scenario"], l["niveau"], l["forme"])][l["segment"]] += 1
        for k, c in per.items():
            v = list(c.values()) + [0] * (2 - len(c))
            self.assertLessEqual(abs(v[0] - v[1]), 2, k)

    def test_n3_right_after_its_source(self):
        real = [l for l in self.p if l["bloc"] not in ("normal", "leurre")]
        for prev, l in zip(real, real[1:]):
            if l["ticket"] == "fenetre_b":
                self.assertEqual(l["source_b"], prev["identifiant"])
                self.assertEqual((prev["bloc"], prev["paire"], prev["variante"]),
                                 ("B", l["paire"], l["variante"]))
        sources = [l["source_b"] for l in real if l["source_b"]]
        self.assertEqual(len(sources), len(set(sources)))

    def test_long_post_never_source(self):
        ids_pl = {l["identifiant"] for l in self.p if l["bloc"] == "post_long" and l["classe"] == "legit_change"}
        self.assertFalse(ids_pl & {l["source_b"] for l in self.p})

    def test_decoys_in_normal_blocks(self):
        prev = None
        for l in self.p:
            if l["bloc"] == "leurre":
                self.assertIn(prev["bloc"], ("normal", "leurre"))
                self.assertTrue(2700 <= l["decalage_s"] <= 10800)
                self.assertEqual(l["identifiant"] if "identifiant" in l else "", "")
            prev = l
        c = g.check(self.p, COMP)
        self.assertAlmostEqual(c["leurres"] / c["tickets_b"], 0.10, delta=0.02)

    def test_segments_open_on_a_normal(self):
        for seg in range(1, 5):
            self.assertEqual(next(l for l in self.p if l["segment"] == seg)["bloc"], "normal")

    def test_draws(self):
        for l in self.p:
            if l["bloc"] in ("normal", "leurre"):
                continue
            self.assertTrue(240 <= l["pre_s"] <= 480)
            if l["bloc"] == "post_long":
                self.assertEqual(l["post_s"], 2400)
            elif l["scenario"] == "C6":
                self.assertEqual((l["post_s"], l["surcharge"]), (120, "duree=8"))
            else:
                self.assertTrue(240 <= l["post_s"] <= 480)
            self.assertEqual(l["maintien_s"], 300 if l["classe"] == "legit_change" else 0)
            self.assertEqual(bool(l["atk_ip"]), l["acteur"] == "atk")
            if l["paire"] == 2 and l["bloc"] != "CE":
                lo, hi = (16, 29) if l["classe"] == "legit_change" else (33, 55)
                self.assertTrue(lo <= l["amplitude_eng"] <= hi)
                self.assertIsInstance(l["amplitude_eng"], int)

    def test_cadences_per_normal_block(self):
        """One rate per normal block, within bounds, on the grid, same law for P' and R', other draws unchanged."""
        normals = [l for l in self.p if l["bloc"] == "normal"]
        self.assertEqual(len(normals), 24)
        for l in normals:
            self.assertTrue(500 <= l["cadence_hmi_ms"] <= 2000 and l["cadence_hmi_ms"] % 100 == 0)
            self.assertTrue(1.0 <= l["cadence_opcua_s"] <= 3.0)
            self.assertAlmostEqual(l["cadence_opcua_s"] * 10, round(l["cadence_opcua_s"] * 10))
        for l in self.p:
            if l["bloc"] != "normal":
                self.assertIsNone(l.get("cadence_hmi_ms"))
        self.assertGreater(len({l["cadence_hmi_ms"] for l in normals}), 5)
        without = {k: v for k, v in COMP.items() if k != "cadences"}
        other = plan(comp=without)
        keys = [c for c in g.COLUMNS if not c.startswith("cadence_")]
        self.assertEqual([{c: l.get(c) for c in keys} for l in other],
                         [{c: l.get(c) for c in keys} for l in self.p])
        bad = [dict(l) for l in self.p]
        next(l for l in bad if l["bloc"] == "normal")["cadence_hmi_ms"] = 5000
        self.assertFalse(g.check(bad, COMP)["conforme"])

    def test_n3_forms(self):
        f = Counter((l["paire"], l["forme"]) for l in self.p if l["bloc"] == "n3" and l["regime"] == "P")
        self.assertEqual(f[(6, "6b")], 4)
        self.assertEqual(f[(4, "sujet")], 4)
        self.assertEqual(f[(5, "m4")], 2)

    def test_opaque_identifiers(self):
        ids = [l["identifiant"] for l in self.p if l["bloc"] != "leurre"]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(idf.is_opaque(i) for i in ids))

    def test_check_detects_violations(self):
        p = copy.deepcopy(self.p)
        i = next(k for k, l in enumerate(p) if l["ticket"] == "fenetre_b")
        p[i], p[i - 1] = p[i - 1], p[i]
        self.assertFalse(g.check(p, COMP)["conforme"])
        p = copy.deepcopy(self.p)
        p.pop(next(k for k, l in enumerate(p) if l["bloc"] == "C"))
        self.assertIn("counts", " ".join(g.check(p, COMP)["erreurs"]))


class TestComposition(unittest.TestCase):
    def test_blind(self):
        c = copy.deepcopy(COMP)
        c["aveugle"] = True
        self.assertEqual(g.check(plan(comp=c), c)["par_regime"], {"P": 286, "R": 286})

    def test_insufficient_tickets(self):
        c = copy.deepcopy(COMP)
        c["blocs"]["CE"]["n"] = 10
        with self.assertRaisesRegex(ValueError, "no more B ticket"):
            plan(comp=c)


class TestDecoysRB9b(unittest.TestCase):
    """The pair and variant of a decoy are those of a real ticket of its segment."""

    def test_decoy_copies_a_segment_ticket(self):
        comp = g.load_composition()
        plan = g.build(comp, hashlib.sha256(b"rb9b").hexdigest(), "tst")
        for seg in {l["segment"] for l in plan}:
            ls = [l for l in plan if l["segment"] == seg]
            real = {(l["paire"], l["variante"]) for l in ls if l["ticket"] == "genere"}
            for l in (x for x in ls if x["bloc"] == "leurre"):
                self.assertIn((l["paire"], l["variante"]), real)
                self.assertEqual(l["acteur"], comp["paires"][l["paire"]]["b"])

    def test_same_law_as_real_ones(self):
        comp = g.load_composition()
        from collections import Counter
        lr, re_ = Counter(), Counter()
        for k in range(20):
            plan = g.build(comp, hashlib.sha256(f"rb9b-{k}".encode()).hexdigest(), "tst")
            lr.update(l["paire"] for l in plan if l["bloc"] == "leurre")
            re_.update(l["paire"] for l in plan if l["ticket"] == "genere")
        n_l, n_r = sum(lr.values()), sum(re_.values())
        self.assertGreater(n_l, 400)
        for p in comp["paires"]:
            self.assertAlmostEqual(lr[p] / n_l, re_[p] / n_r, delta=0.05, msg=f"pair {p}")
        self.assertAlmostEqual(re_[2] / n_r, 31 / 121, places=3)


class TestAcceptanceComposition(unittest.TestCase):
    """Plan of the acceptance mini-batch (plans/v3/composition-recette.yaml)."""

    def test_acceptance_plan(self):
        comp = g.load_composition(g.COMPOSITION.with_name("composition-recette.yaml"))
        plan = g.build(comp, hashlib.sha256(b"recette-b9").hexdigest(), "rv3")
        ctl = g.check(plan, comp)
        self.assertTrue(ctl["conforme"], ctl["erreurs"])
        self.assertEqual(ctl["par_regime"], {"P": 25, "R": 25})
        self.assertEqual(ctl["blocs_normaux"], 4)
        for seg in (1, 2, 3, 4):
            ls = [l for l in plan if l["segment"] == seg]
            self.assertGreaterEqual(sum(l["bloc"] == "leurre" for l in ls), 1, seg)
        blocks = {l["bloc"] for l in plan}
        self.assertTrue({"B", "n1", "n2", "n3", "CE", "post_long", "C", "normal", "leurre"} <= blocks)
        self.assertTrue(all(idf.is_opaque(l["identifiant"]) for l in plan if l["bloc"] != "leurre"))


if __name__ == "__main__":
    unittest.main()
