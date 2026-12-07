"""Neutrality of the v3 collection: nothing that goes on the network names the class."""
import ast
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parent
sys.path.insert(0, str(HERE))
import actors
import engine as orch

PROG_V3 = REPO / "testbed" / "ews" / "programs" / "v3"
FORBIDDEN = re.compile(
    r"(?i)l[ée]gitime|malveill|jumeau|attaqu|d[ée]rive|annonc|ticket|intrus|exfil|"
    r"d[ée]guis|\bbase\b|\b[BCDX][0-9]\b|\bn[123]\b|\bCE\b|\bv[0-9]d?\b")


def st_comments(text: str) -> list[str]:
    return re.findall(r"\(\*.*?\*\)", text, flags=re.S)


class TestProgramsV3(unittest.TestCase):
    def test_programs_present(self):
        names = {p.name for p in PROG_V3.glob("*.st")}
        self.assertTrue({"plc1_niveau_v3.st", "plc1_niveau_v4.st", "plc1_niveau_v4d.st",
                         "plc1_niveau_1b.st", "plc1_niveau_1b-d.st", "plc1_niveau_1c.st",
                         "plc1_niveau_1c-d.st", "plc1_niveau_ce1.st"} <= names)

    def test_neutral_comments(self):
        for p in PROG_V3.glob("*.st"):
            for c in st_comments(p.read_text(encoding="utf-8")):
                self.assertIsNone(FORBIDDEN.search(c), f"{p.name} : {c[:80]!r}")

    def test_twin_differs_only_by_code(self):
        """Same comments for B and D: only the code changes."""
        for b, d in (("v4", "v4d"), ("1b", "1b-d"), ("1c", "1c-d")):
            a = (PROG_V3 / f"plc1_niveau_{b}.st").read_text(encoding="utf-8")
            x = (PROG_V3 / f"plc1_niveau_{d}.st").read_text(encoding="utf-8")
            self.assertEqual(st_comments(a), st_comments(x))
            diff = [(u, v) for u, v in zip(a.splitlines(), x.splitlines()) if u != v]
            self.assertEqual(len(diff), 1, d)
            self.assertIn("sp_high", diff[0][0])
            self.assertIn("1700", diff[0][1])

    def test_pair_1_variants(self):
        """Variants of pair 1 keep the comments of the program they derive from."""
        read = lambda n: (PROG_V3 / f"plc1_niveau_{n}.st").read_text(encoding="utf-8")
        b, c, e, v3, v4 = (read(n) for n in ("1b", "1c", "ce1", "v3", "v4"))
        self.assertIn("sp_low := 900", b)
        self.assertIn("T#10s", b)
        self.assertEqual(st_comments(b), st_comments(v4))
        self.assertIn("alarm_high    AT %MW13", c)
        self.assertIn("run_time_s    AT %MW14", c)
        self.assertIn("alarm_high := 1300", c)
        self.assertNotIn("min_off_ms", e)
        self.assertIn("sp_low := 850", e)
        self.assertIn("sp_high := 1150", e)
        self.assertEqual(st_comments(e), st_comments(v3))


class TestNeutralUpload(unittest.TestCase):
    def calls(self, actor, program, target="plc1"):
        with mock.patch.object(actors, "_exec", return_value={}) as ex:
            orch.run_action({"type": "televerser_programme", "acteur": actor,
                                  "programme": program, "nom_affiche": "PLC-1 niveau v4d"},
                                 target, None, "aucun", neutral=True)
        return ex.call_args.args[1]

    def test_same_name_for_b_and_d(self):
        b = self.calls("ews", "plc1_niveau_v4.st")
        d1 = self.calls("atk", "plc1_niveau_v4d.st")
        d2 = self.calls("ews", "plc1_niveau_v4d.st")
        for argv in (b, d1, d2):
            self.assertEqual(argv[argv.index("--fichier-envoye") + 1], "plc1_niveau.st")
            self.assertEqual(argv[argv.index("--nom") + 1], "PLC-1 regulation niveau")
            self.assertTrue(any("/v3/plc1_niveau_v4" in a for a in argv))
            for a in argv[argv.index("--nom"):]:
                self.assertIsNone(FORBIDDEN.search(a), a)

    def test_mode_v2_unchanged(self):
        with mock.patch.object(actors, "_exec", return_value={}) as ex:
            orch.run_action({"type": "televerser_programme", "acteur": "ews",
                                  "programme": "plc1_niveau_v4.st",
                                  "nom_affiche": "PLC-1 niveau v4"}, "plc1", None, "aucun")
        argv = ex.call_args.args[1]
        self.assertNotIn("--fichier-envoye", argv)
        self.assertNotIn("/v3/", " ".join(argv))

    def test_v3_restore_out_of_band(self):
        """v3: the restoration no longer uploads anything through the EWS (out of band)."""
        j = mock.Mock()
        with mock.patch.object(actors, "_exec") as ex, \
                mock.patch.object(orch.out_of_band, "restore", return_value=(True, "a", "b")) as hb:
            self.assertEqual(orch.restore_base(j, {"plc1": {}}, ["plc1"], v3=True), (True, "a", "b"))
        ex.assert_not_called()
        hb.assert_called_once()


class TestScriptsTeleversement(unittest.TestCase):
    """Both upload scripts send `--fichier-envoye` instead of the real file name."""

    def test_option_in_post(self):
        for f, var in ((REPO / "testbed/ews/ews.py", "a"),
                       (HERE / "atk/upload.py", "o")):
            src = f.read_text(encoding="utf-8")
            self.assertIn('"--fichier-envoye"', src, f.name)
            self.assertIn(f'({var}.fichier_envoye or src.name, ', src, f.name)


class TestMqttClientIdentifiers(unittest.TestCase):
    """Common `<account>-<4 hex>` dictionary (MQTT_CLIENT_SUFFIXE=aleatoire)."""
    FILES = (REPO / "testbed/iiot/capteur/sensor.py", HERE / "atk/mqtt.py", HERE / "atk/exfil.py")

    def function(self, f: Path):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        node = next(n for n in tree.body
                     if isinstance(n, ast.FunctionDef) and n.name == "mqtt_client_id")
        namespace_map = {}
        module = ast.fix_missing_locations(
            ast.Module([ast.Import([ast.alias("os"), ast.alias("secrets")]), node], []))
        exec(compile(module, str(f), "exec"), namespace_map)
        return namespace_map["mqtt_client_id"]

    def test_same_form_for_all(self):
        motif = re.compile(r"^capteur-1-[0-9a-f]{4}$")
        with mock.patch.dict("os.environ", {"MQTT_CLIENT_SUFFIXE": "aleatoire"}):
            for f in self.FILES:
                ci = self.function(f)
                i = ci("capteur-1", "intrus-123-capteur-1")
                self.assertRegex(i, motif, f.name)
                self.assertIsNone(FORBIDDEN.search(i))

    def test_v2_unchanged(self):
        with mock.patch.dict("os.environ", {"MQTT_CLIENT_SUFFIXE": ""}):
            for f in self.FILES:
                self.assertEqual(self.function(f)("c", "historique"), "historique", f.name)

    def test_all_clients_go_through_dictionary(self):
        for f in self.FILES:
            src = f.read_text(encoding="utf-8")
            for m in re.finditer(r"client_id=([^,\n]+)", src):
                self.assertTrue(m.group(1).startswith("mqtt_client_id("), (f.name, m.group(0)))

    def test_compose_passes_the_variable(self):
        c = (REPO / "testbed/compose.yaml").read_text(encoding="utf-8")
        lines = [l for l in c.splitlines() if "MQTT_CLIENT_SUFFIXE: " in l]
        self.assertEqual(len(lines), 9)


if __name__ == "__main__":
    unittest.main()
