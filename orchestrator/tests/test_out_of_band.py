"""Out-of-band instrumentation of the v3 collection."""
import ast
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import actors
import out_of_band as hb
import engine as orch

L = {}
exec(compile(hb.READER, "LECTEUR", "exec"), L)


def frame_ok(tid, fc, values, unite=1):
    corps = struct.pack(">BB", unite, fc) + bytes([2 * len(values)]) + \
        struct.pack(f">{len(values)}H", *values)
    return struct.pack(">HHH", tid, 0, len(corps)) + corps


class FakeSocket:
    """recv in small chunks, to check frame reassembly."""

    def __init__(self, data: bytes, chunk: int = 3):
        self.data, self.chunk, self.sent = data, chunk, b""

    def sendall(self, b):
        self.sent += b

    def recv(self, n):
        n = min(n, self.chunk)
        b, self.data = self.data[:n], self.data[n:]
        return b


class TestReader(unittest.TestCase):
    def test_request(self):
        self.assertEqual(L["requete"](7, 3, 1024, 13).hex(), "00070000000601030400000d")

    def test_response_ok(self):
        self.assertEqual(L["reponse"](frame_ok(1, 3, [800, 1200]), 1, 3, 2), [800, 1200])

    def test_exception(self):
        t = struct.pack(">HHHBBB", 1, 0, 3, 1, 0x83, 2)
        with self.assertRaisesRegex(ValueError, "exception"):
            L["reponse"](t, 1, 3, 2)

    def test_truncated_and_inconsistent(self):
        with self.assertRaisesRegex(ValueError, "tronquee"):
            L["reponse"](b"\x00\x01\x00", 1, 3, 2)
        with self.assertRaisesRegex(ValueError, "longueur"):
            L["reponse"](frame_ok(1, 3, [1, 2, 3]), 1, 3, 2)
        with self.assertRaisesRegex(ValueError, "tid"):
            L["reponse"](frame_ok(9, 3, [1, 2]), 1, 3, 2)
        with self.assertRaisesRegex(ValueError, "fonction"):
            L["reponse"](frame_ok(1, 4, [1, 2]), 1, 3, 2)

    def test_chunked_read(self):
        s = FakeSocket(frame_ok(2, 4, list(range(10))), chunk=4)
        self.assertEqual(L["lire"](s, 2, 4, 100, 10), list(range(10)))
        self.assertEqual(s.sent, L["requete"](2, 4, 100, 10))

    def test_closed_connection(self):
        with self.assertRaisesRegex(ValueError, "fermee"):
            L["lire_trame"](FakeSocket(frame_ok(1, 3, [1])[:7]))

    def test_standard_library_only(self):
        imports = {a.name for n in ast.walk(ast.parse(hb.READER))
                   if isinstance(n, ast.Import) for a in n.names}
        self.assertEqual(imports, {"json", "socket", "struct", "sys"})
        self.assertIn('("127.0.0.1", 502)', hb.READER)


class TestMap(unittest.TestCase):
    def test_agreement_with_ews(self):
        tree = ast.parse((HERE.parent / "testbed/ews/ews.py").read_text(encoding="utf-8"))
        node = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                     and getattr(n.targets[0], "id", "") == "PLCS")
        for k, v in zip(node.keys, node.values):
            d = dict(zip([x.value for x in v.keys], v.values))
            self.assertEqual(ast.literal_eval(d["params"]), hb.PLCS[k.value]["params"], k.value)
            self.assertEqual(ast.literal_eval(d["n_ir"]), hb.PLCS[k.value]["n_ir"], k.value)


def run_ok(params, ir):
    return subprocess.CompletedProcess([], 0, stdout=json.dumps({"params": params, "procede": ir}) + "\n",
                                       stderr="")


KO = subprocess.CompletedProcess([], 1, stdout="", stderr="Connection refused")


class TestLirePlc(unittest.TestCase):
    def test_read_and_command(self):
        with mock.patch.object(subprocess, "run", return_value=run_ok({"sp_low": 800}, [1000, 0])) as r:
            e = hb.read_plc("plc1")
        self.assertEqual(e["params"]["sp_low"], 800)
        self.assertEqual(e["procede"], {"level_mm": 1000, "q_in": 0})
        argv = r.call_args.args[0]
        i = argv.index("exec")
        self.assertEqual(argv[i:i + 6], ["exec", "-T", "plc1", "python3", "-c", hb.READER])
        self.assertNotIn("ews", argv)

    def test_retries_then_clean_failure(self):
        with mock.patch.object(subprocess, "run", side_effect=[KO] * hb.TRIALS), \
                mock.patch("time.sleep") as dodo:
            with self.assertRaises(hb.OutOfBandError):
                hb.read_plc("plc2")
        self.assertEqual([c.args[0] for c in dodo.call_args_list], [2.0, 4.0, 6.0, 8.0, 10.0])

    def test_success_after_failures(self):
        with mock.patch.object(subprocess, "run", side_effect=[KO, KO, run_ok({}, [])]), \
                mock.patch("time.sleep"):
            self.assertEqual(hb.read_plc("plc3")["params"], {})

    def test_tolerant_signature(self):
        with mock.patch.object(subprocess, "run", side_effect=[KO, KO]), mock.patch("time.sleep"):
            self.assertIn("erreur", hb.signature("plc1"))


BASE = {"plc1": {"programme": "plc1_niveau_v3.st", "registres": {"sp_low": 800, "sp_high": 1200}},
        "plc2": {"registres": {"temp_sp": 200}},
        "plc3": {"registres": {"bypass": 0}},
        "stabilisation": {"niveau_mm_min": 650, "niveau_mm_max": 1300, "temp_c_max": 35,
                          "delai_max_s": 30, "intervalle_s": 1}}


def state(sp_high=1200, temp_sp=200, plc3_readable=True):
    e = {"plc1": {"params": {"sp_low": 800, "sp_high": sp_high}, "procede": {"level_mm": 1000}},
         "plc2": {"params": {"temp_sp": temp_sp}, "procede": {"temp": 210}},
         "plc3": {"params": {"bypass": 0}, "procede": {}}}
    if not plc3_readable:
        e["plc3"] = {"erreur": "STOP"}
    return e


class TestRestore(unittest.TestCase):
    def play(self, before, after, programs):
        j = mock.Mock()
        seq = iter([before, after])
        with mock.patch.object(hb, "read_all", side_effect=lambda trials=hb.TRIALS: next(seq)), \
                mock.patch.object(hb, "read_plc", side_effect=lambda plc, trials=hb.TRIALS: after[plc]), \
                mock.patch.object(actors, "recreate_service") as rec, \
                mock.patch.object(actors, "_exec") as ex, \
                mock.patch("time.sleep"):
            ok, _d, _f = hb.restore(j, BASE, programs)
        ex.assert_not_called()
        return ok, [c.args[0] for c in rec.call_args_list], j

    def test_only_modified_plcs_recreated(self):
        ok, recreated, _ = self.play(state(temp_sp=450), state(), ["plc1"])
        self.assertTrue(ok)
        self.assertEqual(recreated, ["plc1", "plc2"])

    def test_nothing_to_recreate(self):
        ok, recreated, _ = self.play(state(), state(), [])
        self.assertTrue(ok)
        self.assertEqual(recreated, [])

    def test_unreadable_plc_recreated(self):
        ok, recreated, _ = self.play(state(plc3_readable=False), state(), [])
        self.assertEqual(recreated, ["plc3"])

    def test_image_defaults_differ_from_base(self):
        ok, _r, j = self.play(state(sp_high=1150), state(sp_high=1150), ["plc1"])
        self.assertFalse(ok)
        self.assertIn("restore_registres_ko", [c.args[0] for c in j.event.call_args_list])


class TestOrchestrateurV3(unittest.TestCase):
    def test_v3_signature_out_of_band(self):
        with mock.patch.object(hb, "signature", return_value={"params": {}}) as s, \
                mock.patch.object(actors, "read_plc") as ews:
            orch.signature("plc1", True)
        s.assert_called_once_with("plc1")
        ews.assert_not_called()

    def test_v2_unchanged(self):
        j = mock.Mock()
        with mock.patch.object(actors, "_exec", return_value={}) as ex, \
                mock.patch.object(actors, "read_plc",
                                  return_value={"plc1": {"params": {}, "procede": {"level_mm": 1000}}}), \
                mock.patch.object(hb, "restore") as h:
            orch.restore_base(j, {"plc1": {"programme": "plc1_niveau_v3.st", "nom_affiche": "x"},
                                    "stabilisation": {}}, ["plc1"])
        h.assert_not_called()
        self.assertIn("CHG-RESET", ex.call_args_list[0].args[1])


if __name__ == "__main__":
    unittest.main()


class TestSignatureWithoutPlc(unittest.TestCase):
    def test_broker(self):
        """Pairs 4 and 5 (broker target): no read, no exception."""
        import out_of_band as hb
        with mock.patch.object(hb, "_compose") as c:
            self.assertEqual(hb.signature("broker"), {"sans_objet": "broker"})
            c.assert_not_called()
