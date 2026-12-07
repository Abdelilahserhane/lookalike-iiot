"""Tests of the composition figures and checks on a fake dataset-v3-pub (removed column, readable identifier, modified file)."""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import composition as A

T0 = 1_761_000_000_000
H = 3_600_000
COL_F = ["class", "execution_id", "scenario", "phase", "difficulty", "zone", "transit", "involves_actor",
         A.T_FLOWS, "bidirectional_packets"]
COL_W = ["start_ms", "class", "execution_id", "scenario", "involves_actor", "has_modbus", "label_rule"]
I_B, I_D = "p4-0a1b2c3d", "p4-9f8e7d6c"


def write(f: Path, cols, lines):
    f.parent.mkdir(parents=True, exist_ok=True)
    h = gzip.open(f, "wt", newline="", encoding="utf-8") if f.suffix == ".gz" else f.open("w", newline="", encoding="utf-8")
    with h:
        w = csv.writer(h)
        w.writerow(cols)
        w.writerows(lines)


def fake(d: Path, extra_column=False, telling=False):
    cols = COL_F + (["ticket_id"] if extra_column else [])
    i_b = "b1-0a1b2c3d" if telling else I_B
    for batch in A.BATCHES:
        if batch.startswith("pool"):
            l = [["normal", "", "", "", "", "field", "0", "", T0 + k * H, 10] for k in range(6)]
        else:
            l = [["normal", i_b, "B1", "pre", "n1", "field", "0", "0", T0, 10],
                 ["legit_change", i_b, "B1", "active", "n1", "field", "0", "1", T0 + 1000, 10],
                 ["disguised_attack", I_D, "D1", "active", "n2", "field", "0", "1", T0 + H, 10],
                 ["normal", "", "", "", "", "field", "0", "", T0 + 2 * H, 10]]
        write(d / A.BATCH_FILES[batch], cols, [x + (["CHG-1"] if extra_column else []) for x in l])
        if batch.startswith("pool"):
            w = [[T0 + k * H + j * 10_000, "normal", "", "", "", 1, "pool"] for k in range(6) for j in range(3)]
        else:
            w = [[T0, "normal", i_b, "B1", "0", 1, "contained"],
                 [T0 + 10_000, "legit_change", i_b, "B1", "1", 1, "contained"],
                 [T0 + 20_000, "legit_change", i_b, "B1", "1", 0, "spans_execution"],
                 [T0 + H, "disguised_attack", I_D, "D1", "0", 1, "contained"],
                 [T0 + 2 * H, "transition", "", "", "", 0, "transition"],
                 [T0 + 2 * H + 10_000, "restore", "", "", "", 0, "contained"],
                 [T0 + 2 * H + 20_000, "", "", "", "", 0, "discarded"]]
        write(d / "windows" / A.WINDOWS[batch], COL_W, w)
        if batch in A.FOLDS:
            write(d / "folds" / A.FOLDS[batch], ["row", "group", "fold"],
                   [[0, i_b, 0], [1, i_b, 0], [2, I_D, 1], [3, f"pool-{(T0 + 2 * H) // H}", 2]])
    s = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(d)}"
         for p in sorted(d.rglob("*")) if p.is_file()]
    (d / "SHA256SUMS").write_text("\n".join(s) + "\n", encoding="utf-8")
    part = {"pools": {"pool-P4.1": {"roles": {str(T0 // H + k): ("measure" if k < 4 else "selection") for k in range(6)}},
                      "pool-P6.0": {"roles": {str(T0 // H + k): "measure" for k in range(6)}}}}
    (d.parent / "partition.json").write_text(json.dumps(part), encoding="utf-8")


class Composition(unittest.TestCase):
    def launch(self, **k):
        d = Path(tempfile.mkdtemp())
        fake(d / "pub", **k)
        o = type("O", (), {"dataset": d / "pub", "partition": d / "partition.json", "output": d / "out"})
        return A.composer(o)

    def test_compliant(self):
        res, c = self.launch()
        self.assertEqual([x for x in c if not x["compliant"]], [])
        p4 = res["batches"]["batch-P4"]
        self.assertEqual(p4["class"], {"disguised_attack": 1, "legit_change": 1, "normal": 2})
        self.assertEqual(p4["executions"], 2)
        self.assertEqual(p4["hours_observees"], 3)
        w = res["windows"]["batch-P4"]
        self.assertEqual(w["windows_actor_par_execution"]["legit_change"]["median"], 2)
        self.assertEqual(w["windows_actor_par_execution"]["disguised_attack"]["without_window_actor"], 1)
        self.assertEqual(w["part_modbus"]["legit_change"], 0.5)
        self.assertEqual(res["pools"]["pool-P4.1"]["hours_par_role"], {"measure": 4, "selection": 2})
        self.assertEqual(res["pools"]["pool-P4.1"]["windows_par_day_measure"], 72.0)
        self.assertEqual(res["folds"]["batch-P4"]["groups_pool"], {"0": 0, "1": 0, "2": 1})
        self.assertIn("| batch-P4 | legit_change | 1 | 2 |", A.table(res))
        self.assertEqual(w["class"]["restore"], 1)

    @unittest.skipUnless(A.opaque().__module__ == "identifiers", "needs orchestrator/identifiers.py of the repository")
    def test_removed_column_and_telling_identifier(self):
        _, c = self.launch(extra_column=True, telling=True)
        ko = {x["check"] for x in c if not x["compliant"]}
        self.assertIn("batch-P4: columns removed in v3 absent", ko)
        self.assertIn("batch-P4: opaque identifiers", ko)
        self.assertIn("batch-P4: windows, opaque identifiers", ko)

    def test_modified_file(self):
        d = Path(tempfile.mkdtemp()) / "pub"
        fake(d)
        with (d / "flows-P4.csv").open("a", encoding="utf-8") as h:
            h.write("normal,,,,,terrain,0,,0,1\n")
        n, err = A.sums(d)
        self.assertEqual(err, ["digest differs: flows-P4.csv"])


if __name__ == "__main__":
    unittest.main()
