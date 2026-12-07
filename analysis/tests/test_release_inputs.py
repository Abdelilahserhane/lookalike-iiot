"""Inputs of the confirmatory evaluation in the layout of the dataset record (release_inputs.py).

    python3 -m pytest -q analysis/tests/test_release_inputs.py
"""
from __future__ import annotations

import csv
import gzip
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import release_inputs as RI  # noqa: E402


class FlowsFile(unittest.TestCase):
    def test_plain_then_packed(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            with gzip.open(d / "flows.csv.gz", "wt", encoding="utf-8") as h:
                h.write("class\nnormal\n")
            self.assertEqual(RI.flows_file(d), d / "flows.csv.gz")
            (d / "flows.csv").write_text("class\nnormal\n", encoding="utf-8")
            self.assertEqual(RI.flows_file(d), d / "flows.csv")

    def test_missing_keeps_the_plain_name(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(RI.flows_file(Path(t)), Path(t) / "flows.csv")


class Timeline(unittest.TestCase):
    ROWS = [("e1", "pre", 1733412345678.125, 1733412405678.5),
            ("e1", "active", 1733412405678.5, 1733412465000.0),
            ("e2", "restore", 1733412999999.999, 1733413100000.25)]

    def write(self, d: Path, header=RI.TIMELINE_COLUMNS) -> Path:
        f = d / "timeline.csv"
        with f.open("w", encoding="utf-8", newline="") as h:
            w = csv.writer(h, lineterminator="\n")
            w.writerow(header)
            for e, p, a, b in self.ROWS:
                w.writerow([e, p, repr(a), repr(b)])
        return f

    def test_exact_round_trip_and_order(self):
        with tempfile.TemporaryDirectory() as t:
            iv = RI.read_timeline(self.write(Path(t)))
        self.assertEqual([(r["execution_id"], r["phase"], r["_d"], r["_f"]) for r in iv], self.ROWS)

    def test_wrong_columns(self):
        with tempfile.TemporaryDirectory() as t:
            f = self.write(Path(t), ("execution_id", "phase", "start", "end"))
            with self.assertRaises(SystemExit):
                RI.read_timeline(f)

    def test_file_or_journal_folder(self):
        calls = []

        def journals(d, recursive=True):
            calls.append((d, recursive))
            return ["from journals"]
        with tempfile.TemporaryDirectory() as t:
            f = self.write(Path(t))
            self.assertEqual(len(RI.timeline_intervals(f, journals)), 3)
            self.assertEqual(calls, [])
            self.assertEqual(RI.timeline_intervals(Path(t), journals), ["from journals"])
            self.assertEqual(calls, [(Path(t), False)])


if __name__ == "__main__":
    unittest.main()
