"""Retries of the EWS calls: growing pause, success after transient failures."""
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import actors

OK = subprocess.CompletedProcess([], 0, stdout='{"action": "lecture", "cible": "plc1", "params": {"sp_low": 800}}\n', stderr="")
KO = subprocess.CompletedProcess([], 1, stdout="", stderr="ERROR: request ask for id=1 but got id=0")


class TestAttempts(unittest.TestCase):
    def test_success_after_4_failures(self):
        with mock.patch.object(subprocess, "run", side_effect=[KO] * 4 + [OK]), \
                mock.patch("time.sleep") as dodo:
            state = actors.read_plc()
        self.assertEqual(state["plc1"]["params"]["sp_low"], 800)
        self.assertEqual([c.args[0] for c in dodo.call_args_list], [2.0, 4.0, 6.0, 8.0])

    def test_permanent_failure(self):
        with mock.patch.object(subprocess, "run", side_effect=[KO] * actors.TRIALS_EWS) as run, \
                mock.patch("time.sleep") as dodo:
            with self.assertRaises(actors.ActorError):
                actors.write_register("plc1", "sp_low", 800)
        self.assertEqual(run.call_count, 6)
        self.assertEqual(sum(c.args[0] for c in dodo.call_args_list), 30.0)


if __name__ == "__main__":
    unittest.main()
