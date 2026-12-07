"""Sensor firmware settings: bias, frozen readings, former VARIANT=m.

    python3 -m unittest discover -s testbed/iiot/capteur/tests -v
"""
import random
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    import paho.mqtt.client
except ImportError:
    paho = types.ModuleType("paho"); mq = types.ModuleType("paho.mqtt")
    cl = types.ModuleType("paho.mqtt.client")
    paho.mqtt, mq.client = mq, cl
    sys.modules.update({"paho": paho, "paho.mqtt": mq, "paho.mqtt.client": cl})
import sensor

STATE = {"pumps": [{"vib_mm_s": 2.0, "current_a": 10.0}, {"vib_mm_s": 3.0, "current_a": 12.0}],
        "t_amb_c": 22.0, "power_w": 5000, "energy_kwh": 1.0}


def mean_of(instr, n=400):
    return sum(instr.measure(STATE)["courant_a"] for _ in range(n)) / n


class TestInstrument(unittest.TestCase):
    def test_bias(self):
        ref = mean_of(sensor.Instrument("courant", 2, random.Random(1)))
        for b in (-0.15, -0.08, -0.04, 0.08):
            m = mean_of(sensor.Instrument("courant", 2, random.Random(1), bias=b))
            self.assertAlmostEqual(m / ref, 1 + b, delta=0.002)

    def test_old_variant_m(self):
        a = sensor.Instrument("courant", 2, random.Random(1), "m")
        self.assertAlmostEqual(a.factor, 0.85)

    def test_frozen(self):
        f = sensor.Instrument("vibration", 1, random.Random(2), frozen=True)
        first_seen = f.measure(STATE)
        etat2 = {**STATE, "pumps": [{"vib_mm_s": 9.0, "current_a": 1.0}] * 2}
        self.assertEqual([f.measure(etat2) for _ in range(5)], [first_seen] * 5)

    def test_without_setting_unchanged(self):
        a = sensor.Instrument("courant", 1, random.Random(3))
        b = sensor.Instrument("courant", 1, random.Random(3), bias=0.0, frozen=False)
        self.assertEqual([a.measure(STATE) for _ in range(5)], [b.measure(STATE) for _ in range(5)])


if __name__ == "__main__":
    unittest.main()
