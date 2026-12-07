"""Tests of the orchestrator traffic check on fake data (no real data)."""
import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import orchestrator_traffic_check as P

COMPOSE = """
services:
  plc1:
    networks:
      zone_terrain:  { ipv4_address: 172.30.10.11 }
  atk:
    networks:
      zone_supervision:
        ipv4_address: "${ATK_IP:-172.30.20.150}"
  ews:
    networks:
      zone_supervision: { ipv4_address: 172.30.20.22 }
"""


def write(dossier: Path, lines):
    f = dossier / "flows.csv"
    with f.open("w", newline="") as h:
        w = csv.DictWriter(h, fieldnames=["src_ip", "dst_ip", "protocol", "dst_port", "class"])
        w.writeheader()
        w.writerows(lines)
    return f


class TestSources(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        c = self.d / "compose.yaml"
        c.write_text(COMPOSE)
        self.inv = P.inventory(c)

    def test_inventory_reads_default_values(self):
        self.assertEqual(self.inv, {"172.30.10.11", "172.30.20.150", "172.30.20.22"})

    def test_compliant(self):
        f = write(self.d, [dict(src_ip="172.30.20.22", dst_ip="172.30.10.11", protocol="6", dst_port="502", **{"class": "normal"}),
                            dict(src_ip="172.30.20.150", dst_ip="224.0.0.251", protocol="17", dst_port="5353", **{"class": "attack"}),
                            dict(src_ip="172.30.20.114", dst_ip="172.30.20.1", protocol="6", dst_port="502", **{"class": "attack"}),
                            dict(src_ip="172.30.20.114", dst_ip="172.30.30.77", protocol="6", dst_port="502", **{"class": "attack"})])
        r, _ = P.check(f, self.inv)
        self.assertEqual((r["verdict_orchestrateur"], r["verdict_addresses"]), ("compliant", "compliant"))
        self.assertEqual(r["R1_info_gateway_en_target_par_cls"], {"172.30.20.1 attack": 1})
        self.assertEqual(r["addresses_outside_zones"], ["224.0.0.251"])
        self.assertEqual(r["C3_flows_normal_of_l_ews_par_protocole_and_port"], {"6/502": 1})

    def test_gateway_source_and_unknown_address(self):
        f = write(self.d, [dict(src_ip="172.30.20.1", dst_ip="172.30.10.11", protocol="6", dst_port="502", **{"class": "normal"}),
                            dict(src_ip="172.30.30.99", dst_ip="172.30.10.11", protocol="6", dst_port="502", **{"class": "attack"})])
        r, _ = P.check(f, self.inv)
        self.assertEqual(r["verdict_orchestrateur"], "a examiner")
        self.assertEqual(r["R1_flows_issued_par_a_gateway"], {"172.30.20.1": 1})
        self.assertEqual(r["R2_addresses_outside_rule"], {"172.30.30.99 src attack": 1})

    def test_attacker_in_normal(self):
        f = write(self.d, [dict(src_ip="172.30.20.169", dst_ip="172.30.20.151", protocol="6", dst_port="8888", **{"class": "normal"})])
        r, _ = P.check(f, self.inv)
        self.assertEqual(r["verdict_addresses"], "compliant")
        self.assertEqual(r["R3_flows_normal_ou_legitimes_with_l_attaquant_ou_caldera"],
                         {"172.30.20.169 172.30.20.151 6 8888 normal ": 1})


if __name__ == "__main__":
    unittest.main()
