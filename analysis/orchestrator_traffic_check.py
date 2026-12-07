#!/usr/bin/env python3
"""Check that no orchestrator traffic is present in the confirmation batch (read only)."""
from __future__ import annotations

import argparse
import csv
import gzip
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ZONES = [ipaddress.ip_network(z) for z in ("172.30.10.0/24", "172.30.20.0/24", "172.30.30.0/24")]
GATEWAYS = {"172.30.10.1", "172.30.20.1", "172.30.30.1"}
EWS = "172.30.20.22"
ATK_RANGE = {f"172.30.20.{i}" for i in range(100, 200)}
ATTACK = ATK_RANGE | {"172.30.20.150", "172.30.20.151"}
CLASSES_ATTACK = {"attack", "disguised_attack"}
RE_IP = re.compile(r"ipv4_address:\s*\"?(?:\$\{[A-Z_]+:-)?(\d+\.\d+\.\d+\.\d+)")


def inventory(compose: Path) -> set[str]:
    """Fixed addresses of the compose file (default value of ${VAR:-address})."""
    return set(RE_IP.findall(compose.read_text(encoding="utf-8")))


def open_(p: Path):
    return gzip.open(p, "rt", newline="", encoding="utf-8") if p.suffix == ".gz" else p.open(newline="", encoding="utf-8")


def in_zones(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and any(a in z for z in ZONES)


def check(flow_rows: Path, inv: set[str]) -> tuple[dict, list[dict]]:
    n = 0
    r1_source, r1_target = Counter(), Counter()
    r2 = Counter()
    r3 = Counter()
    views = defaultdict(lambda: {"flows": 0, "classes": Counter()})
    ews_normal = Counter()
    with open_(flow_rows) as h:
        reader = csv.DictReader(h)
        lacking = {"src_ip", "dst_ip"} - set(reader.fieldnames or [])
        if lacking:
            sys.exit(f"STOP: missing columns in {flow_rows} : {sorted(lacking)} (use the private dataset)")
        for r in reader:
            n += 1
            cl, s_ip, d_ip = r.get("class", ""), r["src_ip"], r["dst_ip"]
            for side, ip in (("src", s_ip), ("dst", d_ip)):
                views[ip]["flows"] += 1
                views[ip]["classes"][cl] += 1
                if ip in GATEWAYS:
                    if side == "src":
                        r1_source[ip] += 1
                    else:
                        r1_target[f"{ip} {cl}"] += 1
                elif in_zones(ip) and ip not in inv and ip not in ATK_RANGE:
                    if not (side == "dst" and cl in CLASSES_ATTACK):
                        r2[f"{ip} {side} {cl}"] += 1
            if cl in ("normal", "legit_change") and (s_ip in ATTACK or d_ip in ATTACK):
                r3[" ".join((s_ip, d_ip, r.get("protocol", "?"), r.get("dst_port", "?"), cl, r.get("phase", "")))] += 1
            if cl == "normal" and EWS in (s_ip, d_ip):
                ews_normal[f"{r.get('protocol', '?')}/{r.get('dst_port', '?')}"] += 1
    lines = []
    for ip, v in sorted(views.items(), key=lambda kv: -kv[1]["flows"]):
        status = ("gateway" if ip in GATEWAYS else "inventory" if ip in inv
                  else "attaquant (plage tiree)" if ip in ATK_RANGE
                  else "zone outside the inventory" if in_zones(ip) else "outside the zones")
        lines.append({"address": ip, "status": status, "extremites_of_flows": v["flows"],
                       "classes": json.dumps(dict(v["classes"]), ensure_ascii=False)})
    report = {
        "flows_read": n,
        "R1_flows_issued_par_a_gateway": dict(r1_source),
        "R1_info_gateway_en_target_par_cls": dict(r1_target),
        "R2_addresses_outside_rule": dict(r2),
        "R3_flows_normal_ou_legitimes_with_l_attaquant_ou_caldera": dict(r3),
        "C3_flows_normal_of_l_ews_par_protocole_and_port": dict(ews_normal),
        "addresses_outside_zones": sorted(ip for ip in views if not in_zones(ip)),
        "inventory": sorted(inv, key=lambda s: tuple(int(x) for x in s.split("."))),
        "verdict_orchestrateur": "compliant" if not r1_source else "a examiner",
        "verdict_addresses": "compliant" if not r2 else "a examiner",
    }
    return report, lines


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--flow-rows", type=Path, required=True)
    ap.add_argument("--compose", type=Path, default=Path("testbed/compose.yaml"))
    ap.add_argument("--output", type=Path, required=True)
    o = ap.parse_args()
    if o.output.exists() and any(o.output.iterdir()):
        sys.exit(f"STOP: {o.output} exists and is not empty")
    o.output.mkdir(parents=True, exist_ok=True)
    report, lines = check(o.flow_rows, inventory(o.compose))
    report["source"] = str(o.flow_rows)
    (o.output / "rapport.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    with (o.output / "addresses.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["address", "status", "extremites_of_flows", "classes"])
        w.writeheader()
        w.writerows(lines)
    print(json.dumps({k: v for k, v in report.items() if k != "inventory"}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
