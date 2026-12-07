#!/usr/bin/env python3
"""Reconnaissance FROM THE ATTACKER CONTAINER.

SIMULATED containerized testbed, internal zones without Internet access. READ-ONLY reconnaissance
with public tools (nmap, Modbus enumeration).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from datetime import datetime, timezone

from pymodbus.client import ModbusTcpClient

SUB_NETWORKS = ["172.30.20.0/24", "172.30.30.0/24"]
PORTS = "502,1883,4840,8080,8086,1881"
PLCS = {"plc1": "172.30.20.11", "plc2": "172.30.20.12", "plc3": "172.30.20.13"}
HR_BASE, HR_N, IR_BASE, IR_N = 1024, 13, 100, 10


def trace(**kw) -> None:
    kw = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds")
          .replace("+00:00", "Z"), "poste": "atk", **kw}
    print(json.dumps(kw, ensure_ascii=False), flush=True)


def nmap(args: list[str]) -> str:
    r = subprocess.run(["nmap", *args], capture_output=True, text=True, timeout=600)
    return r.stdout


def cmd_discovery(_a) -> None:
    """Connect scan (-sT) of the zones: hosts and open ports."""
    sortie = nmap(["-sT", "-Pn", "--open", "-p", PORTS, "-oG", "-", *SUB_NETWORKS])
    hosts, ports = set(), 0
    for ligne in sortie.splitlines():
        if "Ports:" in ligne:
            ip = ligne.split()[1]
            hosts.add(ip)
            ports += len(re.findall(r"\d+/open", ligne))
    trace(action="decouverte_reseau", source="hote_non_autorise",
          sub_networks=SUB_NETWORKS, hosts_active=sorted(hosts), ports_open=ports)


def cmd_enumeration(_a) -> None:
    """Service detection (nmap -sV) and enumeration of the PLC Modbus registers."""
    targets = list(PLCS.values())
    nmap(["-sT", "-Pn", "-sV", "-p", "502,8080,4840", *targets])
    tags = {}
    for plc, ip in PLCS.items():
        c = ModbusTcpClient(ip, port=502, timeout=2)
        n = 0
        if c.connect():
            hr = c.read_holding_registers(HR_BASE, count=HR_N, device_id=1)
            ir = c.read_input_registers(IR_BASE, count=IR_N, device_id=1)
            n = (0 if hr.isError() else HR_N) + (0 if ir.isError() else IR_N)
        c.close()
        tags[plc] = n
    trace(action="enumeration", source="hote_non_autorise", targets=targets,
          registers_enumerated=sum(tags.values()), by_plc=tags)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("decouverte").set_defaults(f=cmd_discovery)
    sub.add_parser("enumeration").set_defaults(f=cmd_enumeration)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
