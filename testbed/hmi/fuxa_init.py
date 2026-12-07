#!/usr/bin/env python3
"""Declares the 3 PLC and their variables in the FUXA HMI (API /api/projectData).

Run by the "hmi-init" service of the Compose file: waits for FUXA, then creates or updates the
devices and tags.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request

FUXA = os.environ.get("FUXA_URL", "http://hmi:1881")
POLL_MS = int(os.environ.get("HMI_POLL_MS", "500"))
VIA = os.environ.get("HMI_MODBUS_VIA", "direct").strip().lower()
RELAY_PORTS = {"plc1": 15021, "plc2": 15022, "plc3": 15023}

IR, HR = "300000", "400000"
PROCESS = [("niveau_mm", IR, 100, "UInt16", 1), ("debit_entree_lmin", IR, 101, "UInt16", 10),
           ("debit_sortie_lmin", IR, 102, "UInt16", 10), ("vitesse_p101_pct", IR, 103, "UInt16", 10),
           ("ouverture_vanne_pct", IR, 104, "UInt16", 10), ("vitesse_p102_pct", IR, 105, "UInt16", 10),
           ("temperature_c", IR, 106, "UInt16", 10), ("demande_lmin", IR, 109, "UInt16", 10)]
DEVICES = {
    "plc1": ("PLC-1 niveau", os.environ.get("PLC1_IP", "172.30.20.11"), PROCESS + [
        ("sp_bas_mm", HR, 1024, "UInt16", 1), ("sp_haut_mm", HR, 1025, "UInt16", 1),
        ("consigne_vitesse", HR, 1026, "UInt16", 1), ("mode", HR, 1027, "UInt16", 1),
        ("marche_manuelle", HR, 1028, "UInt16", 1), ("demande", HR, 1030, "UInt16", 1),
        ("pompes", HR, 1031, "UInt16", 1), ("choix_service", HR, 1032, "UInt16", 1),
        ("ecart_appoint_mm", HR, 1033, "UInt16", 1), ("pompe_service", HR, 1034, "UInt16", 1),
        ("appoint", HR, 1035, "UInt16", 1), ("cycles", HR, 1036, "UInt16", 1)]),
    "plc2": ("PLC-2 vanne chauffe", os.environ.get("PLC2_IP", "172.30.20.12"), [
        ("consigne_vanne", HR, 1024, "UInt16", 1), ("consigne_temp", HR, 1028, "UInt16", 10),
        ("hysteresis_temp", HR, 1029, "UInt16", 10), ("mode_chauffe", HR, 1030, "UInt16", 1),
        ("niveau_mini_chauffe_mm", HR, 1031, "UInt16", 1), ("chauffe", HR, 1032, "UInt16", 1),
        ("alarme_temp", HR, 1033, "UInt16", 1)]),
    "plc3": ("PLC-3 securite", os.environ.get("PLC3_IP", "172.30.20.13"), [
        ("niveau_securite_mm", IR, 107, "UInt16", 1), ("temp_securite_c", IR, 108, "UInt16", 10),
        ("seuil_niveau_mm", HR, 1024, "UInt16", 1), ("seuil_temp_c", HR, 1026, "UInt16", 10),
        ("seuil_bas_mm", HR, 1028, "UInt16", 1), ("inhibition", HR, 1030, "UInt16", 1),
        ("declenche_niveau", HR, 1031, "UInt16", 1), ("declenche_temp", HR, 1032, "UInt16", 1),
        ("declenche_bas", HR, 1033, "UInt16", 1), ("alarme_ecart", HR, 1034, "UInt16", 1),
        ("nb_declenchements", HR, 1035, "UInt16", 1)]),
}


def cible(dev_id: str, ip: str) -> tuple[str, int]:
    """Modbus address FUXA must reach for this PLC."""
    if VIA == "relais":
        return "127.0.0.1", RELAY_PORTS[dev_id]
    if VIA != "direct":
        sys.exit(f"HMI_MODBUS_VIA inconnu : {VIA} (direct | relais)")
    return ip, 502


def device(dev_id: str, name: str, ip: str, tags: list) -> dict:
    t = {}
    for tname, mem, addr, typ, div in tags:
        tid = f"{dev_id}_{tname}"
        t[tid] = {"id": tid, "name": tname, "type": typ, "memaddress": mem,
                  "address": str(addr + 1),
                  "divisor": div, "daq": {"enabled": False, "changed": False,
                                          "interval": 60, "restored": False}}
    host, port = cible(dev_id, ip)
    return {"id": dev_id, "name": name, "enabled": True, "type": "ModbusTCP",
            "polling": POLL_MS, "tags": t,
            "property": {"address": f"{host}:{port}", "port": port, "slaveid": "1",
                         "connectionOption": "TcpPort", "delay": 10}}


def call(method: str, path: str, body: dict | None = None):
    req = urllib.request.Request(f"{FUXA}{path}", method=method,
                                 data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        data = r.read()
    return json.loads(data) if data else None


def main() -> None:
    for _ in range(60):
        try:
            call("GET", "/api/settings")
            break
        except Exception:
            time.sleep(2)
    else:
        sys.exit("FUXA injoignable")
    for dev_id, (name, ip, tags) in DEVICES.items():
        call("POST", "/api/projectData", {"cmd": "set-device", "data": device(dev_id, name, ip, tags)})
        host, port = cible(dev_id, ip)
        print(f"OK : {name} ({ip} via {VIA} {host}:{port}, {len(tags)} variables, "
              f"scrutation {POLL_MS} ms)")
    prj = call("GET", "/api/project")
    print("Équipements FUXA :", sorted(d.get("name", "?") for d in prj.get("devices", {}).values()))


if __name__ == "__main__":
    main()
