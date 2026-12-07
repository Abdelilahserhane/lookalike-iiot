#!/usr/bin/env python3
"""Engineering workstation (EWS) of the testbed: legitimate path of the changes.

    ews lire                                 # parameters and state of the 3 PLC
    ews ecrire plc1 sp_high 1300             # writes a parameter (Modbus FC6)
    ews televerser plc1 prog.st --nom "v2"   # uploads, compiles and restarts a program
    ews arreter plc1 | ews demarrer plc1     # STOP / RUN of the OpenPLC runtime
    ews etat plc1                            # runtime state (OpenPLC web)
    ews diagnostic --plc plc1,plc2 --fc 3,4 --pause 0.2 [--etendu]   # diagnostic read

Each action writes one JSON line on standard output (UTC timestamp, action, target, result), used by
the orchestrator as a trace. OpenPLC web credentials: OPENPLC_USER / OPENPLC_PASSWORD.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from pymodbus.client import ModbusTcpClient

PLCS = {
    "plc1": {"ip": os.environ.get("PLC1_IP", "172.30.20.11"), "n_ir": 10,
             "params": {"sp_low": 1024, "sp_high": 1025, "pump_speed_sp": 1026, "mode": 1027,
                        "manual_cmd": 1028, "demand": 1030, "pump_out": 1031,
                        "duty_sel": 1032, "assist_delta": 1033, "duty_now": 1034,
                        "assist": 1035, "starts_count": 1036,
                        "alarm_high": 1037, "run_time_s": 1038}},
    "plc2": {"ip": os.environ.get("PLC2_IP", "172.30.20.12"), "n_ir": 7,
             "params": {"valve_sp": 1024, "temp_sp": 1028, "temp_hyst": 1029,
                        "heater_mode": 1030, "heater_minlvl": 1031, "heater_out": 1032,
                        "temp_alarm": 1033}},
    "plc3": {"ip": os.environ.get("PLC3_IP", "172.30.20.13"), "n_ir": 9,
             "params": {"lvl_trip": 1024, "lvl_hyst": 1025, "temp_trip": 1026, "temp_hyst": 1027,
                        "low_trip": 1028, "discrep_mm": 1029, "bypass": 1030, "lvl_state": 1031,
                        "temp_state": 1032, "low_state": 1033, "discrep_alarm": 1034,
                        "trip_count": 1035, "heartbeat": 1036}},
}
PROCESS_IR = ["level_mm", "q_in", "q_out", "p1_speed_fb", "valve_fb", "p2_speed_fb",
              "temp", "level2_mm", "temp2", "q_dem"]
WRITABLE = {"plc1": {"sp_low", "sp_high", "pump_speed_sp", "mode", "manual_cmd", "duty_sel",
                     "assist_delta"},
            "plc2": {"valve_sp", "temp_sp", "temp_hyst", "heater_mode", "heater_minlvl"},
            "plc3": {"lvl_trip", "lvl_hyst", "temp_trip", "temp_hyst", "low_trip", "discrep_mm",
                     "bypass"}}


def trace(**kw) -> None:
    kw = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds")
          .replace("+00:00", "Z"), "poste": "ews", **kw}
    print(json.dumps(kw, ensure_ascii=False), flush=True)


def modbus(plc: str) -> ModbusTcpClient:
    c = ModbusTcpClient(PLCS[plc]["ip"], port=502, timeout=2)
    if not c.connect():
        trace(action="connexion", cible=plc, resultat="echec")
        sys.exit(2)
    return c


def cmd_read(_a) -> None:
    for plc, d in PLCS.items():
        c = modbus(plc)
        p = d["params"]
        lo, hi = min(p.values()), max(p.values())
        hr = c.read_holding_registers(lo, count=hi - lo + 1, device_id=1).registers
        vals = {k: hr[v - lo] for k, v in p.items()}
        ir = c.read_input_registers(100, count=d["n_ir"], device_id=1).registers
        c.close()
        trace(action="lecture", cible=plc, params=vals, procede=dict(zip(PROCESS_IR, ir)))


def cmd_write(a) -> None:
    if a.param not in WRITABLE[a.plc]:
        sys.exit(f"paramètre non modifiable : {a.param} (autorisés : {sorted(WRITABLE[a.plc])})")
    addr = PLCS[a.plc]["params"][a.param]
    c = modbus(a.plc)
    old = c.read_holding_registers(addr, count=1, device_id=1).registers[0]
    r = c.write_register(addr, a.valeur, device_id=1)
    c.close()
    trace(action="ecriture", cible=a.plc, param=a.param, registre=addr, old=old,
          nouveau=a.valeur, ticket=a.ticket, resultat="ok" if not r.isError() else "erreur")


DIAG_EXTENDED_HR = (1024, 100)
DIAG_BITS = 16


def cmd_diagnostic(a) -> None:
    """Configurable diagnostic read: scope (PLC), function codes (3 = holding, 4 = inputs; 1, 2 = bits), pause between requests, extended range."""
    plcs = [x.strip() for x in a.plc.split(",") if x.strip()]
    fcs = sorted({int(x) for x in a.fc.split(",") if x.strip()})
    if not plcs or any(x not in PLCS for x in plcs) or any(f not in (1, 2, 3, 4) for f in fcs):
        sys.exit(f"diagnostic : --plc dans {sorted(PLCS)}, --fc dans 1,2,3,4")
    t0 = time.monotonic()
    n = 0
    for plc in plcs:
        d = PLCS[plc]
        p = d["params"]
        c = modbus(plc)
        read = {}
        for fc in fcs:
            if fc == 3:
                lo, cnt = DIAG_EXTENDED_HR if a.etendu else (min(p.values()), max(p.values()) - min(p.values()) + 1)
                r = c.read_holding_registers(lo, count=cnt, device_id=1)
            elif fc == 4:
                r = c.read_input_registers(0 if a.etendu else 100, count=(110 if a.etendu else d["n_ir"]),
                                           device_id=1)
            elif fc == 1:
                r = c.read_coils(0, count=DIAG_BITS, device_id=1)
            else:
                r = c.read_discrete_inputs(0, count=DIAG_BITS, device_id=1)
            n += 1
            read[f"fc{fc}"] = "erreur" if r.isError() else len(getattr(r, "registers", None) or r.bits)
            time.sleep(a.pause)
        c.close()
        trace(action="diagnostic", cible=plc, fc=fcs, etendu=bool(a.etendu), read=read,
              ticket=a.ticket)
    trace(action="diagnostic_fin", plcs=plcs, requests=n, pause_s=a.pause,
          duration_s=round(time.monotonic() - t0, 1), ticket=a.ticket)


class Web:
    """Session on the OpenPLC web interface (port 8080)."""

    def __init__(self, plc: str) -> None:
        self.base = f"http://{PLCS[plc]['ip']}:8080"
        self.s = requests.Session()
        r = self.s.post(f"{self.base}/login", timeout=10, data={
            "username": os.environ.get("OPENPLC_USER", "openplc"),
            "password": os.environ.get("OPENPLC_PASSWORD", "openplc")})
        if "logout" not in r.text and "dashboard" not in r.url:
            trace(action="login", cible=plc, resultat="echec")
            sys.exit(3)

    def get(self, path: str, **kw) -> requests.Response:
        return self.s.get(f"{self.base}/{path}", timeout=30, **kw)

    def status(self) -> str:
        m = re.search(r"Status: <i>(\w+)</i>", self.get("dashboard").text)
        return m.group(1) if m else "inconnu"


def cmd_upload(a) -> None:
    src = Path(a.fichier)
    w = Web(a.plc)
    t0 = time.monotonic()
    r = w.s.post(f"{w.base}/upload-program", timeout=30,
                 files={"file": (a.fichier_envoye or src.name, src.read_bytes(), "text/plain")})
    m = re.search(r"value='([0-9]+\.st)' id='prog_file'", r.text)
    if not m:
        trace(action="televersement", cible=a.plc, resultat="echec_upload")
        sys.exit(4)
    st = m.group(1)
    w.s.post(f"{w.base}/upload-program-action", timeout=30, data={
        "prog_name": a.nom, "prog_descr": a.description or a.nom, "prog_file": st,
        "epoch_time": str(int(time.time()))})
    w.get("compile-program", params={"file": st})
    logs = ""
    for _ in range(180):
        time.sleep(1)
        logs = w.get("compilation-logs").text
        if "Compilation finished" in logs:
            break
    ok = "Compilation finished successfully" in logs
    if ok and not a.sans_demarrage:
        w.get("start_plc")
        time.sleep(2)
    trace(action="televersement", cible=a.plc, fichier=src.name, programme=a.nom, st=st,
          ticket=a.ticket, compilation="ok" if ok else "erreur", status=w.status(),
          duration_s=round(time.monotonic() - t0, 1))
    if not ok:
        sys.exit(5)


def cmd_runtime(a) -> None:
    w = Web(a.plc)
    if a.cmd in ("arreter", "demarrer"):
        w.get("stop_plc" if a.cmd == "arreter" else "start_plc")
        time.sleep(1)
    trace(action=a.cmd, cible=a.plc, ticket=getattr(a, "ticket", None), status=w.status())


def main() -> None:
    ap = argparse.ArgumentParser(prog="ews", description="Poste d'ingénierie du banc IIoT")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("lire").set_defaults(f=cmd_read)
    e = sp.add_parser("ecrire")
    e.add_argument("plc", choices=PLCS)
    e.add_argument("param")
    e.add_argument("valeur", type=int)
    e.add_argument("--ticket")
    e.set_defaults(f=cmd_write)
    t = sp.add_parser("televerser")
    t.add_argument("plc", choices=PLCS)
    t.add_argument("fichier")
    t.add_argument("--nom", required=True)
    t.add_argument("--description")
    t.add_argument("--fichier-envoye", help="nom de fichier transmis à OpenPLC (v3 : neutre, identique pour tout téléversement d'un PLC)")
    t.add_argument("--ticket")
    t.add_argument("--sans-demarrage", action="store_true")
    t.set_defaults(f=cmd_upload)
    g = sp.add_parser("diagnostic")
    g.add_argument("--plc", default="plc1,plc2,plc3")
    g.add_argument("--fc", default="3,4")
    g.add_argument("--pause", type=float, default=0.2)
    g.add_argument("--etendu", action="store_true")
    g.add_argument("--ticket")
    g.set_defaults(f=cmd_diagnostic)
    for name in ("arreter", "demarrer", "etat"):
        r = sp.add_parser(name)
        r.add_argument("plc", choices=PLCS)
        r.add_argument("--ticket")
        r.set_defaults(f=cmd_runtime)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
