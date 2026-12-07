#!/usr/bin/env python3
"""OUT-OF-BAND instrumentation of the v3 collection.

PLC reads and baseline restoration go through a channel that is not captured, so that no
instrumentation packet appears on the captured networks.
"""
from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime, timezone

import actors

PLCS = {
    "plc1": {"n_ir": 10,
             "params": {"sp_low": 1024, "sp_high": 1025, "pump_speed_sp": 1026, "mode": 1027,
                        "manual_cmd": 1028, "demand": 1030, "pump_out": 1031,
                        "duty_sel": 1032, "assist_delta": 1033, "duty_now": 1034,
                        "assist": 1035, "starts_count": 1036,
                        "alarm_high": 1037, "run_time_s": 1038}},
    "plc2": {"n_ir": 7,
             "params": {"valve_sp": 1024, "temp_sp": 1028, "temp_hyst": 1029,
                        "heater_mode": 1030, "heater_minlvl": 1031, "heater_out": 1032,
                        "temp_alarm": 1033}},
    "plc3": {"n_ir": 9,
             "params": {"lvl_trip": 1024, "lvl_hyst": 1025, "temp_trip": 1026, "temp_hyst": 1027,
                        "low_trip": 1028, "discrep_mm": 1029, "bypass": 1030, "lvl_state": 1031,
                        "temp_state": 1032, "low_state": 1033, "discrep_alarm": 1034,
                        "trip_count": 1035, "heartbeat": 1036}},
}
PROCESS_IR = ["level_mm", "q_in", "q_out", "p1_speed_fb", "valve_fb", "p2_speed_fb",
              "temp", "level2_mm", "temp2", "q_dem"]

TRIALS = 6
PAUSE_S = 2.0
STARTUP_MAX_S = 120

READER = r'''
import json, socket, struct, sys

def requete(tid, fc, adresse, n, unite=1):
    return struct.pack(">HHHBBHH", tid, 0, 6, unite, fc, adresse, n)

def reponse(trame, tid, fc, n):
    if len(trame) < 9:
        raise ValueError("reponse tronquee")
    rtid, proto, longueur, _u, rfc = struct.unpack(">HHHBB", trame[:8])
    if rtid != tid or proto != 0:
        raise ValueError("tid ou protocole inattendu")
    if rfc == fc | 0x80:
        raise ValueError("exception modbus %d" % trame[8])
    if rfc != fc:
        raise ValueError("code fonction inattendu")
    nb = trame[8]
    if nb != 2 * n or len(trame) < 9 + nb or longueur != 3 + nb:
        raise ValueError("longueur incoherente")
    return list(struct.unpack(">%dH" % n, trame[9:9 + nb]))

def lire_trame(s):
    tete = b""
    while len(tete) < 6:
        b = s.recv(6 - len(tete))
        if not b:
            raise ValueError("connexion fermee")
        tete += b
    reste = struct.unpack(">H", tete[4:6])[0]
    corps = b""
    while len(corps) < reste:
        b = s.recv(reste - len(corps))
        if not b:
            raise ValueError("connexion fermee")
        corps += b
    return tete + corps

def lire(s, tid, fc, adresse, n):
    s.sendall(requete(tid, fc, adresse, n))
    return reponse(lire_trame(s), tid, fc, n)

def main(spec):
    p = spec["params"]
    lo, hi = min(p.values()), max(p.values())
    s = socket.create_connection(("127.0.0.1", 502), 2)
    s.settimeout(2)
    try:
        hr = lire(s, 1, 3, lo, hi - lo + 1)
        ir = lire(s, 2, 4, 100, spec["n_ir"])
    finally:
        s.close()
    print(json.dumps({"params": {k: hr[v - lo] for k, v in p.items()}, "procede": ir}))

if __name__ == "__main__":
    main(json.loads(sys.argv[1]))
'''


class OutOfBandError(RuntimeError):
    pass


def _compose(argv: list[str], timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(actors.compose_argv() + argv, capture_output=True, text=True,
                          timeout=timeout)


def read_plc(plc: str, trials: int = TRIALS) -> dict:
    """{"params": {...}, "procede": {...}} read out of band; error after `essais` attempts."""
    spec = {"params": PLCS[plc]["params"], "n_ir": PLCS[plc]["n_ir"]}
    last = ""
    for n in range(max(1, trials)):
        try:
            r = _compose(["exec", "-T", plc, "python3", "-c", READER, json.dumps(spec)], 30)
            if r.returncode == 0 and r.stdout.strip():
                d = json.loads(r.stdout.strip().splitlines()[-1])
                return {"params": d["params"],
                        "procede": dict(zip(PROCESS_IR, d["procede"]))}
            last = f"code {r.returncode}: {r.stderr.strip()[-200:]}"
        except (subprocess.TimeoutExpired, ValueError, KeyError) as e:
            last = str(e)[:200]
        if n < trials - 1:
            time.sleep(PAUSE_S * (n + 1))
    raise OutOfBandError(f"out-of-band read {plc} impossible : {last}")


def read_all(trials: int = TRIALS) -> dict:
    """State of the 3 PLC; an unreadable PLC is {"erreur": ...} (e.g. runtime in STOP)."""
    state = {}
    for plc in PLCS:
        try:
            state[plc] = read_plc(plc, trials)
        except OutOfBandError as e:
            state[plc] = {"erreur": str(e)}
    return state


def signature(target: str) -> dict:
    """Before/after signature (lenient): never makes the execution fail; empty for targets without PLC."""
    if target not in PLCS:
        return {"sans_objet": target}
    try:
        return read_plc(target, trials=2)
    except OutOfBandError as e:
        return {"erreur": str(e)[:160]}


def deviations(state: dict, base: dict) -> dict[str, list[str]]:
    """Gaps to the reference registers, per PLC (unreadable PLC = gap)."""
    out = {}
    for plc, spec in base.items():
        if plc == "stabilisation" or plc not in PLCS:
            continue
        read = state.get(plc, {})
        if "erreur" in read or "params" not in read:
            out[plc] = ["illisible"]
            continue
        e = [f"{k}={read['params'].get(k)}≠{v}" for k, v in (spec.get("registres") or {}).items()
             if int(read["params"].get(k, -1)) != int(v)]
        if e:
            out[plc] = e
    return out


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def restore(j, base: dict, programs_a_restore: list[str]) -> tuple[bool, str, str]:
    """Out-of-band restoration, same contract as the engine baseline restoration."""
    t_start = _utc()
    j.event("restore_start", programs=programs_a_restore, mode="hors_bande")
    try:
        before = deviations(read_all(trials=2), base)
        a_recreate = sorted(set(programs_a_restore) | set(before))
        for plc in a_recreate:
            actors.recreate_service(plc)
            j.event("plc_recree", plc=plc, deviations=before.get(plc, []))
        limit = time.monotonic() + STARTUP_MAX_S
        for plc in a_recreate:
            while True:
                try:
                    read_plc(plc, trials=1)
                    break
                except OutOfBandError:
                    if time.monotonic() > limit:
                        j.event("restore_demarrage_ko", plc=plc)
                        return False, t_start, _utc()
                    time.sleep(5)
        rest = deviations(read_all(), base)
        if rest:
            j.event("restore_registres_ko", deviations=rest)
            return False, t_start, _utc()
        st = base.get("stabilisation", {})
        level = None
        limit = time.monotonic() + float(st.get("delai_max_s", 240))
        while time.monotonic() < limit:
            p1, p2 = read_plc("plc1"), read_plc("plc2")
            level, temp = p1["procede"].get("level_mm"), p2["procede"].get("temp")
            ok_n = level is not None and \
                st.get("niveau_mm_min", 0) <= level <= st.get("niveau_mm_max", 99999)
            ok_t = temp is None or temp / 10.0 <= st.get("temp_c_max", 100)
            if ok_n and ok_t:
                j.event("restore_verified", level_mm=level, temp_0c1=temp, recreated=a_recreate)
                return True, t_start, _utc()
            time.sleep(float(st.get("intervalle_s", 10)))
        j.event("restore_stabilisation_ko", level_mm=level)
        return False, t_start, _utc()
    except (OutOfBandError, actors.ActorError) as e:
        j.event("restore_erreur", detail=str(e)[:200])
        return False, t_start, _utc()
