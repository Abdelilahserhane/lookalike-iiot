#!/usr/bin/env python3
"""Testbed actors: run an action from the right host.

The orchestrator runs ON THE VPS HOST, outside the internal Docker networks. For an action to leave
from the expected host, it is executed inside that container (`docker compose exec`).
"""
from __future__ import annotations

import ipaddress
import json
import os
import random
import shlex
import subprocess
from pathlib import Path

PROG_EWS = "/home/ingenieur/programmes"
PROG_ATK = "/programmes"

ATK_RANGE = [f"172.30.20.{i}" for i in range(100, 200)]


TRIALS_EWS = int(os.environ.get("ORCH_ESSAIS_EWS", "6"))


class ActorError(RuntimeError):
    pass


def compose_argv() -> list[str]:
    """Base command `docker compose -f ...`, configurable with $COMPOSE."""
    return shlex.split(os.environ.get("COMPOSE", "docker compose -f testbed/compose.yaml"))


def _exec_rows(actor: str, argv: list[str], timeout: float = 120,
                 trials: int = 1, pause_s: float = 2.0, input_path: str | None = None) -> list[dict]:
    """Runs `compose exec -T <actor> <argv>` and returns all JSON trace lines; `essais` > 1 retries the command."""
    last = ""
    for n in range(max(1, trials)):
        cmd = compose_argv() + ["exec", "-T", actor, *argv]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_path)
        lines: list[dict] = []
        for line in r.stdout.splitlines():
            try:
                lines.append(json.loads(line))
            except ValueError:
                pass
        if r.returncode == 0:
            return lines
        last = f"{actor} {argv[:2]} failed (code {r.returncode}): {r.stderr.strip()[:300]}"
        if n < trials - 1:
            __import__("time").sleep(pause_s * (n + 1))
    raise ActorError(last)


def _exec(actor: str, argv: list[str], timeout: float = 120,
          trials: int = 1, pause_s: float = 2.0, input_path: str | None = None) -> dict:
    """Like the line runner but returns the last JSON line (empty if none); optional text on standard input."""
    lines = _exec_rows(actor, argv, timeout, trials=trials, pause_s=pause_s, input_path=input_path)
    return lines[-1] if lines else {}



def start_atk(ip: str | None = None, rng: random.Random | None = None) -> str:
    """Starts the atk container with an IP drawn in the range. Returns the IP used."""
    ip = ip or (rng or random).choice(ATK_RANGE)
    ipaddress.ip_address(ip)
    env = {**os.environ, "ATK_IP": ip}
    cmd = compose_argv() + ["--profile", "attaque", "up", "-d", "--build", "atk"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
    if r.returncode != 0:
        raise ActorError(f"atk start failed: {r.stderr.strip()[:300]}")
    return ip


def stop_atk() -> None:
    cmd = compose_argv() + ["--profile", "attaque", "stop", "atk"]
    subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    cmd = compose_argv() + ["--profile", "attaque", "rm", "-f", "atk"]
    subprocess.run(cmd, capture_output=True, text=True, timeout=120)



def start_caldera() -> None:
    """Starts the Caldera server (internal headless C2) under the "caldera" profile, fresh for each campaign."""
    cmd = compose_argv() + ["--profile", "caldera", "up", "-d", "--force-recreate", "caldera"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=os.environ)
    if r.returncode != 0:
        raise ActorError(f"caldera start failed: {r.stderr.strip()[:300]}")


def _deploy_agent_caldera() -> None:
    """Deploys the sandcat agent on atk (already started)."""
    cmd = compose_argv() + ["exec", "-T", "atk", "sh", "/atk/agent.sh"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=150)
    if r.returncode != 0:
        raise ActorError(f"sandcat agent deployment failed: {r.stderr.strip()[:200]}")


def campaign_caldera(adversary: str, group: str = "iiot", name: str = "C9",
                     wait: float = 600) -> dict:
    """Chained campaign C9: starts Caldera, deploys the agent on atk, runs the adversary operation through the v2 API and returns its summary."""
    start_caldera()
    _deploy_agent_caldera()
    return _exec("caldera", ["python3", "/banc/operation.py", "--adversaire", adversary,
                             "--groupe", group, "--nom", name, "--attente", str(wait)],
                 timeout=float(wait) + 180)



def upload_program(actor: str, target: str, program: str, name_display: str,
                         ticket: str | None = None, file_sent: str | None = None) -> dict:
    """Uploads, compiles and restarts a program on a PLC, through the actor's path (authorized EWS tool or atk)."""
    if actor == "ews":
        argv = ["ews", "televerser", target, f"{PROG_EWS}/{program}", "--nom", name_display]
        if ticket:
            argv += ["--ticket", ticket]
        if file_sent:
            argv += ["--fichier-envoye", file_sent]
        return _exec("ews", argv)
    if actor == "atk":
        argv = ["python3", "/atk/televerser.py", target, f"{PROG_ATK}/{program}",
                "--nom", name_display]
        if file_sent:
            argv += ["--fichier-envoye", file_sent]
        return _exec("atk", argv)
    raise ActorError(f"unknown actor for upload_program: {actor}")


def write_register(target: str, param: str, value: int) -> dict:
    """Writes a PLC holding register through the authorized path (EWS); mainly used to restore the baseline."""
    return _exec("ews", ["ews", "ecrire", target, param, str(int(value))], trials=TRIALS_EWS)


def read_plc() -> dict:
    """Reads the state of the 3 PLC (parameters + process measurements) through the EWS."""
    state = {}
    for line in _exec_rows("ews", ["ews", "lire"], trials=TRIALS_EWS):
        if line.get("action") == "lecture" and "cible" in line:
            state[line["cible"]] = {"params": line.get("params", {}),
                                    "procede": line.get("procede", {})}
    return state


def write_hmi(tag: str, value, ticket: str | None = None) -> dict:
    """Writes a variable THROUGH THE FUXA HMI: the FUXA Modbus driver writes into the PLC."""
    argv = ["python3", "/orchestrator/hmi_operator.py", "ecrire", tag, str(value)]
    if ticket:
        argv += ["--ticket", ticket]
    return _exec("ews", argv)


def write_modbus(actor: str, target: str, value: int,
                  param: str | None = None, register: int | None = None) -> dict:
    """Direct write of a holding register outside the HMI path (EWS tool or atk)."""
    if actor == "ews":
        if not param:
            raise ActorError("ecrire_modbus/ews: 'param' required")
        return _exec("ews", ["ews", "ecrire", target, param, str(int(value))])
    if actor == "atk":
        if register is None:
            raise ActorError("ecrire_modbus/atk: 'registre' required")
        return _exec("atk", ["python3", "/atk/modbus.py", "ecrire", target,
                             "--registre", str(int(register)), "--valeur", str(int(value))])
    raise ActorError(f"unknown actor for write_modbus: {actor}")


def runtime_plc(target: str, sequence: list[str], pause_s: float = 20,
                ticket: str | None = None, actor: str = "ews",
                upload: tuple[str, str, str] | None = None) -> list[dict]:
    """Stop / restart of the OpenPLC runtime (planned stop and resume, or attack)."""
    traces = []
    for i, cmd in enumerate(sequence):
        if cmd == "televerser":
            if actor != "ews" or not upload:
                raise ActorError("runtime_plc: 'televerser' requires the EWS and a program")
            prog, name, file = upload
            argv = ["ews", "televerser", target, f"{PROG_EWS}/{prog}", "--nom", name,
                    "--fichier-envoye", file, "--sans-demarrage"]
            if ticket:
                argv += ["--ticket", ticket]
            traces.append(_exec("ews", argv, timeout=300))
        elif actor == "ews":
            argv = ["ews", cmd, target]
            if ticket:
                argv += ["--ticket", ticket]
            traces.append(_exec("ews", argv))
        elif actor == "atk":
            traces.append(_exec("atk", ["python3", "/atk/runtime.py", cmd, target]))
        else:
            raise ActorError(f"unknown actor for runtime_plc: {actor}")
        if i < len(sequence) - 1:
            __import__("time").sleep(pause_s)
    return traces


def write_hmi_sequence(step_list: list[tuple[str, float]], interval_s: float = 0,
                        ticket: str | None = None) -> list[dict]:
    """Several writes through the HMI (ramp, setpoint + hysteresis, alternation), with a pause between writes."""
    traces = []
    for i, (tag, value) in enumerate(step_list):
        traces.append(write_hmi(tag, value, ticket=ticket))
        if i < len(step_list) - 1 and interval_s > 0:
            __import__("time").sleep(interval_s)
    return traces


def diagnostic(actor: str, plcs: list[str], fc: list[int], pause_s: float = 0.2,
               extended: bool = False, ticket: str | None = None) -> dict:
    """Diagnostic read through the EWS: scope, function codes, rate, extended range."""
    if actor != "ews":
        raise ActorError(f"diagnostic: actor {actor} (EWS seulement ; atk : lire_massif)")
    argv = ["ews", "diagnostic", "--plc", ",".join(plcs), "--fc", ",".join(map(str, fc)),
            "--pause", str(pause_s)]
    if extended:
        argv.append("--etendu")
    if ticket:
        argv += ["--ticket", ticket]
    return {"acteur": "ews", "lignes": _exec_rows("ews", argv, timeout=600)}


def read_bulk(actor: str) -> dict:
    """Bulk read of registers/tags (authorized diagnostic or unauthorized systematic read)."""
    if actor == "ews":
        return {"acteur": "ews", "lignes": _exec_rows("ews", ["ews", "lire"])}
    if actor == "atk":
        return _exec("atk", ["python3", "/atk/modbus.py", "scanner"])
    raise ActorError(f"unknown actor for read_massif: {actor}")


def start_service(service: str, profile: str | None = None,
                     env: dict | None = None, build: bool = True) -> dict:
    """Starts a testbed service under its profile (build when needed)."""
    cmd = compose_argv()
    if profile:
        cmd += ["--profile", profile]
    cmd += ["up", "-d"] + (["--build"] if build else []) + [service]
    e = {**os.environ, **(env or {})}
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=e)
    if r.returncode != 0:
        raise ActorError(f"start of {service} failed: {r.stderr.strip()[:300]}")
    images = {k: v for k, v in (env or {}).items() if k.endswith("_IMAGE")}
    return {"action": "demarrer_service", "service": service, "profil": profile,
            "image": next(iter(images.values()), None), "resultat": "ok"}


def recreate_service(service: str) -> dict:
    """Recreates a testbed service (e.g. a PLC stopped by an attack) so that the restoration can bring it back."""
    cmd = compose_argv() + ["up", "-d", "--force-recreate", service]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        raise ActorError(f"recreation of {service} failed: {r.stderr.strip()[:200]}")
    return {"action": "recreer_service", "service": service, "resultat": "ok"}


def stop_service(service: str, profile: str | None = None) -> None:
    """Stops and removes a service started on demand (back to the baseline)."""
    base = compose_argv() + (["--profile", profile] if profile else [])
    subprocess.run(base + ["stop", service], capture_output=True, text=True, timeout=120)
    subprocess.run(base + ["rm", "-f", service], capture_output=True, text=True, timeout=120)


SCRIPT_MQTT_ATK = Path(__file__).resolve().parent / "atk" / "mqtt.py"


def publish_mqtt_intruder(count: str, topic: str, quantity: str, value: float,
                        n: int = 60, period: float = 2.0, since: str = "atk") -> dict:
    """Intrusive MQTT publication: authenticated with an existing sensor account, publishes `n` fake measurements under its topic."""
    args = ["publier", "--compte", count, "--sujet", topic, "--grandeur", quantity,
            "--valeur", str(value), "--n", str(int(n)), "--periode", str(period)]
    duration = float(n) * float(period) + 90
    if since == "atk":
        return _exec("atk", ["python3", "/atk/mqtt.py", *args], timeout=duration)
    return _exec(since, ["python3", "-", *args], timeout=duration,
                 input_path=SCRIPT_MQTT_ATK.read_text(encoding="utf-8"))


def replace_sensor(old: str, new: str, profile: str | None = None,
                      env: dict | None = None) -> dict:
    """Replaces a sensor: stops the old one then starts the new one (same MQTT identity, other container and address)."""
    base = compose_argv()
    subprocess.run(base + ["stop", old], capture_output=True, text=True, timeout=120)
    t = start_service(new, profile, env=env, build=False)
    return {**t, "action": "remplacer_capteur", "ancien": old, "nouveau": new}


def denial_of_service(target_ip: str, port: int = 502, duration: float = 20) -> dict:
    """Bounded denial of service from atk with the public hping3 tool."""
    return _exec("atk", ["python3", "/atk/dos.py", "--cible", target_ip, "--port", str(int(port)),
                         "--duree", str(duration)], timeout=float(duration) + 90)


def man_in_the_middle(a: str, b: str, duration: float = 60) -> dict:
    """Bounded ARP interposition between two testbed hosts from atk with ettercap."""
    return _exec("atk", ["python3", "/atk/mitm.py", "--a", a, "--b", b, "--duree", str(duration)],
                 timeout=float(duration) + 90)


def replay_command(target: str, register: int, values: str, period: float = 2.0) -> dict:
    """Replay of a sequence of Modbus commands from atk; `valeurs`: comma-separated values."""
    n = len([v for v in values.split(",") if v != ""])
    return _exec("atk", ["python3", "/atk/modbus.py", "rejouer", target,
                         "--registre", str(int(register)), "--valeurs", values,
                         "--periode", str(period)], timeout=n * float(period) + 60)


def inject_mqtt(counts: str, quantity: str = "courant_a", value: float = 0.0,
                  n: int = 30, period: float = 1.0) -> dict:
    """Injection of fake measurements on several sensor topics from atk."""
    n_count = max(1, len([x for x in counts.split(",") if x]))
    return _exec("atk", ["python3", "/atk/mqtt.py", "injecter", "--comptes", counts,
                         "--grandeur", quantity, "--valeur", str(value),
                         "--n", str(int(n)), "--periode", str(period)],
                 timeout=n_count * float(n) * float(period) + 90)


def movement_lateral() -> dict:
    """Lateral movement from atk: authenticated access to the OpenPLC web interfaces of the 3 PLC."""
    return _exec("atk", ["python3", "/atk/lateral.py"], timeout=120)


def scanner_network(mode: str) -> dict:
    """Reconnaissance from atk (discovery / enumeration)."""
    return _exec("atk", ["python3", "/atk/recon.py", mode], timeout=700)


def exfiltrate_mqtt(count: str = "historian", topic: str = "usine/#", duration: float = 60) -> dict:
    """MQTT telemetry theft from atk."""
    return _exec("atk", ["python3", "/atk/exfil.py", "--compte", count, "--sujet", topic,
                         "--duree", str(duration)], timeout=float(duration) + 90)


ACTIONS = {
    "televerser_programme": upload_program,
    "ecrire_hmi": write_hmi,
    "ecrire_modbus": write_modbus,
    "runtime_plc": runtime_plc,
    "lire_massif": read_bulk,
    "ajouter_capteur": start_service,
    "publier_mqtt_intrus": publish_mqtt_intruder,
    "mettre_a_jour_image": start_service,
    "scan_reseau": scanner_network,
    "exfiltrer_mqtt": exfiltrate_mqtt,
    "rejeu_commande": replay_command,
    "injecter_mqtt": inject_mqtt,
    "deni_de_service": denial_of_service,
    "homme_du_milieu": man_in_the_middle,
    "mouvement_lateral": movement_lateral,
    "campagne_caldera": campaign_caldera,
}
