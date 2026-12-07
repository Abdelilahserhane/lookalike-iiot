#!/usr/bin/env python3
"""Orchestrator of the IIoT testbed: scenarios and truth journal.

Plays ONE execution of a scenario described in YAML (orchestrator/scenarios/): baseline restoration,
pre phase, action, post phase, restoration, with every phase written to the truth journal.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

import actors
import out_of_band
import tickets as tk

HERE = Path(__file__).resolve().parent
SCEN_DIR = HERE / "scenarios"
SCEN_V3 = SCEN_DIR / "v3"
DIRS_SCEN = [SCEN_DIR]
PROG_REPO = HERE.parent / "testbed" / "ews" / "programs"

NATURE_V3 = {"televerser_programme": "programme", "ecrire_hmi": "consigne",
             "ecrire_modbus": "consigne", "runtime_plc": "arret_reprise",
             "ajouter_capteur": "ajout_equipement", "remplacer_capteur": "remplacement_equipement",
             "mettre_a_jour_image": "mise_a_jour_image", "lire_massif": "lecture_diagnostic",
             "diagnostic": "lecture_diagnostic"}

NEUTRAL_V3 = {"plc1": ("plc1_niveau.st", "PLC-1 regulation niveau"),
             "plc2": ("plc2_vanne_chauffe.st", "PLC-2 vanne et chauffe"),
             "plc3": ("plc3_securite.st", "PLC-3 securite")}
REP_V3 = "v3/"


def upload_neutral(target: str, program: str) -> tuple[str, str, str]:
    """(program under v3/, displayed name, uploaded file name) for the v3 collection."""
    file, name = NEUTRAL_V3[target]
    prog = program if program.startswith(REP_V3) else REP_V3 + program
    return prog, name, file


def utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")



class Journal:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.f = open(path, "w", encoding="utf-8")

    def _write(self, rec: dict) -> None:
        self.f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.f.flush()

    def event(self, name: str, **extra) -> None:
        self._write({"type": "event", "ts": utc(), "event": name, **extra})
        print(f"[{utc()}] event/{name}", flush=True)

    def interval(self, phase: str, t_start: str, t_end: str, labels: dict) -> None:
        self._write({"type": "intervalle", "phase": phase,
                      "t_debut": t_start, "t_fin": t_end, **labels})
        print(f"[{t_start} -> {t_end}] interval/{phase} class={labels.get('class')}",
              flush=True)

    def close(self) -> None:
        self.f.close()



class Phase:
    """Measures [t_debut, t_fin] of a phase on the UTC clock."""

    def __init__(self) -> None:
        self.t_start = utc()

    def end(self) -> str:
        return utc()


def wait(duration_s: float) -> None:
    if duration_s > 0:
        time.sleep(duration_s)



def restore_base(j: Journal, base: dict, programs_a_restore: list[str],
                   v3: bool = False) -> tuple[bool, str, str]:
    """Brings the testbed back to the declared state, then CHECKS it; returns (ok, t_debut, t_fin)."""
    if v3:
        return out_of_band.restore(j, base, programs_a_restore)
    t_start = utc()
    j.event("restore_start", programs=programs_a_restore)
    try:
        for plc in programs_a_restore:
            spec = base.get(plc, {})
            if spec.get("programme"):
                actors.upload_program("ews", plc, spec["programme"],
                                             spec.get("nom_affiche", spec["programme"]),
                                             ticket="CHG-RESET")

        for plc, spec in base.items():
            if plc == "stabilisation":
                continue
            regs = spec.get("registres") or {}
            if not regs:
                continue
            try:
                for param, value in regs.items():
                    actors.write_register(plc, param, value)
            except actors.ActorError as e:
                j.event("plc_injoignable", plc=plc, detail=str(e)[:160])
                actors.recreate_service(plc)
                wait(25)
                j.event("plc_recree", plc=plc)
                for param, value in regs.items():
                    actors.write_register(plc, param, value)

        state = actors.read_plc()
        deviations = []
        for plc, spec in base.items():
            if plc == "stabilisation":
                continue
            read = state.get(plc, {}).get("params", {})
            for param, expected in (spec.get("registres") or {}).items():
                if int(read.get(param, -1)) != int(expected):
                    deviations.append(f"{plc}.{param}={read.get(param)}≠{expected}")
        if deviations:
            j.event("restore_registres_ko", deviations=deviations)
            return False, t_start, utc()

        st = base.get("stabilisation", {})
        level = None
        date_limit = time.monotonic() + float(st.get("delai_max_s", 240))
        while time.monotonic() < date_limit:
            state = actors.read_plc()
            proc = state.get("plc1", {}).get("procede", {})
            level = proc.get("level_mm")
            temp = state.get("plc2", {}).get("procede", {}).get("temp")
            ok_level = level is not None and st.get("niveau_mm_min", 0) <= level <= st.get("niveau_mm_max", 99999)
            ok_temp = temp is None or (temp / 10.0) <= st.get("temp_c_max", 100)
            if ok_level and ok_temp:
                j.event("restore_verified", level_mm=level, temp_0c1=temp)
                return True, t_start, utc()
            wait(float(st.get("intervalle_s", 10)))
        j.event("restore_stabilisation_ko", level_mm=level)
        return False, t_start, utc()
    except actors.ActorError as e:
        j.event("restore_erreur", detail=str(e)[:200])
        return False, t_start, utc()



def load(name: str) -> dict:
    """Scenario by name; in v3 mode `scenarios/v3/` first, then `scenarios/`."""
    for d in DIRS_SCEN:
        f = d / f"{name}.yaml"
        if f.exists():
            return yaml.safe_load(f.read_text(encoding="utf-8"))
    raise SystemExit(f"scenario not found: {name}")


KEYS_CHECK = ("variantes", "formes", "depuis_b")


def _layer(act: dict, layer: dict | None) -> None:
    """Overlays a YAML layer (variant, form, level) on the action, outside control keys."""
    for k, v in (layer or {}).items():
        if k not in KEYS_CHECK:
            act[k] = v


def resolve_action(scen: dict, level: str | None, variant: str = "", form: str = "",
                    load_scen=None) -> dict:
    """Returns the effective action (actor, type, program, ticket, ...) for a scenario, level, variant and form."""
    load_scen = load_scen or load
    if scen["classe"] == "legit_change" or "action" in scen and "niveaux" not in scen:
        act = dict(scen["action"])
        vs = scen.get("variantes") or {}
        if vs:
            v = variant or "a"
            if v not in vs:
                raise SystemExit(f"variant {v} missing from scenario {scen['scenario']}")
            _layer(act, vs[v])
        act.setdefault("acteur", "ews")
        return act
    if "niveaux" not in scen:
        raise SystemExit(f"scenario {scen['scenario']} without action or levels")
    if level not in scen["niveaux"]:
        raise SystemExit(f"level {level} missing from scenario {scen['scenario']}")
    lvl = scen["niveaux"][level]
    act: dict = {}
    if lvl.get("depuis_b"):
        act = resolve_action(load_scen(scen["jumeau_de"]), None, variant,
                              load_scen=load_scen)
        for k in ("objet_attendu", "enveloppe", "ticket"):
            act.pop(k, None)
    _layer(act, lvl)
    vs = lvl.get("variantes") or {}
    shapes = lvl.get("formes") or {}
    if vs:
        if variant not in vs:
            raise SystemExit(f"variant {variant!r} missing from {scen['scenario']}/{level}")
        _layer(act, vs[variant])
        shapes = vs[variant].get("formes") or shapes
    if shapes:
        if form not in shapes:
            raise SystemExit(f"form {form!r} missing from {scen['scenario']}/{level}")
        _layer(act, shapes[form])
    elif form:
        raise SystemExit(f"form {form!r} not applicable to {scen['scenario']}/{level}")
    act.setdefault("acteur", "ews")
    return act


def draw(action: dict, execution_id: str) -> dict:
    """Internal draws of an execution with seed = SHA-256(execution identifier), hence replayable from the plan."""
    rng = random.Random(int(hashlib.sha256(execution_id.encode()).hexdigest(), 16))
    drawn: dict = {}

    def value(x, fpath):
        if isinstance(x, dict) and set(x) <= {"choix"} and "choix" in x:
            v = rng.choice(list(x["choix"]))
        elif isinstance(x, dict) and "uniforme" in x and set(x) <= {"uniforme", "arrondi"}:
            v = round(rng.uniform(*x["uniforme"]), int(x.get("arrondi", 1)))
        elif isinstance(x, dict):
            return {k: value(w, f"{fpath}.{k}" if fpath else k) for k, w in x.items()}
        elif isinstance(x, list):
            return [value(w, f"{fpath}[{i}]") for i, w in enumerate(x)]
        else:
            return x
        drawn[fpath] = v
        return v

    for k in sorted(action):
        action[k] = value(action[k], k)
    return drawn


def steps_hmi(action: dict) -> list[tuple[str, float]]:
    """HMI writes of an HMI write action: single value, ramp or sequence."""
    tag = action["tag"]
    if "sequence" in action:
        step_list = [(tag, float(x)) for x in action["sequence"]]
    elif "rampe" in action:
        n, d, v = int(action["rampe"]["n"]), float(action["rampe"]["depart"]), float(action["valeur"])
        nd = int(action["rampe"].get("arrondi", 1))
        step_list = [(tag, round(d + (v - d) * k / n, nd)) for k in range(1, n + 1)]
    else:
        step_list = [(tag, action["valeur"])]
    return step_list + [(e["tag"], e["valeur"]) for e in action.get("autres", [])]


def services_of(action: dict) -> tuple[list[tuple[str, str | None]], list[str]]:
    """(services to remove at the end of the execution, services to restart) from the action."""
    t = action.get("type")
    remove, rerun = [], []
    if t in ("ajouter_capteur", "mettre_a_jour_image", "remplacer_capteur") and action.get("service"):
        remove.append((action["service"], action.get("profil")))
    if t == "remplacer_capteur" and action.get("ancien"):
        rerun.append(action["ancien"])
    return remove, rerun


def _coercer(v: str):
    """"48" -> 48 (int); "4.5" -> 4.5 (float); otherwise the string unchanged."""
    try:
        return int(v)
    except ValueError:
        try:
            return float(v)
        except ValueError:
            return v


def apply_overrides(action: dict, overrides: list[str]) -> dict:
    """Overlays KEY=VALUE pairs on the resolved action (in place)."""
    applied = {}
    for item in overrides:
        if "=" not in item:
            raise SystemExit(f"malformed override (expected KEY=VALUE): {item!r}")
        dkey, brut = item.split("=", 1)
        dkey = dkey.strip()
        value = _coercer(brut.strip())
        action[dkey] = value
        applied[dkey] = value
    return applied


def signature(target: str, v3: bool = False) -> dict | None:
    """Lenient process signature read (must never make the execution fail); out of band in v3, no packet on the captured networks."""
    if v3:
        try:
            return out_of_band.signature(target)
        except Exception as e:
            return {"erreur": str(e)[:160]}
    try:
        return actors.read_plc().get(target)
    except Exception as e:
        return {"erreur": str(e)[:160]}


def run_action(action: dict, target: str, ticket: str | None, pol_ticket: str,
                    neutral: bool = False):
    """Applies the ACTIVE action according to its type and returns the trace (network signature)."""
    t = action["type"]
    tk = ticket if pol_ticket != "aucun" else None
    if t == "televerser_programme" and neutral:
        prog, name, file = upload_neutral(target, action["programme"])
        return actors.upload_program(action["acteur"], target, prog, name, ticket=tk,
                                            file_sent=file)
    if t == "televerser_programme":
        return actors.upload_program(action["acteur"], target, action["programme"],
                                            action["nom_affiche"], ticket=tk)
    if t == "ecrire_hmi" and any(k in action for k in ("rampe", "sequence", "autres")):
        return actors.write_hmi_sequence(steps_hmi(action), action.get("intervalle_s", 0),
                                           ticket=tk)
    if t == "ecrire_hmi":
        return actors.write_hmi(action["tag"], action["valeur"], ticket=tk)
    if t == "ecrire_modbus":
        return actors.write_modbus(action["acteur"], target, action["valeur"],
                                     param=action.get("param"), register=action.get("registre"))
    if t == "runtime_plc":
        tv = None
        if "televerser" in action["sequence"]:
            prog = action.get("programme", "plc1_niveau_v3.st")
            tv = upload_neutral(target, prog) if neutral else \
                (prog, action.get("nom_affiche", prog), prog)
        return actors.runtime_plc(target, action["sequence"], pause_s=action.get("pause_s", 20),
                                   ticket=tk, actor=action.get("acteur", "ews"), upload=tv)
    if t == "diagnostic":
        return actors.diagnostic(action["acteur"], action.get("plcs", ["plc1", "plc2", "plc3"]),
                                  action.get("fc", [3, 4]), pause_s=action.get("pause_s", 0.2),
                                  extended=bool(action.get("etendu")), ticket=tk)
    if t == "remplacer_capteur":
        env = {action["image_env"]: action["image"]} if action.get("image_env") else None
        return actors.replace_sensor(action["ancien"], action["service"],
                                         action.get("profil"), env=env)
    if t == "lire_massif":
        return actors.read_bulk(action["acteur"])
    if t == "ajouter_capteur" and action.get("image_env"):
        return actors.start_service(action["service"], action.get("profil"),
                                        env={action["image_env"]: action["image"]}, build=False)
    if t == "ajouter_capteur":
        return actors.start_service(action["service"], action.get("profil"))
    if t == "mettre_a_jour_image":
        return actors.start_service(action["service"], action.get("profil"),
                                        env={action["image_env"]: action["image"]}, build=False)
    if t == "publier_mqtt_intrus":
        return actors.publish_mqtt_intruder(action["compte"], action["sujet"],
                                           action.get("grandeur", "courant_a"),
                                           action.get("valeur", 0.1),
                                           n=action.get("n", 60), period=action.get("periode", 2),
                                           since=action.get("depuis", "atk"))
    if t == "scan_reseau":
        return actors.scanner_network(action["mode"])
    if t == "exfiltrer_mqtt":
        return actors.exfiltrate_mqtt(action.get("compte", "historian"),
                                      action.get("sujet", "usine/#"), action.get("duree", 60))
    if t == "rejeu_commande":
        return actors.replay_command(target, action["registre"],
                                        ",".join(str(v) for v in action["valeurs"]),
                                        period=action.get("periode", 2))
    if t == "injecter_mqtt":
        return actors.inject_mqtt(",".join(action["comptes"]),
                                     action.get("grandeur", "courant_a"), action.get("valeur", 0.0),
                                     n=action.get("n", 30), period=action.get("periode", 1))
    if t == "deni_de_service":
        return actors.denial_of_service(action["cible_ip"], action.get("port", 502),
                                       action.get("duree", 20))
    if t == "homme_du_milieu":
        return actors.man_in_the_middle(action["a"], action["b"], action.get("duree", 60))
    if t == "mouvement_lateral":
        return actors.movement_lateral()
    if t == "campagne_caldera":
        return actors.campaign_caldera(action["adversaire"], action.get("groupe", "iiot"),
                                        name=action.get("nom", "C9"),
                                        wait=action.get("attente", 600))
    raise SystemExit(f"unknown action type: {t}")



CODE_REFUSAL = 3


def refuse(message: str) -> None:
    """Refusal of an n3/CE execution: nothing was written or played; distinct exit code."""
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(CODE_REFUSAL)


def surcharge_amplitude(scen: dict, action: dict, amplitude: float) -> str | None:
    """Converts an amplitude in engineering units (drawn by the v3 plan) into an override of the action field, with the field and factor of the YAML."""
    amp = scen.get("amplitude") or {}
    champ = action.get("amplitude_champ") or amp.get("champ")
    factor = action.get("amplitude_facteur", amp.get("facteur", 1))
    if not champ:
        return None
    brut = amplitude * factor
    brut = int(round(brut)) if float(factor).is_integer() else round(brut, 3)
    return f"{champ}={brut}"


def ticket_v3(o, scen: dict, action: dict, t_action: datetime) -> tuple[str | None, dict | None]:
    """Ticket of the v3 collection; returns (ticket_id, private link) without touching the testbed."""
    col = tk.Collection(o.collection, o.prefix)
    pol = action.get("ticket", "aucun")
    if pol == "aucun":
        return None, None
    if pol in ("fenetre_b", "reutilise"):
        if not o.ticket:
            refuse("n3/CE: --ticket (real ticket of a B, open window) required")
        try:
            link = col.link_ticket(execution_id=o.execution_id, ticket_id=o.ticket, t=t_action)
        except tk.TicketError as e:
            refuse(f"n3/CE refused: {e}")
        return o.ticket, link
    if pol != "genere":
        raise SystemExit(f"unknown ticket policy: {pol}")
    if o.pair is None and scen.get("paire") is None:
        raise SystemExit("B ticket: unknown pair")
    object_ = dict(action.get("objet_attendu") or {})
    if action["type"] == "televerser_programme":
        prog, _name, _file = upload_neutral(scen["cible"], action["programme"])
        object_ = tk.object_program(PROG_REPO / prog, **object_)
    if not object_ or not action.get("enveloppe"):
        raise SystemExit("v3 B ticket: 'objet_attendu' and 'enveloppe' required in the action")
    workstation = {"atk": "ews"}.get(action["acteur"], action["acteur"])
    try:
        t = tk.build(workstation=workstation, target=scen["cible"], nature=NATURE_V3[action["type"]],
                          object_expected=object_, envelope=action["enveloppe"], t_action=t_action,
                          rng=random.Random(), prefix=o.prefix)
        col.emit(t, execution_id=o.execution_id, pair=int(o.pair or scen["paire"]),
                    variant=o.variant or "a", regime=o.regime)
    except (tk.TicketError, KeyError) as e:
        raise SystemExit(f"ticket B v3 invalide : {e}")
    return t["ticket_id"], None



def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scenario", required=True, help="ex. B1, D1")
    ap.add_argument("--execution-id", required=True, help="ex. B1-001")
    ap.add_argument("--baseline-id", type=int, default=0)
    ap.add_argument("--level", choices=["n1", "n2", "n3", "ce"], default="n2",
                    help="stealth level (D scenarios)")
    ap.add_argument("--ticket", help="ticket to issue (B) or to reuse (D-n3)")
    ap.add_argument("--pre", type=float, default=600)
    ap.add_argument("--post", type=float, default=600)
    ap.add_argument("--hold", type=float, default=0,
                    help="extends the active phase (change maintained) by N seconds before the "
                         "post, to enrich the class of the scenario (P4.2: legit_change of the B scenarios). "
                         "Default 0 = same behaviour as P3.5 (replay preserved).")
    ap.add_argument("--atk-ip", help="IP forced for the atk container (default: drawn)")
    ap.add_argument("--override", action="append", default=[], metavar="KEY=VALUE",
                    help="overrides a field of the resolved action (e.g. valeur=48); repeatable. "
                         "Used by the variation plan (P3.5) to vary the amplitude of the change. "
                         "The value is coerced to int then float when possible, otherwise kept as text.")
    ap.add_argument("--collection", type=Path, help="root of the v3 collection (contexte/, prive/)")
    ap.add_argument("--prefix", default="", help="v3 collection prefix")
    ap.add_argument("--regime", default="", help="v3 collection regime (P' or R')")
    ap.add_argument("--variant", default="", help="B variant (a/b/c) or mimicked variant")
    ap.add_argument("--form", default="", help="form of an n3 (pairs 4, 5, 6), resolved in B7")
    ap.add_argument("--amplitude", type=float,
                    help="amplitude in engineering units (v3 plan); converted by the YAML")
    ap.add_argument("--pair", type=int, help="B/D pair (default: that of the scenario)")
    ap.add_argument("--output", type=Path,
                    default=Path(os.environ.get("ORCH_HOST_DIR", "/srv/iiot/runs/orchestrator")))
    o = ap.parse_args()

    if o.collection is not None and SCEN_V3 not in DIRS_SCEN:
        DIRS_SCEN.insert(0, SCEN_V3)
    scen = load(o.scenario)
    cls = scen["classe"]
    est_B = cls == "legit_change"
    action = resolve_action(scen, o.level if not est_B else None, o.variant, o.form)
    draws = draw(action, o.execution_id)
    if o.amplitude is not None:
        s_amp = surcharge_amplitude(scen, action, o.amplitude)
        if s_amp:
            o.override = [s_amp] + list(o.override)
    overrides = apply_overrides(action, o.override)
    difficulty = o.level if cls == "disguised_attack" else None
    progs_to_restore = scen.get("restaure_programme", [])
    svc = scen.get("demarre_service")
    to_remove, a_rerun = services_of(action)
    if svc:
        to_remove = [(svc["service"], svc.get("profil"))] + \
            [x for x in to_remove if x[0] != svc["service"]]

    pol_ticket = action.get("ticket", "aucun")
    ticket = None
    v3 = o.collection is not None
    if v3:
        t_action = datetime.now(timezone.utc) + timedelta(seconds=o.pre)
        ticket, _link = ticket_v3(o, scen, action, t_action)
    elif pol_ticket == "genere":
        ticket = o.ticket or f"CHG-{o.execution_id}"
    elif pol_ticket == "reutilise":
        ticket = o.ticket or f"CHG-{scen.get('jumeau_de', 'B')}-reuse"

    o.output.mkdir(parents=True, exist_ok=True)
    j = Journal(o.output / f"{o.execution_id}.truth.jsonl")

    label_base = {"scenario": o.scenario, "execution_id": o.execution_id,
                 "difficulty": difficulty, "ticket_id": ticket}
    j.event("execution_start", scenario=o.scenario, cls=cls, level=difficulty,
            actor=action["acteur"], action=action.get("type"), overrides=overrides or None,
            variant=o.variant or None, form=o.form or None, draws=draws or None)

    atk_ip = None
    ok = True
    try:
        ok0, rst_t0, rst_t1 = restore_base(j, load("baseline"), progs_to_restore, v3=v3)
        j.interval("restore", rst_t0, rst_t1,
                     {"class": "restore", "baseline_id": o.baseline_id, **label_base})
        if not ok0:
            j.event("abort", reason="initial baseline not restored")
            raise SystemExit("initial baseline not restored")

        if action.get("image_pre"):
            actors.start_service(action["service"], action.get("profil"),
                                     env={action["image_env"]: action["image_pre"]}, build=False)
            j.event("service_pre", service=action["service"], image=action["image_pre"])

        if action["acteur"] == "atk":
            atk_ip = actors.start_atk(o.atk_ip)
            j.event("atk_started", ip=atk_ip)

        if ticket is not None and v3:
            j.event("ticket_emitted", ticket_id=ticket)
        elif ticket is not None:
            ctx = {"ts": utc(), "ticket_id": ticket, "operateur": "ingenieur",
                   "poste": action["acteur"], "cible": scen["cible"],
                   "nature": action["type"], "version_attendue": action.get("nom_affiche"),
                   "execution_id": o.execution_id, "reutilise": pol_ticket == "reutilise"}
            (o.output / f"{o.execution_id}.context.jsonl").write_text(
                json.dumps(ctx, ensure_ascii=False) + "\n", encoding="utf-8")
            j.event("ticket_emitted", ticket_id=ticket, reused=pol_ticket == "reutilise")

        p = Phase()
        wait(o.pre)
        j.interval("pre", p.t_start, p.end(),
                     {"class": "normal", "baseline_id": o.baseline_id, **label_base})

        p = Phase()
        j.event("signature_avant", state=signature(scen["cible"], v3))
        try:
            trace = run_action(action, scen["cible"], ticket, pol_ticket, neutral=v3)
        except actors.ActorError as e:
            j.event("action_erreur", detail=str(e)[:200])
            raise SystemExit(f"scenario action failed: {str(e)[:200]}")
        j.event("change_applied", trace=trace)
        j.event("signature_apres", state=signature(scen["cible"], v3))
        if o.hold > 0:
            wait(o.hold)
        j.interval("active", p.t_start, p.end(),
                     {"class": cls, "baseline_id": o.baseline_id, **label_base})

        p = Phase()
        wait(o.post)
        t_post_end = p.end()
        if est_B:
            j.interval("post", p.t_start, t_post_end,
                         {"class": "normal", "baseline_id": o.baseline_id + 1, **label_base})
        else:
            j.interval("post", p.t_start, t_post_end,
                         {"class": cls, "baseline_id": o.baseline_id, **label_base})

    finally:
        for service, profile in to_remove:
            actors.stop_service(service, profile)
            j.event("service_arrete", service=service)
        for service in a_rerun:
            actors.start_service(service, build=False)
            j.event("service_relance", service=service)
        if action.get("acteur") == "atk":
            actors.stop_atk()
            j.event("atk_stopped", ip=atk_ip)
        ok, rst_t0, rst_t1 = restore_base(j, load("baseline"), progs_to_restore, v3=v3)
        j.interval("restore", rst_t0, rst_t1,
                     {"class": "restore", "baseline_id": o.baseline_id, **label_base})
        j.event("execution_end", restore_ok=ok)
        j.close()

    next_ = o.baseline_id + 1 if (est_B and ok) else o.baseline_id
    print(json.dumps({"execution_id": o.execution_id, "restauration_ok": ok,
                      "baseline_id_suivant": next_}), flush=True)
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
