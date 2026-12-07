#!/usr/bin/env python3
"""Runs a Caldera v2 operation FROM the caldera container (API key in the environment).

Chained campaign: creates an operation for the IIoT chain adversary on the atk agent group and waits
for its end.
"""
import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://localhost:8888/api/v2"
KEY = os.environ.get("CALDERA_API_KEY", "")


def api(method, chemin, corps=None):
    data = json.dumps(corps).encode() if corps is not None else None
    req = urllib.request.Request(BASE + chemin, data=data, method=method)
    req.add_header("KEY", KEY)
    if data:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as r:
        txt = r.read().decode("utf-8", "replace")
    return json.loads(txt) if txt.strip() else None


def find_id(liste, voulu):
    """Id of the entry named `voulu`, otherwise the first one."""
    for e in liste or []:
        if e.get("name") == voulu:
            return e.get("id")
    return liste[0].get("id") if liste else None


def decode(sortie):
    """Last JSON line of an ability output (trace of the atk scripts). Never raises."""
    try:
        if not sortie:
            return None
        if isinstance(sortie, dict):
            sortie = sortie.get("stdout") or sortie.get("output") or ""
        if not isinstance(sortie, str):
            return sortie
        txt = sortie
        try:
            brut = base64.b64decode(sortie, validate=True).decode("utf-8", "replace")
            if brut.strip():
                txt = brut
        except Exception:
            pass
        last = None
        for ligne in txt.splitlines():
            try:
                last = json.loads(ligne)
            except ValueError:
                pass
        return last if last is not None else txt[:300]
    except Exception:
        return str(sortie)[:300]


def agents_of_group(groupe):
    try:
        agents = api("GET", "/agents") or []
    except urllib.error.URLError:
        return []
    return [a for a in agents if a.get("group") == groupe]


def wait_agent(groupe, trials, pause):
    for _ in range(trials):
        ags = agents_of_group(groupe)
        if ags:
            return ags
        time.sleep(pause)
    return []


def leave(obj, code=0):
    print(json.dumps(obj, ensure_ascii=False), flush=True)
    sys.exit(code)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adversaire", required=True)
    ap.add_argument("--groupe", default="iiot")
    ap.add_argument("--nom", required=True)
    ap.add_argument("--attente", type=float, default=600)
    ap.add_argument("--intervalle", type=float, default=10)
    a = ap.parse_args()

    ags = wait_agent(a.groupe, trials=40, pause=5)
    if not ags:
        sys.stderr.write(f"aucun agent dans le groupe {a.groupe}\n")
        leave({"action": "campagne_caldera", "resultat": "echec",
                "detail": f"aucun agent dans le groupe {a.groupe}"}, 3)
    patch = []
    for ag in ags:
        paw = ag.get("paw")
        if not paw:
            continue
        try:
            rep = api("PATCH", f"/agents/{paw}", {"sleep_min": 3, "sleep_max": 5, "watchdog": 0})
            patch.append({"paw": paw, "sleep_min": (rep or {}).get("sleep_min"),
                          "sleep_max": (rep or {}).get("sleep_max")})
        except urllib.error.HTTPError as e:
            patch.append({"paw": paw,
                          "erreur": f"HTTP {e.code}: {e.read().decode('utf-8','replace')[:120]}"})
        except urllib.error.URLError as e:
            patch.append({"paw": paw, "erreur": str(e)[:120]})

    try:
        planner = find_id(api("GET", "/planners"), "atomic")
        source = find_id(api("GET", "/sources"), "basic")
        op = api("POST", "/operations", {
            "name": a.nom, "group": a.groupe,
            "adversary": {"adversary_id": a.adversaire},
            "planner": {"id": planner}, "source": {"id": source},
            "auto_close": True, "state": "running", "obfuscator": "plain-text",
            "autonomous": 1, "jitter": "2/5"})
    except urllib.error.HTTPError as e:
        corps = e.read().decode("utf-8", "replace")[:300]
        sys.stderr.write(f"creation operation HTTP {e.code}: {corps}\n")
        leave({"action": "campagne_caldera", "resultat": "echec", "http": e.code,
                "detail": corps}, 4)

    op_id = (op or {}).get("id")
    if not op_id:
        sys.stderr.write(f"operation sans id: {json.dumps(op)[:300]}\n")
        leave({"action": "campagne_caldera", "resultat": "echec", "detail": "operation sans id",
                "op_brut": (json.dumps(op, ensure_ascii=False)[:500] if op is not None else None)}, 0)

    etat = "running"
    date_limit = time.monotonic() + a.attente
    while time.monotonic() < date_limit:
        time.sleep(a.intervalle)
        try:
            cur = api("GET", f"/operations/{op_id}")
        except urllib.error.URLError:
            continue
        etat = (cur or {}).get("state", etat)
        if etat in ("finished", "cleanup", "out_of_time"):
            break

    try:
        rap = api("POST", f"/operations/{op_id}/report", {"enable_agent_output": True})
    except urllib.error.URLError as e:
        rap, note = None, f"report indisponible: {e}"
    else:
        note = None

    etapes = []
    try:
        steps = (rap or {}).get("steps", {})
        links = []
        if isinstance(steps, dict):
            for bloc in steps.values():
                if isinstance(bloc, dict):
                    links += bloc.get("steps", []) or []
                elif isinstance(bloc, list):
                    links += bloc
        for s in links:
            if isinstance(s, dict):
                etapes.append({"ability_id": s.get("ability_id"), "name": s.get("name"),
                               "status": s.get("status"), "trace": decode(s.get("output"))})
    except Exception as e:
        note = f"parse: {type(e).__name__}: {e}"

    by_ability = {}
    for e in etapes:
        aid = e.get("ability_id")
        cur = by_ability.get(aid)
        if cur is None or (cur.get("status") != 0 and e.get("status") == 0):
            by_ability[aid] = e
    etapes = list(by_ability.values())

    state_agents = [{"paw": x.get("paw"), "sleep_min": x.get("sleep_min"),
                    "sleep_max": x.get("sleep_max"), "last_seen": x.get("last_seen")}
                   for x in agents_of_group(a.groupe)]
    all_ok = bool(etapes) and all(e.get("status") == 0 for e in etapes)
    out = {"action": "campagne_caldera", "operation_id": op_id, "adversaire": a.adversaire,
           "groupe": a.groupe, "etat": etat, "etapes": etapes, "patch": patch,
           "agents": state_agents, "resultat": "ok" if all_ok else "partiel"}
    if not etapes:
        out["rapport_brut"] = json.dumps(rap, ensure_ascii=False)[:800] if rap is not None else None
        if note:
            out["note"] = note
    leave(out, 0)


if __name__ == "__main__":
    main()
