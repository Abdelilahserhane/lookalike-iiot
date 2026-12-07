#!/usr/bin/env python3
"""Automated operator: writes a variable THROUGH THE FUXA HMI.

    python3 hmi_operator.py lire  plc1_sp_haut_mm
    python3 hmi_operator.py ecrire plc1_sp_haut_mm 1700
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

FUXA = os.environ.get("FUXA_URL", "http://172.30.20.21:1881")


def trace(**kw) -> None:
    kw = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds")
          .replace("+00:00", "Z"), "poste": "hmi", **kw}
    print(json.dumps(kw, ensure_ascii=False), flush=True)


def call(method: str, path: str, body: dict | None = None):
    req = urllib.request.Request(f"{FUXA}{path}", method=method,
                                 data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        data = r.read()
    return json.loads(data) if data else None


def lire(tag: str):
    q = urllib.parse.quote(json.dumps([tag]))
    res = call("GET", f"/api/getTagValue?ids={q}") or []
    return res[0].get("value") if res else None


def main() -> None:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = a.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("lire")
    r.add_argument("tag")
    w = sub.add_parser("ecrire")
    w.add_argument("tag")
    w.add_argument("valeur", type=float)
    w.add_argument("--ticket", default=None)
    o = a.parse_args()

    if o.cmd == "lire":
        trace(action="lecture", tag=o.tag, valeur=lire(o.tag))
        return
    valeur = int(o.valeur) if o.valeur.is_integer() else o.valeur
    old = lire(o.tag)
    try:
        call("POST", "/api/setTagValue", {"tags": [{"id": o.tag, "value": valeur}]})
        res = "ok"
    except Exception as exc:
        res = f"erreur: {exc}"
    trace(action="ecriture", tag=o.tag, old=old, nouveau=valeur, ticket=o.ticket,
          resultat=res)
    if res != "ok":
        sys.exit(1)


if __name__ == "__main__":
    main()
