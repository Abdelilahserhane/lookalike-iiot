#!/usr/bin/env python3
"""IIoT MQTT sensor of the testbed.

Each container is ONE sensor. It "measures" the physics in the shared state written by the process
(/run/plant/etat.json, tmpfs volume) and publishes over MQTT with an authenticated account.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import random
import signal
import sys
import time
from datetime import datetime, timezone

import paho.mqtt.client as mqtt


def mqtt_client_id(compte: str, default: str) -> str:
    """MQTT client identifier: common `<account>-<4 hex>` dictionary in v3, otherwise the historical identifier."""
    if os.environ.get("MQTT_CLIENT_SUFFIXE", "") == "aleatoire":
        return f"{compte}-{secrets.token_hex(2)}"
    return default


log = logging.getLogger("capteur")


def mot_of_passe(secret: str, compte: str) -> str:
    """Same derivation as testbed/iiot/broker/entrypoint.sh."""
    return hashlib.sha256(f"{secret}:{compte}".encode()).hexdigest()[:24]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Instrument:
    """Turns the (noise-free) physical state into the measurement of a real instrument."""

    def __init__(self, type_: str, pompe: int, rng: random.Random, variant: str = "",
                 bias: float = 0.0, frozen: bool = False) -> None:
        if type_ not in ("vibration", "courant", "ambiance", "energie"):
            raise ValueError(f"CAPTEUR_TYPE inconnu : {type_}")
        self.type, self.i, self.rng = type_, pompe - 1, rng
        if variant == "m" and not bias:
            bias = -0.15
        self.factor = 1.0 + bias
        self.frozen, self.frozen_value = frozen, None

    def measure(self, etat: dict) -> dict:
        if self.frozen and self.frozen_value is not None:
            return dict(self.frozen_value)
        m = self._brut(etat)
        if self.factor != 1.0:
            m = {k: round(v * self.factor, 3) for k, v in m.items()}
        if self.frozen:
            self.frozen_value = dict(m)
        return m

    def _brut(self, etat: dict) -> dict:
        g = self.rng.gauss
        if self.type == "vibration":
            v = etat["pumps"][self.i]["vib_mm_s"]
            return {"vibration_mm_s": round(max(0.0, v * (1 + g(0, 0.05)) + abs(g(0, 0.05))), 3)}
        if self.type == "courant":
            a = etat["pumps"][self.i]["current_a"]
            return {"courant_a": round(max(0.0, a * (1 + g(0, 0.01)) + g(0, 0.02)), 3)}
        if self.type == "ambiance":
            t = etat["t_amb_c"] + g(0, 0.1)
            h = 55.0 - 1.5 * (etat["t_amb_c"] - 20.0) + g(0, 1.0)
            return {"temperature_c": round(t, 2), "humidite_pct": round(min(100, max(0, h)), 1)}
        return {"puissance_kw": round(etat["power_w"] / 1000 * (1 + g(0, 0.005)), 3),
                "energie_kwh": round(etat["energy_kwh"], 3)}


def read_state(chemin: str, age_max_s: float = 5.0) -> dict | None:
    try:
        with open(chemin, encoding="utf-8") as f:
            etat = json.load(f)
    except (OSError, ValueError):
        return None
    ts = datetime.fromisoformat(etat["ts"].replace("Z", "+00:00"))
    if (datetime.now(timezone.utc) - ts).total_seconds() > age_max_s:
        return None
    return etat


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        cid = os.environ["CAPTEUR_ID"]
        type_ = os.environ["CAPTEUR_TYPE"]
        secret = os.environ["MQTT_SECRET"]
    except KeyError as e:
        sys.exit(f"variable manquante : {e}")
    pompe = int(os.environ.get("POMPE", "1"))
    period_fw = os.environ.get("PERIODE_FW", "").strip()
    periode = float(period_fw or os.environ.get("PERIODE_S", "1"))
    qos = int(os.environ.get("QOS", "0"))
    broker, port = os.environ.get("BROKER", "172.30.30.10"), int(os.environ.get("PORT", "1883"))
    site = os.environ.get("SITE", "usine/cuve1")
    state_file = os.environ.get("ETAT_FILE", "/run/plant/etat.json")
    sid = os.environ.get("SUJET_ID", "").strip() or cid
    t_measure, t_state = f"{site}/{sid}/mesure", f"{site}/{sid}/etat"

    rng = random.Random(cid)
    fw = os.environ.get("FW_VERSION", "")
    instr = Instrument(type_, pompe, rng, os.environ.get("VARIANT", ""),
                       bias=float(os.environ.get("BIAIS", "") or 0),
                       frozen=os.environ.get("FIGE", "") == "1")

    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=mqtt_client_id(cid, cid), clean_session=True)
    c.username_pw_set(cid, mot_of_passe(secret, cid))
    c.will_set(t_state, "hors-ligne", qos=1, retain=True)
    c.reconnect_delay_set(1, 30)

    def on_connect(cl, _ud, _fl, rc, _pr):
        if rc == 0:
            log.info("connecté à %s:%d", broker, port)
            cl.publish(t_state, "en-ligne", qos=1, retain=True)
        else:
            log.error("connexion refusée : %s", rc)

    def on_disconnect(_cl, _ud, _fl, rc, _pr):
        if rc != 0:
            log.warning("déconnecté (%s), reconnexion", rc)

    c.on_connect, c.on_disconnect = on_connect, on_disconnect
    c.connect_async(broker, port, keepalive=30)
    c.loop_start()

    halt = False

    def stop(*_):
        nonlocal halt
        halt = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    log.info("%s (%s, pompe %d) : %s toutes les %.1f s, QoS %d", cid, type_, pompe, t_measure,
             periode, qos)
    seq, without_state = 0, 0
    next_ = time.monotonic()
    while not halt:
        etat = read_state(state_file)
        if etat is None:
            without_state += 1
            if without_state % 30 == 1:
                log.warning("état physique absent ou périmé (%s) : pas de mesure", state_file)
        elif c.is_connected():
            without_state = 0
            seq += 1
            msg = {"ts": now(), "capteur": sid, "seq": seq,
                   **({"fw": fw} if fw else {}),
                   **({"periode": periode} if period_fw else {}), **instr.measure(etat)}
            c.publish(t_measure, json.dumps(msg, separators=(",", ":")), qos=qos)
        next_ += periode * (1 + rng.uniform(-0.03, 0.03))
        attente = next_ - time.monotonic()
        if attente < 0:
            next_, attente = time.monotonic(), 0
        time.sleep(attente)

    c.publish(t_state, "hors-ligne", qos=1, retain=True).wait_for_publish(2)
    c.disconnect()
    c.loop_stop()
    log.info("arrêt après %d mesures", seq)


if __name__ == "__main__":
    main()
