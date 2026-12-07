#!/usr/bin/env python3
"""Loop over the v3 plan: confirmation collection, on the VPS host.

Consumes the PRIVATE plan of the plan generator and draws nothing. It reuses the preparation of an
execution of the variation loop (netem, seed and simulated time of `process`, transition interval) and
chains normal blocks, decoys, ticket refusals and their replay.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import random
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import identifiers as idf
import run_plan as v2
import tickets as tk

ROOT = HERE.parent
SCRIPT_REGIME = ROOT / "scripts" / "regime.sh"
CODE_REFUSAL = 3
NATURE_V3 = {"televerser_programme": "programme", "ecrire_hmi": "consigne",
             "runtime_plc": "arret_reprise", "ajouter_capteur": "ajout_equipement",
             "remplacer_capteur": "remplacement_equipement",
             "mettre_a_jour_image": "mise_a_jour_image", "lire_massif": "lecture_diagnostic",
             "diagnostic": "lecture_diagnostic"}


def now() -> datetime:
    return datetime.now(timezone.utc)


def declaration_b(pair: int, variant: str, scen_dir: Path) -> dict:
    """What a ticket of the pair/variant declares (for a decoy), read in B<pair>.yaml."""
    scen = yaml.safe_load((scen_dir / f"B{pair}.yaml").read_text(encoding="utf-8"))
    act = {**scen.get("action", {}), **(scen.get("variantes", {}).get(variant, {}))}
    object_ = dict(act.get("objet_attendu") or {})
    if act.get("type") == "televerser_programme" and act.get("programme"):
        prog = act["programme"] if act["programme"].startswith("v3/") else "v3/" + act["programme"]
        object_ = tk.object_program(ROOT / "testbed" / "ews" / "programs" / prog, **object_)
    return {"cible": scen["cible"], "poste": act.get("acteur", "ews"),
            "nature": NATURE_V3[act["type"]], "objet": object_, "enveloppe": act["enveloppe"]}


class Looper:
    def __init__(self, o, run=None, sleep=time.sleep, clock=time.time):
        self.o = o
        self.run = run or (lambda cmd, **kw: subprocess.run(cmd, **kw))
        self.sleep, self.clock = sleep, clock
        self.col = tk.Collection(o.collection, o.prefix)
        self.table = idf.Table(Path(o.collection) / "prive" / "identifiants.csv")
        self.progress = Path(o.output) / "plan.progress.jsonl"
        self.done_set = v2.load_progress(self.progress)
        self.baseline_id = o.baseline_id
        self.profile = None
        self.refusal: list[dict] = []
        self.cadence_courante: tuple[str, str] | None = None
        self.tally = {"joues": 0, "sautes": 0, "normaux": 0, "leurres": 0, "refus": 0,
                      "rejoues": 0, "abandons": 0, "echecs": 0}

    def record(self, rec: dict) -> None:
        rec = {"ts": now().isoformat(timespec="seconds").replace("+00:00", "Z"), **rec}
        self.done_set[rec["execution_id"]] = rec
        if not self.o.dry_run:
            with self.progress.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def done(self, dkey: str) -> bool:
        r = self.done_set.get(dkey)
        return bool(r and r.get("ok"))

    @staticmethod
    def cadence_of(row: dict | None) -> tuple[str, str] | None:
        if not row or not row.get("cadence_hmi_ms") or not row.get("cadence_opcua_s"):
            return None
        return str(row["cadence_hmi_ms"]), str(row["cadence_opcua_s"])

    def regime(self, seg: str, regime: str, first: dict | None = None) -> None:
        dkey = f"segment-{seg}"
        if self.done(dkey):
            return
        cmd = ["bash", str(SCRIPT_REGIME), regime, "--compose-dir", str(self.o.compose_dir)]
        cad = self.cadence_of(first)
        if cad:
            cmd += ["--hmi-ms", cad[0], "--opcua-s", cad[1]]
        if self.o.dry_run:
            print("  [dry] " + " ".join(cmd))
            self.record({"execution_id": dkey, "type": "regime", "regime": regime, "ok": True})
            return
        r = self.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"regime {regime} not applied: {r.stderr.strip()[:200]}")
        if cad:
            self.cadence_courante = cad
        self.record({"execution_id": dkey, "type": "regime", "regime": regime, "ok": True,
                    "cadence": list(cad) if cad else None})

    def cadence(self, row: dict) -> None:
        """Polling rates of the normal block (start of the transition)."""
        cad = self.cadence_of(row)
        if cad is None or cad == self.cadence_courante:
            return
        cmd = ["bash", str(SCRIPT_REGIME), "cadence", "--hmi-ms", cad[0], "--opcua-s", cad[1],
               "--compose-dir", str(self.o.compose_dir)]
        r = self.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"cadence {cad} not applied: {r.stderr.strip()[:200]}")
        self.cadence_courante = cad

    def normal(self, row: dict, decoys: list[dict]) -> None:
        eid = row["identifiant"]
        if self.done(eid):
            self.tally["sautes"] += 1
            return
        if self.o.dry_run:
            cad = self.cadence_of(row)
            print(f"  [dry] normal block {eid} ({row['duree_s']} s), {len(decoys)} decoy(s)"
                  + (f", cadences HMI {cad[0]} ms / OPC UA {cad[1]} s" if cad else ""))
            self.tally["normaux"] += 1
            self.tally["leurres"] += len(decoys)
            return
        t0 = self.clock()
        start = now()
        self.cadence(row)
        for lr in decoys:
            d = declaration_b(int(lr["paire"]), lr["variante"], self.o.scen_dir)
            t = tk.build(workstation=d["poste"], target=d["cible"], nature=d["nature"],
                              object_expected=d["objet"], envelope=d["enveloppe"],
                              t_action=start + timedelta(seconds=float(lr["decalage_s"])),
                              rng=random.Random(), prefix=self.o.prefix)
            self.col.emit(t, execution_id=None, pair=int(lr["paire"]),
                             variant=lr["variante"], regime=row["regime"], decoy=True)
            self.tally["leurres"] += 1
        duration = float(row["duree_s"])
        trans = float(self.o.transition_s)
        self.sleep(max(0.0, duration - (self.clock() - t0)))
        t1 = self.clock()
        base = {"scenario": "normal", "execution_id": eid, "baseline_id": self.baseline_id,
                "difficulty": None, "ticket_id": None}
        with (Path(self.o.output) / f"{eid}.truth.jsonl").open("w", encoding="utf-8") as f:
            for phase, a, b, cls in (("transition", t0, min(t0 + trans, t1), "transition"),
                                     ("normal", min(t0 + trans, t1), t1, "normal")):
                f.write(json.dumps({"type": "intervalle", "phase": phase,
                                    "t_debut": v2.iso_utc(a), "t_fin": v2.iso_utc(b),
                                    "class": cls, **base}, ensure_ascii=False) + "\n")
        self.record({"execution_id": eid, "type": "normal", "ok": True,
                    "leurres": len(decoys), "baseline_id": self.baseline_id,
                    "cadence": list(self.cadence_courante) if self.cadence_courante else None})
        self.tally["normaux"] += 1

    def ticket_source(self, source_b: str) -> str | None:
        for r in tk.Collection._read(self.col.tickets):
            if r["execution_id"] == source_b and not r["leurre"]:
                return r["ticket_id"]
        return None

    def command(self, row: dict) -> list[str]:
        cmd = [sys.executable, str(HERE / "engine.py"),
               "--scenario", row["scenario"], "--execution-id", row["identifiant"],
               "--baseline-id", str(self.baseline_id), "--pre", str(row["pre_s"]),
               "--post", str(row["post_s"]), "--output", str(self.o.output),
               "--collection", str(self.o.collection), "--prefix", self.o.prefix,
               "--regime", row["regime"]]
        for opt, dkey in (("--level", "niveau"), ("--atk-ip", "atk_ip"), ("--pair", "paire"),
                         ("--variant", "variante"), ("--form", "forme"),
                         ("--amplitude", "amplitude_eng")):
            if str(row.get(dkey) or ""):
                cmd += [opt, str(row[dkey])]
        if float(row.get("maintien_s") or 0) > 0:
            cmd += ["--hold", str(row["maintien_s"])]
        for s in str(row.get("surcharge") or "").split(";"):
            if s.strip():
                cmd += ["--override", s.strip()]
        if row.get("ticket") == "fenetre_b":
            t = self.ticket_source(row["source_b"])
            if t:
                cmd += ["--ticket", t]
        return cmd

    def run_row(self, row: dict) -> str:
        """Plays one execution; returns 'ok', 'refus' or 'echec'."""
        eid = row["identifiant"]
        t_prep = self.clock()
        if row["profil_netem"] != self.profile:
            v2.apply_netem(row["profil_netem"], self.o.compose_dir, self.o.dry_run)
            self.profile = row["profil_netem"]
        impose = v2.prepare_process(row["sim_seed"], float(row["tod_h"]), self.o.accel,
                                     self.o.compose_dir, self.o.boot_s, self.o.dry_run)
        cmd = self.command(row)
        if self.o.dry_run:
            print("  [dry] " + " ".join(cmd))
            self.tally["joues"] += 1
            if row["classe"] == "legit_change":
                self.baseline_id += 1
            return "ok"
        v2.write_transition(Path(self.o.output), {**row, "execution_id": eid}, t_prep,
                             self.clock(), self.baseline_id)
        p = self.run(cmd, capture_output=True, text=True)
        sys.stdout.write(p.stdout or "")
        if p.returncode == CODE_REFUSAL:
            self.record({"execution_id": eid, "type": "refus", "ok": False,
                        "source_b": row.get("source_b")})
            return "refus"
        tally = {}
        for line in reversed((p.stdout or "").strip().splitlines()):
            try:
                tally = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
        ok = bool(tally.get("restauration_ok")) and p.returncode == 0
        next_ = tally.get("baseline_id_suivant", self.baseline_id)
        self.record({"execution_id": eid, "type": "execution", "ok": ok,
                    "returncode": p.returncode, "baseline_id": self.baseline_id,
                    "baseline_id_suivant": next_, "profil_netem": row["profil_netem"],
                    "impose": impose})
        self.baseline_id = next_
        self.tally["joues"] += 1
        return "ok" if ok else "echec"

    def play(self, row: dict) -> None:
        eid = row["identifiant"]
        r = self.done_set.get(eid)
        if r and r.get("ok"):
            self.baseline_id = r.get("baseline_id_suivant", self.baseline_id)
            self.tally["sautes"] += 1
            return
        res = self.run_row(row)
        if res == "refus":
            self.tally["refus"] += 1
            self.refusal.append(row)
        elif res == "echec":
            self.tally["echecs"] += 1
            if not self.o.continue_on_error and \
                    self.tally["echecs"] > int(getattr(self.o, "max_failures", 0) or 0):
                raise SystemExit(f"FAIL {eid} ({self.tally['echecs']} failure(s), threshold "
                                 f"{getattr(self.o, 'max_failures', 0) or 0}): baseline not "
                                 "restored; check the testbed then run the same command again "
                                 "(resumes here).")

    def replay_refusal(self) -> None:
        """End of segment: added B (same pair/variant, source conditions) then the D."""
        refusal, self.refusal = self.refusal, []
        for d in refusal:
            source = self.rows_by_id.get(d["source_b"])
            b = copy.deepcopy(source)
            existing = {l["identifiant"] for l in self.table.read()} | set(self.rows_by_id)
            b["identifiant"] = idf.new(self.o.prefix, existing)
            self.rows_by_id[b["identifiant"]] = b
            if not self.o.dry_run:
                self.table.write(self.table.read() + [{
                    "identifiant": b["identifiant"], "collecte": self.o.prefix,
                    "scenario": b["scenario"], "variante": b["variante"], "niveau": "",
                    "regime": b["regime"], "ordre": f"ajout-{d['identifiant']}"}])
            self.record({"execution_id": f"ajout-{d['identifiant']}", "type": "b_ajoute",
                        "ok": True, "b": b["identifiant"]})
            self.play(b)
            d2 = {**d, "source_b": b["identifiant"]}
            res = self.run_row(d2)
            if res == "refus":
                self.tally["abandons"] += 1
                self.record({"execution_id": d["identifiant"], "type": "abandon", "ok": False})
            else:
                self.tally["rejoues"] += 1

    def loop(self, rows: list[dict]) -> dict:
        self.rows_by_id = {r["identifiant"]: r for r in rows if r.get("identifiant")}
        seg = None
        for i, row in enumerate(rows):
            if row["bloc"] == "leurre":
                continue
            if row["segment"] != seg:
                if seg is not None:
                    self.replay_refusal()
                seg = row["segment"]
                self.regime(seg, row["regime"], row if row["bloc"] == "normal" else None)
            if row["bloc"] == "normal":
                decoys = []
                for suite in rows[i + 1:]:
                    if suite["bloc"] != "leurre":
                        break
                    decoys.append(suite)
                self.normal(row, decoys)
            else:
                self.play(row)
        self.replay_refusal()
        return {**self.tally, "baseline_id_final": self.baseline_id}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--collection", type=Path, required=True)
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--compose-dir", type=Path, default=ROOT / "testbed")
    ap.add_argument("--scen-dir", type=Path, default=HERE / "scenarios" / "v3")
    ap.add_argument("--accel", type=float, default=float(os.environ.get("SIM_DAY_ACCEL", "1")))
    ap.add_argument("--boot-s", type=float, default=15)
    ap.add_argument("--transition-s", type=float, default=900)
    ap.add_argument("--baseline-id", type=int, default=0)
    ap.add_argument("--continue-on-error", action="store_true")
    ap.add_argument("--max-failures", type=int, default=0,
                    help="RB.9: failures tolerated before stopping (default 0)")
    ap.add_argument("--dry-run", action="store_true")
    o = ap.parse_args()
    os.environ["MQTT_CLIENT_SUFFIXE"] = "aleatoire"
    o.output.mkdir(parents=True, exist_ok=True)
    rows = v2.read_plan(o.plan)
    b = Looper(o, sleep=(lambda s: None) if o.dry_run else time.sleep)
    print(json.dumps(b.loop(rows), ensure_ascii=False))


if __name__ == "__main__":
    main()
