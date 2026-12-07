#!/usr/bin/env python3
"""Loop over the variation plan (testbed host).

Consumes a fixed plan and plays each execution through the orchestrator. The loop draws NOTHING: all
conditions are already in the plan; it prepares the environment of each row, then runs it.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def read_plan(fpath: Path) -> list[dict]:
    lines = [l for l in fpath.read_text(encoding="utf-8").splitlines()
              if l.strip() and not l.lstrip().startswith("#")]
    rows = list(csv.DictReader(lines))
    rows.sort(key=lambda r: int(r["ordre"]))
    return rows


def load_progress(fpath: Path) -> dict[str, dict]:
    done_set = {}
    if fpath.exists():
        for line in fpath.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            done_set[rec["execution_id"]] = rec
    return done_set


def apply_netem(profile: str, compose_dir: Path, dry: bool) -> None:
    script = ROOT / "testbed" / "reseau" / "profils" / "appliquer.sh"
    cmd = ["bash", str(script), profile, "--compose-dir", str(compose_dir)]
    if dry:
        print("  [dry] " + " ".join(cmd))
        return
    subprocess.run(cmd, check=True)


def prepare_process(sim_seed_hex: str, tod_h: float, accel: float, compose_dir: Path,
                     boot_s: float, dry: bool) -> dict:
    """Sets SIM_SEED and SIM_TOD_OFFSET_S and recreates `process`. Returns the forced environment (traced)."""
    sim_seed = str(int(sim_seed_hex, 0))
    offset = (tod_h * 3600.0) - (time.time() * accel)
    env = dict(os.environ)
    env["SIM_SEED"] = sim_seed
    env["SIM_TOD_OFFSET_S"] = f"{offset:.3f}"
    cmd = ["docker", "compose", "up", "-d", "--force-recreate", "process"]
    impose = {"SIM_SEED": sim_seed, "SIM_TOD_OFFSET_S": env["SIM_TOD_OFFSET_S"], "tod_h": tod_h}
    if dry:
        print(f"  [dry] (cd {compose_dir} ; SIM_SEED={sim_seed} "
              f"SIM_TOD_OFFSET_S={env['SIM_TOD_OFFSET_S']} {' '.join(cmd)})")
        return impose
    subprocess.run(cmd, check=True, cwd=compose_dir, env=env)
    time.sleep(boot_s)
    return impose


def iso_utc(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1000):03d}Z"


def write_transition(output: Path, row: dict, t_start: float, t_end: float, baseline_id: int) -> None:
    """Ground truth of the testbed preparation before an execution, in a separate <eid>.transition.truth.jsonl file."""
    rec = {"type": "intervalle", "phase": "transition", "t_debut": iso_utc(t_start),
           "t_fin": iso_utc(t_end), "class": "transition", "scenario": row["scenario"],
           "execution_id": row["execution_id"], "baseline_id": baseline_id,
           "difficulty": None, "ticket_id": None}
    with (output / f"{row['execution_id']}.transition.truth.jsonl").open("w", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def command_orchestrateur(row: dict, baseline_id: int, output: Path) -> list[str]:
    cmd = [sys.executable, str(HERE / "engine.py"),
           "--scenario", row["scenario"], "--execution-id", row["execution_id"],
           "--baseline-id", str(baseline_id), "--pre", row["pre_s"], "--post", row["post_s"],
           "--output", str(output)]
    if row.get("niveau"):
        cmd += ["--level", row["niveau"]]
    if row.get("atk_ip"):
        cmd += ["--atk-ip", row["atk_ip"]]
    try:
        if float(row.get("maintien_s") or 0) > 0:
            cmd += ["--hold", row["maintien_s"]]
    except ValueError:
        pass
    for s in (row.get("surcharge") or "").split(";"):
        if s.strip():
            cmd += ["--override", s.strip()]
    return cmd


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--output", type=Path,
                    default=Path(os.environ.get("ORCH_HOST_DIR", "/srv/iiot/runs/orchestrator")))
    ap.add_argument("--compose-dir", type=Path, default=ROOT / "testbed")
    ap.add_argument("--accel", type=float, default=float(os.environ.get("SIM_DAY_ACCEL", "1")),
                    help="SIM_DAY_ACCEL in force (to compute the hour offset)")
    ap.add_argument("--boot-s", type=float, default=15, help="wait after recreating process")
    ap.add_argument("--baseline-id", type=int, default=0, help="baseline_id initial")
    ap.add_argument("--from", dest="since", type=int, default=0, help="start from this order")
    ap.add_argument("--continue-on-error", action="store_true",
                    help="continue even if a restoration fails (not recommended)")
    ap.add_argument("--dry-run", action="store_true", help="shows the actions without executing anything")
    o = ap.parse_args()

    rows = read_plan(o.plan)
    o.output.mkdir(parents=True, exist_ok=True)
    progress_path = o.output / "plan.progress.jsonl"
    done_set = load_progress(progress_path)

    baseline_id = o.baseline_id
    current_profile = None
    n_done = n_played = n_skipped = 0

    for row in rows:
        eid = row["execution_id"]
        if int(row["ordre"]) < o.since:
            continue
        if eid in done_set and done_set[eid].get("restauration_ok"):
            baseline_id = done_set[eid].get("baseline_id_suivant", baseline_id)
            n_skipped += 1
            continue

        print(f"[{row['ordre']:>3}/{len(rows)}] {eid}  {row['scenario']} "
              f"({row['classe']}{'/'+row['niveau'] if row.get('niveau') else ''}) "
              f"baseline_id={baseline_id} netem={row['profil_netem']} creneau={row['creneau']}")

        t_prep = time.time()
        if row["profil_netem"] != current_profile:
            apply_netem(row["profil_netem"], o.compose_dir, o.dry_run)
            current_profile = row["profil_netem"]
        impose = prepare_process(row["sim_seed"], float(row["tod_h"]), o.accel,
                                  o.compose_dir, o.boot_s, o.dry_run)
        if not o.dry_run:
            write_transition(o.output, row, t_prep, time.time(), baseline_id)

        cmd = command_orchestrateur(row, baseline_id, o.output)
        if o.dry_run:
            print("  [dry] " + " ".join(cmd))
            rec = {"execution_id": eid, "ordre": int(row["ordre"]), "dry_run": True,
                   "baseline_id": baseline_id, "impose": impose, "cmd": cmd}
            n_played += 1
            if row["classe"] == "legit_change":
                baseline_id += 1
            continue

        proc = subprocess.run(cmd, capture_output=True, text=True)
        sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        tally = {}
        for line in reversed(proc.stdout.strip().splitlines()):
            try:
                tally = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
        ok = bool(tally.get("restauration_ok")) and proc.returncode == 0
        baseline_next = tally.get("baseline_id_suivant", baseline_id)

        rec = {"execution_id": eid, "ordre": int(row["ordre"]),
               "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "baseline_id": baseline_id, "baseline_id_suivant": baseline_next,
               "restauration_ok": ok, "returncode": proc.returncode,
               "profil_netem": row["profil_netem"], "impose": impose}
        with progress_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        n_played += 1
        baseline_id = baseline_next
        if not ok:
            print(f"  FAIL: {eid} (returncode={proc.returncode}, restauration_ok={ok}).")
            if not o.continue_on_error:
                print("  Stop: baseline not restored. The testbed must be checked before "
                      "resuming (running the same command again resumes here).")
                sys.exit(1)

    n_done = n_played + n_skipped
    print(json.dumps({"plan": str(o.plan), "total": len(rows), "joues": n_played,
                      "sautes": n_skipped, "traites": n_done, "baseline_id_final": baseline_id,
                      "dry_run": o.dry_run}, ensure_ascii=False))


if __name__ == "__main__":
    main()
