#!/usr/bin/env python3
"""Daily report and archive check of the v3 confirmation collection.

Read only: touches neither the testbed, nor the captures, nor the NAS. Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ZONES = ("terrain", "supervision", "iiot")
ROTATION_S = 307
THRESHOLDS = {"disque_go": 15, "nas_go": 20, "archive_h": 26, "activite_h": 7}
BATCH_A = (r"a4-relance|a4_comparer|a5-selection|a6_fausses_alertes|a6-fausses-alertes|a7_procede|"
         r"a7-procede|a8_ecritures|a8-ecritures|a9_|a9-|a11_|a11-|p61_evaluer|p62_anomalies|"
         r"p63_attribution|p64_")
RE_PCAP = re.compile(r"^(?P<zone>[a-z0-9]+)_(?P<ts>\d{8}T\d{6}Z).*\.pcap$")
RE_DAY = re.compile(r"_(\d{4})(\d{2})(\d{2})(T|\.)")
Go = 1024 ** 3


def utc(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def instant_pcap(name: str):
    m = RE_PCAP.match(name)
    if not m:
        return None
    return m["zone"], datetime.strptime(m["ts"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)


def day_of(name: str) -> str:
    m = RE_DAY.search(name)
    return f"{m[1]}-{m[2]}-{m[3]}" if m else "sans-date"


def category_of(name: str) -> str:
    if name.endswith(".flows.csv"):
        return "flux"
    if name.endswith(".zeek.tar.gz"):
        return "zeek"
    if name.startswith("process_truth_"):
        return "verite"
    if name.startswith("parefeu_"):
        return "parefeu"
    if name.startswith("prive-v3_"):
        return "prive"
    return "captures"


def read_manifest(nas: Path) -> list[dict]:
    f = nas / "manifeste.csv"
    if not f.exists():
        return []
    with f.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def progress(col: Path, orch: Path) -> dict:
    meta = col / "prive" / "plan.meta.json"
    planned = None
    if meta.exists():
        planned = json.loads(meta.read_text(encoding="utf-8")).get("controle", {}).get("executions")
    done_set: dict[str, dict] = {}
    f = orch / "plan.progress.jsonl"
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                done_set[r["execution_id"]] = r
    rec = list(done_set.values())
    ex = [r for r in rec if r.get("type") == "execution"]
    ts = [utc(r["ts"]) for r in rec if r.get("ts")]
    return {"prevues": planned, "executions_ok": sum(bool(r.get("ok")) for r in ex),
            "echecs": sum(not r.get("ok") for r in ex),
            "refus_en_attente": sum(r.get("type") == "refus" for r in rec),
            "abandons": sum(r.get("type") == "abandon" for r in rec),
            "b_ajoutes": sum(r.get("type") == "b_ajoute" for r in rec),
            "blocs_normaux": sum(r.get("type") == "normal" and bool(r.get("ok")) for r in rec),
            "restauration_pct": round(100 * sum(bool(r.get("ok")) for r in ex) / len(ex), 2) if ex else None,
            "premiere_activite": iso(min(ts)) if ts else None,
            "derniere_activite": iso(max(ts)) if ts else None}


def instants(base: Path, manifest: list[dict], zones) -> dict[str, set]:
    by_zone: dict[str, set] = {z: set() for z in zones}
    names = [r["fichier"] for r in manifest if r.get("categorie") == "captures"]
    ready = base / "captures" / "pret"
    if ready.exists():
        names += [p.name for p in ready.glob("*.pcap")]
    for n in names:
        x = instant_pcap(n)
        if x and x[0] in by_zone:
            by_zone[x[0]].add(x[1])
    return by_zone


def continuity(by_zone: dict[str, set], start: datetime, end: datetime, rotation: int) -> dict:
    """Per zone: number of pcap in [start, end] and largest gap (s), edges included."""
    out = {}
    for z, ts in by_zone.items():
        t = sorted(x for x in ts if start - timedelta(seconds=rotation) <= x <= end)
        bounds = [start] + t + [end]
        deviations = [(b - a).total_seconds() for a, b in zip(bounds, bounds[1:])]
        out[z] = {"pcap": sum(start <= x <= end for x in t), "ecart_max_s": round(max(deviations), 1),
                  "attendus": int((end - start).total_seconds() // rotation)}
    return out


def _cmd(args: list[str], timeout=20) -> str:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def system() -> dict:
    run_plan = bool(_cmd(["pgrep", "-f", "orchestrator/run_plan_v3"]).strip())
    batch_a = [x for x in _cmd(["pgrep", "-af", BATCH_A]).splitlines() if x.strip()]
    ps = _cmd(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"]).splitlines()
    names = [x.split("\t")[0] for x in ps if x]
    batch_a += [x for x in ps if "\tiiot/analyse-ml" in x]
    capture = next((n for n in names if n.startswith("iiot-banc-capture")), None)
    losses = 0
    if capture:
        for l in _cmd(["docker", "logs", "--since", "24h", capture], timeout=60).splitlines():
            m = re.search(r"(\d+)\s+packets? dropped by kernel", l)
            if m:
                losses += int(m.group(1))
    core = {s: any(n.startswith(f"iiot-banc-{s}") for n in names) for s in ("capture", "process", "zeek")}
    return {"run_plan_v3": run_plan, "lot_a": batch_a, "conteneurs_banc": sum(n.startswith("iiot-banc-") for n in names),
            "coeur": core, "pertes_noyau_24h": losses}


def daily_report(o) -> dict:
    now = utc(o.now) if o.now else datetime.now(timezone.utc)
    man = read_manifest(o.nas_base)
    av = progress(o.collection, o.engine)
    end = now - timedelta(seconds=2 * o.rotation)
    begin = end - timedelta(hours=24)
    if av["premiere_activite"]:
        begin = max(begin, utc(av["premiere_activite"]))
    cap = continuity(instants(o.base, man, o.zones), begin, end, o.rotation) if end > begin else {}
    disk = round(shutil.disk_usage(o.base).free / Go, 1)
    nas_ok = o.nas_base.exists()
    nas = round(shutil.disk_usage(o.nas_base).free / Go, 1) if nas_ok else None
    fa = o.base / "runs" / "b12" / "archive-derniere.json"
    arch = json.loads(fa.read_text(encoding="utf-8")) if fa.exists() else None
    sysd = None if o.without_system else system()

    anomalies = []
    if disk < THRESHOLDS["disque_go"]:
        anomalies.append(f"VPS disk: {disk} GB free < {THRESHOLDS['disque_go']}")
    if not nas_ok:
        anomalies.append("NAS inaccessible")
    elif nas < THRESHOLDS["nas_go"]:
        anomalies.append(f"NAS : {nas} GB free < {THRESHOLDS['nas_go']}")
    for z, c in cap.items():
        if c["ecart_max_s"] > 2 * o.rotation + 60:
            anomalies.append(f"pcap {z}: gap of {c['ecart_max_s']:.0f} s (24 h : {c['pcap']} pcap)")
    if arch is None:
        anomalies.append("no nightly archive")
    else:
        age = (now - utc(arch["fin"])).total_seconds() / 3600
        if age > THRESHOLDS["archive_h"]:
            anomalies.append(f"last archive {age:.0f} h")
        if not arch.get("ok"):
            anomalies.append("last archive failed (see the archive log)")
        if arch.get("rejets"):
            anomalies.append(f"archive : {arch['rejets']} hash rejection(s)")
    if av["echecs"]:
        anomalies.append(f"{av['echecs']} execution(s) without restored baseline")
    if av["abandons"]:
        anomalies.append(f"{av['abandons']} abandon(s)")
    in_progress = av["prevues"] is not None and av["executions_ok"] < av["prevues"]
    if sysd is not None:
        if in_progress and av["derniere_activite"] and not sysd["run_plan_v3"]:
            anomalies.append("run_plan_v3 stopped while the plan is not finished")
        if sysd["run_plan_v3"] and av["derniere_activite"]:
            h = (now - utc(av["derniere_activite"])).total_seconds() / 3600
            if h > THRESHOLDS["activite_h"]:
                anomalies.append(f"run_plan_v3 without progress for {h:.1f} h")
        if sysd["lot_a"]:
            anomalies.append(f"batch A computation detected ({len(sysd['lot_a'])})")
        if sysd["pertes_noyau_24h"]:
            anomalies.append(f"capture : {sysd['pertes_noyau_24h']} packets lost (kernel, 24 h)")
        missing = [s for s, v in sysd["coeur"].items() if not v]
        if missing and av["derniere_activite"]:
            anomalies.append("stopped containers: " + ", ".join(missing))
    r = {"releve": iso(now), "avancement": av, "captures_24h": cap, "disque_vps_go": disk,
         "nas_go": nas, "archive": arch, "systeme": sysd, "anomalies": anomalies}
    p = f"{av['executions_ok']}/{av['prevues'] if av['prevues'] is not None else '?'}"
    print(f"B12 report {iso(now)}: executions {p}, failures {av['echecs']}, restore "
          f"{av['restauration_pct'] if av['restauration_pct'] is not None else '–'} %, VPS {disk} Go, "
          f"NAS {nas if nas is not None else '–'} Go")
    for z, c in cap.items():
        print(f"  pcap {z:<12} {c['pcap']:>4} / ≈{c['attendus']} over 24 h, largest gap {c['ecart_max_s']:.0f} s")
    if arch:
        print(f"  archive {arch['fin']} : ok={arch.get('ok')}, {arch.get('verifies', 0)} copied, "
              f"{arch.get('deja', 0)} already present, {arch.get('purges', 0)} purged, {arch.get('rejets', 0)} rejections")
    print("  ANOMALIES : " + ("aucune" if not anomalies else ""))
    for a in anomalies:
        print("   - " + a)
    if o.write:
        o.write.parent.mkdir(parents=True, exist_ok=True)
        with o.write.open("a", encoding="utf-8") as f:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return r


def sha256(f: Path) -> str:
    h = hashlib.sha256()
    with f.open("rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def archive(o) -> dict:
    av = progress(o.collection, o.engine)
    start = utc(o.start) if o.start else (utc(av["premiere_activite"]) if av["premiere_activite"] else None)
    end = utc(o.end) if o.end else (utc(av["derniere_activite"]) if av["derniere_activite"] else None)
    if not (start and end):
        raise SystemExit("unknown window: neither progress file nor --start/--end")
    man = read_manifest(o.nas_base)
    marge = timedelta(seconds=o.rotation + 30)
    in_ = []
    for r in man:
        x = instant_pcap(r["fichier"])
        if r.get("categorie") == "captures" and x and start - marge <= x[1] <= end + marge:
            in_.append(r)
    by_zone = {z: {instant_pcap(r["fichier"])[1] for r in in_ if instant_pcap(r["fichier"])[0] == z}
                for z in o.zones}
    cont = continuity(by_zone, start, end, o.rotation)
    gaps = {z: c for z, c in cont.items() if c["ecart_max_s"] > o.rotation + 30}
    absent, sizes, digests = [], [], []
    for r in in_:
        f = o.nas_base / r["categorie"] / day_of(r["fichier"]) / r["fichier"]
        if not f.exists():
            absent.append(r["fichier"])
        elif f.stat().st_size != int(r["taille_octets"]):
            sizes.append(r["fichier"])
        elif o.recompute and sha256(f) != r["sha256"]:
            digests.append(r["fichier"])
    registered = {r["fichier"] for r in man}
    non_archives = []
    ready = o.base / "captures" / "pret"
    for s in sorted(ready.glob("*.sha256")) if ready.exists() else []:
        name = s.name[:-len(".sha256")]
        x = instant_pcap(name) if name.endswith(".pcap") else None
        if (ready / name).exists() and name not in registered and (x is None or start - marge <= x[1] <= end + marge):
            non_archives.append(name)
    private = [r for r in man if r.get("categorie") == "prive"]
    last_private = max(private, key=lambda r: r["date_copie_utc"], default=None)
    private_ok = bool(last_private) and utc(last_private["date_copie_utc"]) >= end
    finished = av["prevues"] is not None and av["executions_ok"] >= av["prevues"]
    res = {"fenetre": {"debut": iso(start), "fin": iso(end)}, "avancement": av, "continuite": cont,
           "trous": gaps, "absents_nas": absent, "tailles_differentes": sizes,
           "empreintes_differentes": digests, "sha256_recalcule": bool(o.recompute),
           "non_archives": non_archives, "fichiers_controles": len(in_),
           "prive": last_private, "prive_apres_fin": private_ok}
    res["conforme"] = (not gaps and not absent and not sizes and not digests and not non_archives
                       and private_ok and len(in_) > 0)
    res["criteres_b12"] = {"plan_fini": finished, "restauration_100": av["echecs"] == 0 and av["executions_ok"] > 0,
                           "archive_100": res["conforme"]}
    if o.output:
        o.output.write_text(json.dumps(res, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"archive check {iso(start)} -> {iso(end)} : {len(in_)} pcap checked"
          f"{' (SHA-256 recomputed)' if o.recompute else ' (presence and size)'}")
    for z, c in cont.items():
        print(f"  {z:<12} {c['pcap']:>5} pcap, largest gap {c['ecart_max_s']:.0f} s")
    for k in ("absents_nas", "tailles_differentes", "empreintes_differentes", "non_archives"):
        if res[k]:
            print(f"  {k} : {len(res[k])} (ex. {res[k][0]})")
    print(f"  private archive later than the end: {'oui' if private_ok else 'NON'}")
    print(f"  B12 criteria: plan finished {finished}, restore 100 % {res['criteres_b12']['restauration_100']}, "
          f"archive 100 % {res['conforme']}")
    print("ARCHIVE COMPLIANT" if res["conforme"] else "ARCHIVE NOT COMPLIANT")
    return res


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="command", required=True)
    for name in ("releve", "archive"):
        x = sp.add_parser(name)
        x.add_argument("--base", type=Path, default=Path("/srv/iiot"))
        x.add_argument("--nas-base", type=Path, required=True)
        x.add_argument("--collection", type=Path, required=True)
        x.add_argument("--engine", type=Path, required=True)
        x.add_argument("--zones", type=lambda s: tuple(s.split(",")), default=ZONES)
        x.add_argument("--rotation", type=int, default=ROTATION_S)
    x = sp.choices["releve"]
    x.add_argument("--write", type=Path, default=None, help="JSONL journal of the reports")
    x.add_argument("--now", default=None, help="(tests) time of the report, ISO UTC")
    x.add_argument("--without-system", action="store_true", help="(essais) ni pgrep ni docker")
    x = sp.choices["archive"]
    x.add_argument("--start", default=None)
    x.add_argument("--end", default=None)
    x.add_argument("--recompute", action="store_true", help="SHA-256 of every file on the NAS (slow)")
    x.add_argument("--output", type=Path, default=None)
    o = ap.parse_args(argv)
    r = {"releve": daily_report, "archive": archive}[o.command](o)
    if o.command == "archive" and not r["conforme"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
