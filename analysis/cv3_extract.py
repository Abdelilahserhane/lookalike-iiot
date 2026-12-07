#!/usr/bin/env python3
"""Confirmation batch (cv3): segments and extraction from the NAS.

The frozen tools (flows, modbus_parser, extraction) are reused unchanged.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import gzip
import json
import struct
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import flows as F
import modbus_parser as M
from pcap_coverage import PCAP_NAME, read_manifest

ROTATION_S = 307
MARGIN_PCAP_S = 330
MARGIN_START_S = 330
MARGIN_END_S = 400
GAP_MAX_H = 12
GAP_S = 2 * ROTATION_S + 60


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sec(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()



def read_truths(truth: Path) -> tuple[float, float, list[tuple[float, float]]]:
    """(T0, T1, normal blocks [(a, b)]) from the *.truth.jsonl files of the folder (flat)."""
    t0, t1, normals = None, None, []
    for f in sorted(truth.glob("*.truth.jsonl")):
        for line in f.read_text(encoding="utf-8").splitlines():
            try:
                r = english(json.loads(line))
            except ValueError:
                continue
            if r.get("type") != "interval":
                continue
            a, b = sec(r["t_start"]), sec(r["t_end"])
            t0 = a if t0 is None else min(t0, a)
            t1 = b if t1 is None else max(t1, b)
            if r.get("phase") == "normal" and r.get("scenario") == "normal":
                normals.append((a, b))
    if t0 is None:
        raise SystemExit(f"no truth interval in {truth}")
    return t0, t1, sorted(normals)


def cuts(t0: float, t1: float, normals: list[tuple[float, float]]) -> list[float]:
    """Cut times: one per UTC midnight inside ]t0, t1[, moved into the nearest normal block."""
    out = []
    j = datetime.fromtimestamp(t0, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    while True:
        j += timedelta(days=1)
        d = j.timestamp()
        if d >= t1:
            break
        best = None
        for a, b in normals:
            lo, hi = a + MARGIN_START_S, b - MARGIN_END_S
            if hi <= lo:
                continue
            t = min(max(d, lo), hi)
            if best is None or abs(t - d) < abs(best - d):
                best = t
        if best is not None and abs(best - d) <= GAP_MAX_H * 3600 \
                and t0 + 3600 < best < t1 - 3600 and (not out or best - out[-1] > 3600):
            out.append(round(best, 3))
    return out



def path_nas(nas: Path, name: str) -> Path:
    ts = PCAP_NAME.match(name)["ts"]
    return nas / "captures" / f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" / name


def segments(truth: Path, nas: Path, manifests: list[Path], zones=F.ZONES) -> dict:
    t0, t1, normals = read_truths(truth)
    cps = cuts(t0, t1, normals)
    bounds = [t0 - MARGIN_PCAP_S] + cps + [t1 + 1e-3]
    man = read_manifest(manifests)
    res = {"window": [iso(t0), iso(t1)], "window_s": [t0, t1], "cuts": [iso(c) for c in cps],
           "cuts_s": cps, "blocks_normal": len(normals), "zones": {}, "gaps": {}}
    for z in zones:
        names = sorted((n for n in man if (m := PCAP_NAME.match(n)) and m["zone"] == z
                       and bounds[0] <= F.start_ms(n) / 1e3 <= t1), key=F.start_ms)
        segs = []
        for k in range(len(bounds) - 1):
            batch = [n for n in names if bounds[k] <= F.start_ms(n) / 1e3 < bounds[k + 1]]
            segs.append({"id": f"s{k + 1:02d}", "start": iso(max(bounds[k], t0)), "end": iso(min(bounds[k + 1], t1)),
                         "files": [[str(path_nas(nas, n)), man[n][0], man[n][1]] for n in batch],
                         "bytes": sum(man[n][0] for n in batch)})
        res["zones"][z] = segs
        starts = [F.start_ms(n) / 1e3 for n in names]
        gaps = [[iso(a), iso(b), round(b - a)] for a, b in zip(starts, starts[1:]) if b - a > GAP_S]
        if starts and starts[0] > t0:
            gaps.insert(0, [iso(t0), iso(starts[0]), round(starts[0] - t0)])
        if starts and t1 - starts[-1] > GAP_S:
            gaps.append([iso(starts[-1]), iso(t1), round(t1 - starts[-1])])
        if not starts:
            gaps.append([iso(t0), iso(t1), round(t1 - t0)])
        res["gaps"][z] = gaps
    return res



def nfstream_docker(pcap: Path, output: Path, image: str = "iiot/flows:0.1") -> None:
    """Same options as the extraction script (idle timeout 120 s, active timeout 300 s)."""
    d = pcap.parent
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "1000:1000", "--memory", "6g",
                    "--cpus", "4", "--read-only", "--tmpfs", "/tmp:size=256m", "-w", "/tmp",
                    "-v", f"{d}:/w", "-v", f"{HERE}:/a:ro", image, "python", "/a/flows.py", "nfstream",
                    f"/w/{pcap.name}", f"/w/{output.name}"], check=True)


def extract_zone(segs: list[dict], zone: str, output: Path, nfstream=nfstream_docker,
                  until: str | None = None, journal=print) -> dict:
    """All segments of a zone in order; continuous Modbus parser."""
    output.mkdir(parents=True, exist_ok=True)
    ftr, fcx = output / f"{zone}.transactions.csv.gz", output / f"{zone}.connections.csv.gz"
    tally: Counter = Counter()
    report = {"zone": zone, "segments": [], "start": iso(time.time())}
    with gzip.open(f"{ftr}.part", "wt", newline="", encoding="utf-8") as htr, \
         gzip.open(f"{fcx}.part", "wt", newline="", encoding="utf-8") as hcx:
        wtr, wcx = csv.writer(htr), csv.writer(hcx)
        wtr.writerow(M.COL_TR)
        wcx.writerow(M.COL_CX)
        an = M.Parser(zone, wtr, wcx, tally)

        def on_source(src, data, endian, div, link, end):
            rec, off = struct.Struct(endian + "IIII"), 24
            while off + 16 <= end:
                s, fr, incl, _ = rec.unpack_from(data, off)
                frame = data[off + 16: off + 16 + incl]
                off += 16 + incl
                tally["packets"] += 1
                d = M.decode(link, frame)
                if d is None:
                    continue
                tally["tcp"] += 1
                an.packet(s + fr / div, *d)
            if end < len(data):
                tally["tails_tronquees"] += 1
            tally["pcap_read"] += 1

        for seg in segs:
            if until and seg["id"] > until:
                break
            if not seg["files"]:
                report["segments"].append({"id": seg["id"], "sources": 0})
                continue
            t = time.time()
            sources = [Path(p) for p, _, _ in seg["files"]]
            man = {Path(p).name: (int(n), sha) for p, n, sha in seg["files"]}
            pcap = output / sources[0].name
            merged = F.merge(sources, pcap, man, True, on_source=on_source)
            flow_rows = output / (pcap.name[:-5] + ".flows.csv")
            redone = not Path(f"{flow_rows}.sha256").exists()
            if redone:
                nfstream(pcap, flow_rows)
            pcap.unlink(missing_ok=True)
            report["segments"].append({
                "id": seg["id"], "sources": len(sources), "bytes": merged["bytes"], "packets": merged["packets"],
                "digests_ok": merged["digests_ok"], "disorder_junction": merged["disorder_junction"],
                "disorder_internal": merged["disorder_internal"], "queue_truncated": merged["queue_truncated"],
                "gaps": merged["gaps"], "flows": flow_rows.name, "nfstream": "done" if redone else "repris",
                "duration_s": round(time.time() - t)})
            journal(f"{zone} {seg['id']} : {len(sources)} pcap, {merged['bytes'] / 1e9:.2f} GB, hashes "
                    f"{merged['digests_ok']}/{len(sources)}, gaps {len(merged['gaps'])}, "
                    f"{round(time.time() - t)} s ({'NFStream' if redone else 'NFStream resumed'})")
        an.finish()
    Path(f"{ftr}.part").replace(ftr)
    Path(f"{fcx}.part").replace(fcx)
    (output / f"{zone}.summary.json").write_text(json.dumps(dict(tally), indent=1, ensure_ascii=False))
    report.update(end=iso(time.time()), modbus={k: tally[k] for k in (
        "requests", "responses", "status_apparie", "status_without_response", "status_orpheline")},
        complete=until is None)
    (output / f"extraction-{zone}.json").write_text(json.dumps(report, indent=1, ensure_ascii=False))
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("segments")
    s.add_argument("--truth", type=Path, required=True)
    s.add_argument("--nas", type=Path, default=Path(F.NAS))
    s.add_argument("--manifest", type=Path, action="append", default=None)
    s.add_argument("--output", type=Path, required=True)
    x = sub.add_parser("extract")
    x.add_argument("--segments", type=Path, required=True)
    x.add_argument("--zone", choices=F.ZONES, required=True)
    x.add_argument("--output", type=Path, required=True)
    x.add_argument("--until", help="last segment processed (pilot), e.g. s01")
    x.add_argument("--image", default="iiot/flows:0.1")
    o = ap.parse_args()
    if o.cmd == "segments":
        r = segments(o.truth, o.nas, o.manifest or [o.nas / "manifest.csv"])
        o.output.parent.mkdir(parents=True, exist_ok=True)
        o.output.write_text(json.dumps(r, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"window {r['window'][0]} -> {r['window'][1]} ; {len(r['cuts'])} cuts; "
              f"{r['blocks_normal']} normal blocks")
        print("| segment | start | end | " + " | ".join(f"{z} pcap / Go" for z in F.ZONES) + " | total Go |")
        print("|---|---|---|" + "---:|" * (len(F.ZONES) + 1))
        for k, seg in enumerate(r["zones"][F.ZONES[0]]):
            cel = [r["zones"][z][k] for z in F.ZONES]
            print(f"| {seg['id']} | {seg['start'][:16]} | {seg['end'][:16]} | "
                  + " | ".join(f"{len(c['files'])} / {c['bytes'] / 1e9:.2f}" for c in cel)
                  + f" | {sum(c['bytes'] for c in cel) / 1e9:.2f} |")
        n = sum(len(c["files"]) for z in F.ZONES for c in r["zones"][z])
        print(f"pcap : {n}; gaps > {GAP_S} s : " + ", ".join(f"{z}={len(r['gaps'][z])}" for z in F.ZONES))
        absent = [p for z in F.ZONES for c in r["zones"][z] for p, _, _ in c["files"] if not Path(p).exists()]
        print(f"missing from the NAS: {len(absent)}" + (f" (ex. {absent[0]})" if absent else ""))
        sys.exit(1 if absent else 0)
    segs = english(json.loads(o.segments.read_text(encoding="utf-8")))["zones"][o.zone]
    try:
        extract_zone(segs, o.zone, o.output, lambda p, f: nfstream_docker(p, f, o.image), o.until,
                      journal=lambda m: print(f"{datetime.now(timezone.utc):%H:%M:%S} {m}", flush=True))
    except F.MergeError as e:
        sys.exit(f"ERROR {o.zone} : {e}")


if __name__ == "__main__":
    main()
