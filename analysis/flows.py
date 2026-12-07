#!/usr/bin/env python3
"""v3 flows: NFStream flows on pcap MERGED per zone and batch.

Merging the 5 min capture files removes the flow cuts caused by file rotation.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import bisect
import csv
import hashlib
import json
import math
import struct
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from pcap_coverage import (PCAP_NAME, Slices, compact, ids_plan,
                                  read_manifest, lister)

NAS = "/mnt/nas/iiot-banc"
ZONES = ("field", "supervision", "iiot")
IDLE_S, ACTIVE_S = 120, 300
MARGIN_S = 900
GAP_S = 120
MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", "us"), b"\xa1\xb2\xc3\xd4": (">", "us"),
          b"\x4d\x3c\xb2\xa1": ("<", "ns"), b"\xa1\xb2\x3c\x4d": (">", "ns")}
DIV = {"us": 1e6, "ns": 1e9}


class MergeError(Exception):
    pass



def _ms(iso: str) -> float:
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000.0


def logs_plan(truth: Path, ids: set[str], recursive=False, exclude=()) -> list[Path]:
    """Truth journals <eid>.truth.jsonl of the plan executions (flat by default, recursive with exclusions)."""
    if not recursive:
        return [f for f in sorted(truth.glob("*.truth.jsonl")) if f.name[: -len(".truth.jsonl")] in ids]
    seen: dict[str, list[Path]] = {}
    for f in sorted(truth.rglob("*.truth.jsonl")):
        if any(part in exclude for part in f.relative_to(truth).parts[:-1]):
            continue
        eid = f.name[: -len(".truth.jsonl")]
        if eid in ids:
            seen.setdefault(eid, []).append(f)
    duplicates = {e: [str(x.parent.relative_to(truth)) for x in fs] for e, fs in seen.items() if len(fs) > 1}
    if duplicates:
        ex = list(duplicates.items())[:5]
        raise SystemExit(f"{truth} : {len(duplicates)} plan identifiers in several folders, e.g. {ex}")
    return [fs[0] for fs in seen.values()]


def repartition_logs(truth: Path, ids: set[str]) -> str:
    """"folder: number of plan journals" summary for an error message."""
    from collections import Counter
    c = Counter(str(f.parent.relative_to(truth)) for f in truth.rglob("*.truth.jsonl")
                if f.name[: -len(".truth.jsonl")] in ids)
    return ", ".join(f"{d} : {n}" for d, n in c.most_common(8)) or "aucun"


def spans_truth(truth: Path, ids: set[str], recursive=False, exclude=()) -> list[tuple[float, float]]:
    """[first t_start, last t_end] (ms) of each plan execution, sorted."""
    spans = []
    for f in logs_plan(truth, ids, recursive, exclude):
        d, fi = [], []
        with f.open(encoding="utf-8", errors="replace") as h:
            for line in h:
                if '"interval' not in line:
                    continue
                try:
                    r = english(json.loads(line))
                except ValueError:
                    continue
                if r.get("t_start") and r.get("t_end"):
                    d.append(_ms(r["t_start"])); fi.append(_ms(r["t_end"]))
        if d:
            spans.append((min(d), max(fi)))
    return sorted(spans)


@dataclass
class Batch:
    name: str
    t0_ms: float
    t1_ms: float
    spans: list = field(default_factory=list)
    truth: str = ""


def batch_since_config(name: str, c: dict, repo_root: Path, base: Path) -> Batch:
    """Batch described in analysis/v3/lots.json."""
    if "window" in c:
        f = english(json.loads((repo_root / c["window"]).read_text(encoding="utf-8")))
        return Batch(name, _ms(f["effective_start_utc"]) - MARGIN_S * 1e3,
                   _ms(f["actual_end_utc"]) + MARGIN_S * 1e3, [], "")
    truth = base / c["truth"]
    ids = set(ids_plan(repo_root / c["plan"]))
    spans = spans_truth(truth, ids, c.get("recursive", False), tuple(c.get("exclude", ())))
    if len(spans) != len(ids):
        raise SystemExit(f"{name} : {len(spans)}/{len(ids)} plan executions found in {truth}"
                         f"{' (recursive)' if c.get('recursive') else ' (flat)'} ; "
                         f"plan journals per folder: {repartition_logs(truth, ids)}")
    return Batch(name, spans[0][0] - MARGIN_S * 1e3, spans[-1][1] + MARGIN_S * 1e3, spans, str(truth))



def files_zone(paths: dict[str, Path], zone: str, t0_ms: float, t1_ms: float) -> list[str]:
    """Names of the zone pcap whose slice overlaps [t0, t1], in chronological order."""
    starts = [PCAP_NAME.match(n)["ts"] for n in paths if PCAP_NAME.match(n)["zone"] == zone]
    T = Slices(starts)
    a = datetime.fromtimestamp(t0_ms / 1e3, timezone.utc)
    b = datetime.fromtimestamp(t1_ms / 1e3, timezone.utc)
    return [T.name(i, zone, ".pcap") for i in T.overlap(a, b)]


def start_ms(name: str) -> float:
    m = PCAP_NAME.match(name)
    if m is None:
        raise ValueError(f"name without timestamp <zone>_YYYYMMDDTHHMMSSZ.pcap: {name}")
    return compact(m["ts"]).timestamp() * 1000.0


def segment(names: list[str], sizes: dict[str, int], limit: int,
              spans: list[tuple[float, float]] = ()) -> list[list[str]]:
    """Contiguous segments of size <= limit, cut at a file boundary, preferably outside an execution."""
    def outside_execution(t):
        i = bisect.bisect_right([s[0] for s in spans], t) - 1
        return i < 0 or t > spans[i][1]
    segs, cur, size = [], [], 0
    for n in names:
        s = sizes.get(n, 0)
        if cur and size + s > limit:
            k = len(cur)
            for j in range(len(cur), max(1, int(len(cur) * 0.75)) - 1, -1):
                if outside_execution(start_ms(cur[j] if j < len(cur) else n)):
                    k = j
                    break
            segs.append(cur[:k])
            cur = cur[k:]
            size = sum(sizes.get(x, 0) for x in cur)
        cur.append(n)
        size += s
    if cur:
        segs.append(cur)
    return segs



def _walk(data: bytes, endian: str, div: float):
    """(valid bytes, packets, first ts, last ts, out-of-order packets, truncated tail bytes) of an in-memory classic pcap."""
    off, n, first, last_t, disorder = 24, 0, None, None, 0
    rec = struct.Struct(endian + "IIII")
    size = len(data)
    while off + 16 <= size:
        s, frac, incl, _ = rec.unpack_from(data, off)
        if off + 16 + incl > size:
            break
        t = s + frac / div
        if first is None:
            first = t
        elif t < last_t:
            disorder += 1
        last_t = t if last_t is None else max(last_t, t)
        off += 16 + incl
        n += 1
    return off, n, first, last_t, disorder, size - off


def merge(sources: list[Path], output: Path, manifest: dict[str, tuple[int, str]],
              require_manifest: bool = True, on_source=None) -> dict:
    """Concatenates classic pcap of the same format in the given order, each checked against the manifest."""
    if not sources:
        raise MergeError("no source")
    ref, tally, prev_fin = None, [], None
    tmp = output.with_name(output.name + ".part")
    tot = dict(packets=0, bytes=0, disorder_internal=0, disorder_junction=0, queue_truncated=0,
               gaps=[], digests_ok=0, outside_manifest=0)
    with tmp.open("wb") as w:
        for src in sources:
            data = src.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            m = manifest.get(src.name)
            if m is None:
                tot["outside_manifest"] += 1
                if require_manifest:
                    raise MergeError(f"{src.name} missing from the manifest")
            elif m[1] != sha or m[0] != len(data):
                raise MergeError(f"{src.name}: digest or size differs from the manifest")
            else:
                tot["digests_ok"] += 1
            if len(data) < 24 or data[:4] not in MAGICS:
                raise MergeError(f"{src.name}: not a classic pcap")
            endian, prev = MAGICS[data[:4]]
            snap, link = struct.unpack_from(endian + "II", data, 16)
            fmt = (data[:4], snap, link)
            if ref is None:
                ref = fmt
                w.write(data[:24])
            elif fmt != ref:
                raise MergeError(f"{src.name}: different header ({fmt} != {ref})")
            end, n, first, last_t, of, queue = _walk(data, endian, DIV[prev])
            w.write(memoryview(data)[24:end])
            if on_source is not None:
                on_source(src, data, endian, DIV[prev], link, end)
            if first is not None and prev_fin is not None:
                if first < prev_fin:
                    tot["disorder_junction"] += 1
                elif first - prev_fin > GAP_S:
                    tot["gaps"].append([round(prev_fin, 3), round(first, 3)])
            prev_fin = last_t if last_t is not None else prev_fin
            tot["packets"] += n
            tot["bytes"] += end - 24
            tot["disorder_internal"] += of
            tot["queue_truncated"] += 1 if queue else 0
            tally.append(dict(file=src.name, size=len(data), packets=n,
                              premier=first, dernier=last_t, queue_truncated_bytes=queue))
    tmp.replace(output)
    res = dict(output=output.name, sources=tally, **tot)
    output.with_name(output.name[:-5] + ".merge.json").write_text(
        json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    return res



def nfstream(pcap: Path, output: Path, idle_s: int = IDLE_S, active_s: int = ACTIVE_S) -> int:
    """Bidirectional flows with statistics, written as a stream; capture_file column first."""
    from nfstream import NFStreamer
    brut = output.with_name(output.name + ".brut")
    n = NFStreamer(source=str(pcap), statistical_analysis=True, n_dissections=0, n_meters=1,
                   idle_timeout=idle_s, active_timeout=active_s).to_csv(path=str(brut))
    tmp = output.with_name(output.name + ".part")
    with brut.open(newline="", encoding="utf-8") as r, tmp.open("w", newline="", encoding="utf-8") as w:
        reader, writer = csv.reader(r), csv.writer(w, lineterminator="\n")
        header = next(reader, None)
        if header:
            writer.writerow(["capture_file"] + header)
            for row in reader:
                writer.writerow([pcap.name] + row)
    brut.unlink()
    tmp.replace(output)
    return n


def sha256_file(f: Path) -> str:
    h = hashlib.sha256()
    with f.open("rb") as x:
        for b in iter(lambda: x.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()



def coverage(instants: list[float], half_ms: float, t0: float, t1: float) -> float:
    """Fraction of [t0, t1] within demi_ms of a time instant."""
    tot, end = 0.0, t0
    for r in sorted(instants):
        a, b = max(r - half_ms, end), min(r + half_ms, t1)
        if b > a:
            tot += b - a
            end = b
    return tot / (t1 - t0) if t1 > t0 else 0.0


def near(instants_sorted: list[float], t: float, half_ms: float) -> bool:
    i = bisect.bisect_left(instants_sorted, t)
    return any(0 <= j < len(instants_sorted) and abs(instants_sorted[j] - t) <= half_ms
               for j in (i - 1, i))


def wilson(k: int, n: int, z: float = 2.576) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    e = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - e) / d, (c + e) / d


def measure_rotation(flow_rows, rotations: list[float], excluded: list[float] = (),
                    half_ms: float = 1000.0) -> dict:
    """Share of flows starting or ending within ±demi_ms of a rotation, against the chance rate."""
    R, X = sorted(rotations), sorted(excluded)
    n = k = n_excluded = 0
    t_min, t_max = math.inf, -math.inf
    for a, b in flow_rows:
        t_min, t_max = min(t_min, a), max(t_max, b)
        if X and (near(X, a, half_ms) or near(X, b, half_ms)):
            n_excluded += 1
            continue
        n += 1
        k += near(R, a, half_ms) or near(R, b, half_ms)
    c = coverage([r for r in R if t_min <= r <= t_max], half_ms, t_min, t_max) if n else 0.0
    p0 = 1 - (1 - c) ** 2
    low, high = wilson(k, n)
    return dict(flows=n, near_rotation=k, share=k / n if n else 0.0, ic99=[low, high], random=p0,
                rapport=(k / n) / p0 if n and p0 else None, excluded=n_excluded, compliant=low <= p0)


def _psi(R: list[float], t: float):
    """Signed gap (ms) of t to the nearest rotation on the local grid; None outside the grid."""
    i = bisect.bisect_right(R, t) - 1
    if i < 0 or i >= len(R) - 1:
        return None
    step = R[i + 1] - R[i]
    phi = t - R[i]
    return phi if phi < step / 2 else phi - step


def tests_rotation(flow_rows, rotations: list[float], excluded: list[float] = (), half_ms: float = 1000.0,
                   step_ms: int = 10, bound_ms: int = 120_000, guard_ms: int = 2000,
                   threshold: float = 0.01) -> dict:
    """Two rotation tests in one pass over the flows (binomial and grid shift)."""
    R, X = sorted(rotations), sorted(excluded)
    n_cells = 2 * bound_ms // step_ms + 1
    diff = [0] * (n_cells + 1)
    n = k = n_excluded = outside = 0
    t_min, t_max = math.inf, -math.inf

    def add(a, b):
        lo = max(0, math.ceil((a + bound_ms) / step_ms))
        hi = min(n_cells - 1, math.floor((b + bound_ms) / step_ms))
        if lo <= hi:
            diff[lo] += 1
            diff[hi + 1] -= 1

    for a, b in flow_rows:
        t_min, t_max = min(t_min, a), max(t_max, b)
        if X and (near(X, a, half_ms) or near(X, b, half_ms)):
            n_excluded += 1
            continue
        pa, pb = _psi(R, a), _psi(R, b)
        if pa is None or pb is None:
            outside += 1
            continue
        n += 1
        k += abs(pa) <= half_ms or abs(pb) <= half_ms
        i1, i2 = sorted([(pa - half_ms, pa + half_ms), (pb - half_ms, pb + half_ms)])
        if i2[0] <= i1[1]:
            add(i1[0], max(i1[1], i2[1]))
        else:
            add(*i1)
            add(*i2)
    cov, c = [], 0
    for d in diff[:-1]:
        c += d
        cov.append(c)
    k0 = bound_ms // step_ms
    obs = cov[k0]
    null = [v for j, v in enumerate(cov) if abs(j - k0) * step_ms > guard_ms]
    p = (sum(v >= obs for v in null) + 1) / (len(null) + 1)
    mean_iat = sum(null) / len(null) if null else 0.0
    cover = coverage([r for r in R if t_min <= r <= t_max], half_ms, t_min, t_max) if n else 0.0
    p0 = 1 - (1 - cover) ** 2
    low, high = wilson(k, n)
    return dict(flows=n, excluded=n_excluded, outside_grille=outside, near_rotation=k,
                binomial=dict(share=k / n if n else 0.0, ic99=[low, high], random=p0,
                              rapport=(k / n) / p0 if n and p0 else None, compliant=low <= p0),
                offset=dict(observe=obs, moyenne_fictive=mean_iat, rapport=obs / mean_iat if mean_iat else None,
                              p=p, grids=len(null), compliant=p >= threshold),
                compliant=p >= threshold)


def read_flows_csv(f: Path):
    with f.open(newline="", encoding="utf-8") as h:
        for r in csv.DictReader(h):
            try:
                yield float(r["bidirectional_first_seen_ms"]), float(r["bidirectional_last_seen_ms"])
            except (KeyError, ValueError):
                continue



def _load(o):
    root = HERE.parent
    cfg = english(json.loads(Path(o.batches).read_text(encoding="utf-8")))
    batches, errors = [], []
    for n in (o.batch or cfg):
        try:
            batches.append(batch_since_config(n, cfg[n], root, Path(o.base)))
        except SystemExit as e:
            errors.append(str(e))
    paths = lister(o.pcap, PCAP_NAME)
    man = read_manifest(o.manifest)
    return batches, paths, man, errors


def cmd_inventory(o):
    batches, paths, man, errors = _load(o)
    for e in errors:
        print(f"batch ERROR: {e}", file=sys.stderr)
    limit = int(o.limit_go * 1e9)
    plan = {}
    print(f"known pcaps: {len(paths)}; manifest: {len(man)} entries; segment limit {o.limit_go} Go")
    print("| batch | zone | start | end | pcap | GB | outside manifest | segments | largest segment GB |")
    print("|---|---|---|---|---:|---:|---:|---:|---:|")
    for L in batches:
        for z in ZONES:
            names = files_zone(paths, z, L.t0_ms, L.t1_ms)
            sizes = {n: man.get(n, (0, ""))[0] for n in names}
            segs = segment(names, sizes, limit, L.spans)
            go = sum(sizes.values()) / 1e9
            outside = sum(n not in man for n in names)
            largest_gb = max((sum(sizes[n] for n in s) for s in segs), default=0) / 1e9
            f = lambda t: datetime.fromtimestamp(t / 1e3, timezone.utc).strftime("%Y-%m-%d %H:%M")
            print(f"| {L.name} | {z} | {f(L.t0_ms)} | {f(L.t1_ms)} | {len(names)} | {go:.2f} | {outside} | "
                  f"{len(segs)} | {largest_gb:.2f} |")
            plan[f"{L.name}/{z}"] = dict(batch=L.name, zone=z, t0_ms=L.t0_ms, t1_ms=L.t1_ms,
                                        segments=[[str(paths[n]) for n in s] for s in segs],
                                        segments_bytes=[sum(sizes[n] for n in s) for s in segs],
                                        bytes=sum(sizes.values()), outside_manifest=outside)
    if o.output:
        Path(o.output).write_text(json.dumps(plan, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"\nMerge plan written: {o.output} ({len(plan)} units)")
    if errors:
        print(f"\n{len(errors)} batch(es) in error, missing from the plan:", *errors, sep="\n  ")
        return 1
    return 0


def cmd_merge(o):
    plan = english(json.loads(Path(o.plan).read_text(encoding="utf-8")))
    man = read_manifest(o.manifest)
    u = plan[o.unite]
    seg = [Path(p) for p in u["segments"][o.segment]]
    output = Path(o.output) / seg[0].name
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        r = merge(seg, output, man, require_manifest=not o.tolerate_outside_manifest)
    except MergeError as e:
        print(f"ERROR merge {o.unite} segment {o.segment} : {e}", file=sys.stderr)
        return 2
    print(f"{o.unite} seg {o.segment} : {len(seg)} pcap, {r['packets']} packets, "
          f"{r['bytes'] / 1e9:.2f} GB, hashes {r['digests_ok']}/{len(seg)}, "
          f"junction disorder {r['disorder_junction']}, internal {r['disorder_internal']}, "
          f"truncated tails {r['queue_truncated']}, gaps {len(r['gaps'])} -> {output}")
    return 0


def cmd_nfstream(o):
    n = nfstream(Path(o.pcap), Path(o.output), o.idle, o.active)
    output = Path(o.output)
    Path(f"{output}.sha256").write_text(f"{sha256_file(output)}  {output.name}\n")
    print(f"{Path(o.pcap).name} : {n} flows")
    return 0


def cmd_rotation(o):
    """Rotation test on the flows of ONE zone; rotations = start times of the source pcap."""
    files = [Path(f) for f in o.flow_rows if Path(f).is_file()]
    if not files:
        print(f"no flow file among: {o.flow_rows[:3]}", file=sys.stderr)
        return 2
    rot, excluded = [], []
    for f in files:
        fj = f.with_name(f.name.split(".", 1)[0] + ".merge.json")
        if fj.exists():
            j = english(json.loads(fj.read_text(encoding="utf-8")))
            starts = [start_ms(s["file"]) for s in j["sources"]]
            rot += starts[1:]
            first = [s["premier"] for s in j["sources"] if s["premier"] is not None]
            last_t = [s["dernier"] for s in j["sources"] if s["dernier"] is not None]
            if first:
                excluded += [min(first) * 1e3, max(last_t) * 1e3]
        else:
            rot.append(start_ms(f.name.split(".", 1)[0] + ".pcap"))
    flow_rows = (x for f in files for x in read_flows_csv(f))
    r = tests_rotation(flow_rows, rot, excluded)
    print(json.dumps(dict(files=len(files), rotations=len(rot), **r), ensure_ascii=False))
    return 0 if r["compliant"] else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--manifest", action="append", default=None)
    i = sub.add_parser("inventory", parents=[common])
    i.add_argument("--batches", default=str(HERE / "v3/batches.json"))
    i.add_argument("--batch", action="append", help="batch(es) to process (default: all)")
    i.add_argument("--base", default="/srv/iiot")
    i.add_argument("--pcap", action="append", default=None)
    i.add_argument("--limit-go", type=float, default=18.0)
    i.add_argument("--output", help="plan de fusion JSON")
    f = sub.add_parser("merge", parents=[common])
    f.add_argument("--plan", required=True)
    f.add_argument("--unite", required=True, help="<batch>/<zone>")
    f.add_argument("--segment", type=int, default=0)
    f.add_argument("--output", required=True, help="folder of the merged pcap")
    f.add_argument("--tolerate-outside-manifest", action="store_true")
    n = sub.add_parser("nfstream")
    n.add_argument("pcap"); n.add_argument("output")
    n.add_argument("--idle", type=int, default=IDLE_S); n.add_argument("--active", type=int, default=ACTIVE_S)
    r = sub.add_parser("rotation")
    r.add_argument("flow_rows", nargs="+")
    o = ap.parse_args()
    if getattr(o, "manifest", None) is None and o.cmd in ("inventory", "merge"):
        o.manifest = [f"{NAS}/manifest.csv"]
    if getattr(o, "pcap", None) is None and o.cmd == "inventory":
        o.pcap = ["/srv/iiot/captures/ready", f"{NAS}/captures"]
    sys.exit({"inventory": cmd_inventory, "merge": cmd_merge, "nfstream": cmd_nfstream,
              "rotation": cmd_rotation}[o.cmd](o) or 0)


if __name__ == "__main__":
    main()
