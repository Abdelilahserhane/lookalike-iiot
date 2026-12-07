#!/usr/bin/env python3
"""Source check (read only, standard library only).

For the executions of a campaign: coverage of the process journals, pcap coverage per zone over each
execution, and pcap integrity against the NAS manifest.
"""
from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse, csv, gzip, hashlib, io, json, re, sys, tarfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

TS_NAME = re.compile(r"_(\d{8}T\d{6})Z")
HOUR_PT = re.compile(r"process_truth_(\d{8}T\d{2})\.jsonl")
ZEEK_NAME = re.compile(r"^(?P<zone>[a-z]+)_(?P<ts>\d{8}T\d{6})Z\.zeek\.tar\.gz$")
PCAP_NAME = re.compile(r"^(?P<zone>[a-z]+)_(?P<ts>\d{8}T\d{6})Z\.pcap$")
SLICE = timedelta(minutes=5)


def iso(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def compact(s):
    return datetime.strptime(s, "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)


def read_journal(f: Path):
    """Summary of a truth journal, or None if it has no interval."""
    eid = f.name[: -len(".truth.jsonl")]
    scen, t0, t1, phases = None, None, None, {}
    with f.open(encoding="utf-8", errors="replace") as h:
        for line in h:
            try:
                r = english(json.loads(line))
            except ValueError:
                continue
            if r.get("type") == "event" and r.get("event") == "execution_start":
                scen = r.get("scenario")
            if r.get("type") == "interval":
                a, b = iso(r["t_start"]), iso(r["t_end"])
                phases[r["phase"]] = (a, b)
                t0 = a if t0 is None or a < t0 else t0
                t1 = b if t1 is None or b > t1 else t1
    if not t0:
        return None
    ctx = f.with_name(eid + ".context.jsonl").exists()
    return dict(scenario=scen, t0=t0, t1=t1, phases=phases, context=ctx, journal=f)


def executions(orch: Path, periods=None):
    """execution_id -> summary; homonymous journals are resolved by the batch period."""
    cand = index_logs(orch)
    ex, non_resolved = {}, []
    for eid, fs in cand.items():
        f = fs[0] if len(fs) == 1 else journal_of_batch(fs, (periods or {}).get(eid))
        if f is None:
            non_resolved.append(eid)
            continue
        r = read_journal(f)
        if r:
            ex[eid] = r
    executions.homonyms_non_resolved = sorted(non_resolved)
    return ex


def ids_batches(ds: Path):
    ids = Counter()
    for f in sorted(list(ds.glob("*.csv")) + list(ds.glob("*.csv.gz"))):
        open_ = gzip.open if f.suffix == ".gz" else open
        with open_(f, "rt", encoding="utf-8", errors="replace", newline="") as h:
            r = csv.DictReader(h)
            if "execution_id" not in (r.fieldnames or []):
                print(f"  [batches] {f.name}: no execution_id column, ignored", file=sys.stderr)
                continue
            for row in r:
                if row["execution_id"]:
                    ids[row["execution_id"]] += 1
    return ids


def periods_batches(ds: Path) -> dict[str, tuple[float, float]]:
    """execution_id -> (first, last) flow start in seconds, from the batches."""
    per = {}
    for f in sorted(list(ds.glob("*.csv")) + list(ds.glob("*.csv.gz"))):
        open_ = gzip.open if f.suffix == ".gz" else open
        with open_(f, "rt", encoding="utf-8", errors="replace", newline="") as h:
            r = csv.DictReader(h)
            if "execution_id" not in (r.fieldnames or []) or \
               "bidirectional_first_seen_ms" not in (r.fieldnames or []):
                continue
            for row in r:
                e = row["execution_id"]
                if not e:
                    continue
                try:
                    t = float(row["bidirectional_first_seen_ms"]) / 1000
                except ValueError:
                    continue
                a, b = per.get(e, (t, t))
                per[e] = (min(a, t), max(b, t))
    return per


def index_logs(orch: Path) -> dict[str, list[Path]]:
    idx = defaultdict(list)
    for f in orch.rglob("*.truth.jsonl"):
        idx[f.name[: -len(".truth.jsonl")]].append(f)
    return idx


def _window_journal(f: Path):
    a = b = None
    with f.open(encoding="utf-8", errors="replace") as h:
        for line in h:
            if '"interval' not in line:
                continue
            try:
                r = english(json.loads(line))
            except ValueError:
                continue
            if r.get("phase") == "pre":
                a = iso(r["t_start"]).timestamp()
            elif r.get("phase") == "post":
                b = iso(r["t_end"]).timestamp()
    return (a, b) if a and b else None


def journal_of_batch(candidates: list[Path], period) -> Path | None:
    """Execution identifiers are reused across collections: picks the journal that best covers the flows of the execution."""
    if not candidates:
        return None
    if period is None:
        return candidates[0] if len(candidates) == 1 else None
    a, b = period
    best, covered = None, 0.0
    for f in candidates:
        w = _window_journal(f)
        if not w:
            continue
        r = min(b, w[1]) - max(a, w[0])
        r = r if r > 0 else (0.001 if w[0] <= a <= w[1] else 0.0)
        if r > covered:
            best, covered = f, r
    return best


def lister(roots, motif):
    seen = {}
    for d in roots:
        d = Path(d)
        if not d.exists():
            print(f"  [absent] {d}", file=sys.stderr)
            continue
        for p in d.rglob("*"):
            if motif.search(p.name):
                seen.setdefault(p.name, p)
    return seen


def slices(t0, t1):
    """Aligned 5 min slots (used only to split the process journals per hour)."""
    t = t0.replace(minute=t0.minute - t0.minute % 5, second=0, microsecond=0)
    while t < t1:
        yield t
        t += SLICE


class Slices:
    """Slices of a zone: rotation starts at the capture start time; a slice lasts until the next one (at most 6 min)."""

    def __init__(self, starts):
        self.d = sorted(compact(t) for t in starts)
        self.f = [self.d[i + 1] if i + 1 < len(self.d) and self.d[i + 1] - self.d[i] <= timedelta(minutes=6)
                  else self.d[i] + SLICE for i in range(len(self.d))]

    def overlap(self, t0, t1):
        from bisect import bisect_right
        i = max(bisect_right(self.d, t0) - 1, 0)
        out = []
        while i < len(self.d) and self.d[i] < t1:
            if self.f[i] > t0:
                out.append(i)
            i += 1
        return out

    def coverage(self, t0, t1):
        """(covered seconds, total seconds) of [t0, t1]."""
        cur, cov = t0, 0.0
        for i in self.overlap(t0, t1):
            a, b = max(self.d[i], cur), min(self.f[i], t1)
            if b > a:
                cov += (b - a).total_seconds(); cur = b
        return cov, (t1 - t0).total_seconds()

    def name(self, i, zone, suffix):
        return f"{zone}_{self.d[i].strftime('%Y%m%dT%H%M%S')}Z{suffix}"


def read_log(tar_path: Path, name: str):
    try:
        with tarfile.open(tar_path, "r:gz") as t:
            for m in t.getmembers():
                if Path(m.name).name == name:
                    data = t.extractfile(m).read().decode("utf-8", "replace")
                    for line in io.StringIO(data):
                        if line.startswith("{"):
                            yield english(json.loads(line))
    except (tarfile.TarError, OSError, ValueError) as e:
        print(f"  [unreadable archive] {tar_path.name} : {e}", file=sys.stderr)



SIGNATURES = {b"\xd4\xc3\xb2\xa1": "pcap", b"\xa1\xb2\xc3\xd4": "pcap",
              b"\x4d\x3c\xb2\xa1": "pcap-ns", b"\xa1\xb2\x3c\x4d": "pcap-ns",
              b"\x0a\x0d\x0d\x0a": "pcapng"}
SIGNATURES_OK = {"pcap", "pcap-ns", "pcapng"}


def ids_plan(plan: Path) -> list[str]:
    """Execution identifiers of a plan ("#" lines ignored), in plan order."""
    with plan.open(encoding="utf-8", newline="") as h:
        lines = [l for l in h if l.strip() and not l.startswith("#")]
    return [r["execution_id"] for r in map(english, csv.DictReader(lines)) if r.get("execution_id")]


def signature_pcap(f: Path) -> str:
    """Type from the first 24 bytes (global header); no packet is read."""
    try:
        with f.open("rb") as h:
            header = h.read(24)
    except OSError:
        return "illisible"
    if not header:
        return "empty"
    if len(header) < 24:
        return "tronque"
    return SIGNATURES.get(header[:4], "inconnue")


def read_manifest(files) -> dict[str, tuple[int, str]]:
    """name -> (size, sha256) from the NAS manifest.csv; the last line wins."""
    m = {}
    for f in files:
        f = Path(f)
        if not f.exists():
            print(f"  [missing manifest] {f}", file=sys.stderr)
            continue
        with f.open(encoding="utf-8", newline="") as h:
            for r in map(english, csv.DictReader(h)):
                try:
                    m[r["file"]] = (int(r["size_bytes"]), r["sha256"].strip().lower())
                except (KeyError, ValueError):
                    continue
    return m


def sha256_file(f: Path, block=4 << 20) -> str:
    h = hashlib.sha256()
    with f.open("rb") as x:
        for b in iter(lambda: x.read(block), b""):
            h.update(b)
    return h.hexdigest()


def state_pcap(f: Path, manifest, with_sha=False) -> dict:
    """Checks of a pcap: signature, size and (optionally) digest against the manifest."""
    size = f.stat().st_size
    sig = signature_pcap(f)
    ref = manifest.get(f.name)
    d = dict(file=f.name, size=size, signature=sig,
             manifest="absent" if ref is None else ("ok" if ref[0] == size else "size_differente"),
             sha256="")
    if with_sha and ref is not None:
        d["sha256"] = "ok" if sha256_file(f) == ref[1] else "different"
    d["compliant"] = (sig in SIGNATURES_OK and d["manifest"] == "ok"
                     and (not with_sha or d["sha256"] == "ok"))
    return d


def check_campaign(ids, ex, TP, paths_pcap, zones, manifest, with_sha=False):
    """For each plan identifier: pcap coverage per zone over [t0, t1] and compliance of each pcap."""
    seen, lines, missing = {}, [], {}
    for eid in ids:
        patterns = []
        e = ex.get(eid)
        row = dict(execution_id=eid, scenario=e["scenario"] if e else "",
                   t0=e["t0"].isoformat() if e else "", t1=e["t1"].isoformat() if e else "")
        if e is None:
            patterns.append("journal_absent")
        for z in zones:
            if e is None:
                row[f"pcap_{z}"] = ""
                continue
            cov, tot = TP[z].coverage(e["t0"], e["t1"])
            row[f"pcap_{z}"] = f"{cov / tot:.3f}" if tot else ""
            if not (tot > 0 and cov >= tot - 1):
                patterns.append(f"{z}:trou_{tot - cov:.0f}s")
            for i in TP[z].overlap(e["t0"], e["t1"]):
                name = TP[z].name(i, z, ".pcap")
                if name not in seen:
                    seen[name] = state_pcap(paths_pcap[name], manifest, with_sha)
                if not seen[name]["compliant"]:
                    v = seen[name]
                    patterns.append(f"{z}:{name}:{v['signature']}/{v['manifest']}"
                                  + (f"/{v['sha256']}" if with_sha else ""))
        row["patterns"] = ";".join(patterns)
        lines.append(row)
        if patterns:
            missing[eid] = patterns
    return lines, list(seen.values()), missing


def write_csv(fpath: Path, lines, default):
    with open(fpath, "w", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=list(lines[0]) if lines else default)
        w.writeheader(); w.writerows(lines)


def main_campaign(o, nas):
    out = Path(o.output); out.mkdir(parents=True, exist_ok=True)
    zones = o.zones.split(",")
    R = []
    say = lambda s="": (R.append(s), print(s))
    ids = ids_plan(Path(o.plan))
    ex = executions(Path(o.orch))
    say(f"Campaign {o.campaign} : {len(ids)} executions in the plan; {len(ex)} journals in {o.orch}")
    if executions.homonyms_non_resolved:
        say(f"  WARNING homonyms in {o.orch} : {executions.homonyms_non_resolved[:10]}")
    outside_plan = sorted(set(ex) - set(ids))
    say(f"  journals outside the plan: {len(outside_plan)} {outside_plan[:10]}")
    pc = defaultdict(set)
    paths = lister(o.pcap, PCAP_NAME)
    for n in paths:
        m = PCAP_NAME.match(n); pc[m["zone"]].add(m["ts"])
    TP = {z: Slices(pc[z]) for z in zones}
    manifest = read_manifest(o.manifest)
    say(f"  pcap found: " + ", ".join(f"{z} {len(pc[z])}" for z in zones)
        + f"; manifest entries: {len(manifest)}; digests recomputed: {'oui' if o.sha256 else 'non'}")
    lines, pcaps, missing = check_campaign(ids, ex, TP, paths, zones, manifest, o.sha256)
    write_csv(out / "coverage.csv", lines, ["execution_id"])
    write_csv(out / "pcap.csv", sorted(pcaps, key=lambda d: d["file"]), ["file"])
    say(f"\n== Result: {len(ids) - len(missing)}/{len(ids)} complete executions "
        f"(pcap {'+'.join(zones)} covered, valid signatures, matching the manifest)")
    say(f"   pcap checked: {len(pcaps)}; non-compliant: {sum(not d['compliant'] for d in pcaps)} ; "
        f"volume : {sum(d['size'] for d in pcaps) / 1e9:.2f} Go")
    by_scen = Counter(ex[e]["scenario"] if e in ex else "?" for e in missing)
    if missing:
        say("   incomplete per scenario: " + ", ".join(f"{k} {v}" for k, v in sorted(by_scen.items())))
        say("\n== Incomplete executions (reasons)")
        for eid, m in missing.items():
            say(f"  {eid} : {'; '.join(m[:6])}{' …' if len(m) > 6 else ''}")
    (out / "rapport.txt").write_text("\n".join(R) + "\n", encoding="utf-8")
    print(f"\nWritten: {out}/rapport.txt, couverture.csv, pcap.csv")
    return 0 if not missing else 1


def main():
    nas = "/mnt/nas/iiot-banc"
    ap = argparse.ArgumentParser()
    ap.add_argument("--orch", default="/srv/iiot/runs/orchestrator")
    ap.add_argument("--batches", default="/srv/iiot/captures/dataset-v2")
    ap.add_argument("--process-truth", action="append",
                    default=["/srv/iiot/runs/truth", f"{nas}/verite"])
    ap.add_argument("--zeek", action="append",
                    default=["/srv/iiot/captures/ready", f"{nas}/zeek"])
    ap.add_argument("--pcap", action="append",
                    default=["/srv/iiot/captures/ready", f"{nas}/captures"])
    ap.add_argument("--zones", default="field,supervision,iiot")
    ap.add_argument("--mqtt-max", type=int, default=3, help="MQTT executions read per scenario")
    ap.add_argument("--output", default=None,
                    help="default: runs/p7/controle-sources (v2) or controle-sources-<campaign>")
    ap.add_argument("--campaign", default="v2",
                    help="v2 (v2 batches) or name of a campaign described by --plan (e.g. P3.5)")
    ap.add_argument("--plan", default=None, help="campaign plan (default: plans/plan-<campaign>.csv)")
    ap.add_argument("--manifest", action="append", default=[f"{nas}/manifest.csv"])
    ap.add_argument("--sha256", action="store_true", help="recompute the hash of every pcap (slow on the NAS)")
    o = ap.parse_args()
    if o.campaign != "v2":
        root = Path(__file__).resolve().parents[1]
        o.plan = o.plan or str(root / f"plans/plan-{o.campaign}.csv")
        o.output = o.output or f"/srv/iiot/runs/p7/check-sources-{o.campaign}"
        if o.orch == ap.get_default("orch"):
            o.orch = f"{o.orch}/_{o.campaign.lower()}"
        sys.exit(main_campaign(o, nas))
    o.output = o.output or "/srv/iiot/runs/p7/check-sources"
    out = Path(o.output); out.mkdir(parents=True, exist_ok=True)
    zones = o.zones.split(",")
    R = []
    say = lambda s="": (R.append(s), print(s))

    batches = ids_batches(Path(o.batches))
    ex = executions(Path(o.orch), periods_batches(Path(o.batches)))
    say(f"Executions with a truth journal: {len(ex)}; identifiers in the v2 batches: {len(batches)}")
    say(f"Unresolved homonyms (no flow in the batches): {len(executions.homonyms_non_resolved)}")
    missing_truth = sorted(set(batches) - set(ex))
    say(f"Batch identifiers without a truth journal: {len(missing_truth)} {missing_truth[:10]}")
    E = {k: v for k, v in ex.items() if k in batches}

    hours = {HOUR_PT.search(n).group(1) for n in lister(o.process_truth, HOUR_PT)}
    zk, zk_path = defaultdict(set), lister(o.zeek, ZEEK_NAME)
    for n in zk_path:
        m = ZEEK_NAME.match(n); zk[m["zone"]].add(m["ts"])
    pc = defaultdict(set)
    for n in lister(o.pcap, PCAP_NAME):
        m = PCAP_NAME.match(n); pc[m["zone"]].add(m["ts"])
    TZ = {z: Slices(zk[z]) for z in zones}
    TP = {z: Slices(pc[z]) for z in zones}
    for z in zones:
        if TZ[z].d:
            say(f"  zeek {z} : {TZ[z].d[0]:%Y-%m-%d %H:%M} -> {TZ[z].d[-1]:%Y-%m-%d %H:%M}, "
                f"example slice start {TZ[z].d[0]:%H:%M:%S}")
    say(f"process_truth hours found: {len(hours)} ; archives Zeek : "
        + ", ".join(f"{z} {len(zk[z])}" for z in zones)
        + " ; pcap : " + ", ".join(f"{z} {len(pc[z])}" for z in zones))

    lines, tally = [], defaultdict(Counter)
    for eid, e in sorted(E.items()):
        hs, h = set(), e["t0"].replace(minute=0, second=0, microsecond=0)
        while h <= e["t1"]:
            hs.add(h.strftime("%Y%m%dT%H")); h += timedelta(hours=1)
        pt_ok = hs <= hours
        row = dict(execution_id=eid, scenario=e["scenario"], t0=e["t0"].isoformat(),
                   t1=e["t1"].isoformat(), context=e["context"], process_truth=pt_ok,
                   hours_missing=";".join(sorted(hs - hours)))
        for z in zones:
            cov, tot = TZ[z].coverage(e["t0"], e["t1"])
            row[f"zeek_{z}"] = f"{cov / tot:.3f}" if tot else ""
            tally[e["scenario"]][f"zeek_{z}_complete"] += tot > 0 and cov >= tot - 1
        tally[e["scenario"]]["n"] += 1
        tally[e["scenario"]]["process_truth"] += pt_ok
        tally[e["scenario"]]["context"] += e["context"]
        lines.append(row)
    write_csv(out / "coverage.csv", lines, ["execution_id"])

    say("\n== Coverage per scenario (complete executions / total)")
    say("scenario  n  context  process_truth  " + "  ".join(f"zeek_{z}" for z in zones))
    for s in sorted(tally, key=str):
        b = tally[s]
        say(f"{str(s):8} {b['n']:3}  {b['context']:6}  {b['process_truth']:12}  "
            + "  ".join(f"{b[f'zeek_{z}_complete']:10}" for z in zones))

    say("\n== MQTT (iiot zone): truncated content?")
    for s in ("B4", "B5", "D4", "D5"):
        chosen = [k for k, v in sorted(E.items()) if v["scenario"] == s][: o.mqtt_max]
        n = trunc = 0; lmax = 0; fields = set(); ident = Counter(); example = None
        for eid in chosen:
            e = E[eid]
            for i in TZ["iiot"].overlap(e["t0"], e["t1"]):
                name = TZ["iiot"].name(i, "iiot", ".zeek.tar.gz")
                if name not in zk_path:
                    continue
                for r in read_log(zk_path[name], "mqtt_publish.log"):
                    if not (e["t0"].timestamp() <= r.get("ts", 0) <= e["t1"].timestamp()):
                        continue
                    fields |= set(r); n += 1
                    pl, ln = r.get("payload", ""), r.get("payload_len")
                    if ln is not None and len(pl.encode()) < ln:
                        trunc += 1
                    lmax = max(lmax, ln or 0)
                    example = example or {k: r.get(k) for k in ("topic", "payload", "payload_len")}
                for r in read_log(zk_path[name], "mqtt_connect.log"):
                    if e["t0"].timestamp() <= r.get("ts", 0) <= e["t1"].timestamp():
                        ident[(r.get("client_id"), r.get("id.orig_h"), r.get("connect_status"))] += 1
        say(f"{s} : {len(chosen)} execution(s), {n} publications, {trunc} truncated, "
            f"payload_len max {lmax}")
        say(f"     fields: {sorted(fields)}")
        say(f"     example: {example}")
        say(f"     connections (client_id, ip, status): {dict(ident.most_common(8))}")

    say("\n== Pair 1: pcap covering the active phase (program POST)")
    for s in ("B1", "D1"):
        tot = ok = 0
        for eid, e in E.items():
            if e["scenario"] != s or "active" not in e["phases"]:
                continue
            a, b = e["phases"]["active"]; tot += 1
            ok += all((lambda c: c[1] > 0 and c[0] >= c[1] - 1)(TP[z].coverage(a, b))
                      for z in ("field", "supervision"))
        say(f"{s} : {ok}/{tot} executions with complete field + supervision pcap over the active phase")

    (out / "rapport.txt").write_text("\n".join(R) + "\n", encoding="utf-8")
    print(f"\nWritten: {out}/rapport.txt and {out}/coverage.csv")


if __name__ == "__main__":
    main()
