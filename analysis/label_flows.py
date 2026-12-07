#!/usr/bin/env python3
"""Flow labelling from the orchestrator ground truth.

Attaches each flow (NFStream CSV, one per closed pcap) to an execution phase by comparing the
packet timestamps of the flow with the truth intervals.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import bisect
import csv
import gzip
import io
import json
import os
import sys
import tarfile
from array import array
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

LABEL = ["class", "scenario", "execution_id", "phase", "baseline_id", "difficulty", "ticket_id"]
CANONICAL = {"normal", "legit_change", "attack", "disguised_attack"}
CHANGES = {"legit_change", "attack", "disguised_attack"}
EMPTY = {"class": "normal", "scenario": "", "execution_id": "", "phase": "",
        "baseline_id": "", "difficulty": "", "ticket_id": ""}
WINDOW_TRANSIT_MS = 3000
IP_ACTOR = {"ews": "172.30.20.22", "iiot": "172.30.30.26", "hmi": "172.30.20.21"}
MARGIN_ZEEK_MS = 1000
ACTORS_V3 = {"active": os.environ.get("IIOT_Actors_V3", "") not in ("", "0"), "cache": {}}
REPO = Path(__file__).resolve().parents[1]


def ips_compose(compose: Path | None = None) -> dict[str, str]:
    """service -> fixed IPv4 address (first declared network) from testbed/compose.yaml."""
    import yaml
    c = yaml.safe_load((compose or REPO / "testbed" / "compose.yaml").read_text(encoding="utf-8"))
    out = {}
    for name, svc in (c.get("services") or {}).items():
        for res in (svc or {}).get("networks") or {}:
            v = svc["networks"][res] if isinstance(svc["networks"], dict) else None
            if isinstance(v, dict) and v.get("ipv4_address"):
                out[name] = v["ipv4_address"]
                break
    return out


def ip_actor_v3(ev: dict) -> str | None:
    """Address of the `iiot` actor of a v3 execution, from the effective scenario action; None if not found."""
    dkey = (ev.get("scenario"), ev.get("variant") or "", ev.get("level") or "", ev.get("form") or "")
    cache = ACTORS_V3["cache"]
    if dkey in cache:
        return cache[dkey]
    import yaml
    sys.path.insert(0, str(REPO / "orchestrator"))
    import engine as O

    def load(name: str) -> dict:
        for d in (O.SCEN_V3, O.SCEN_DIR):
            f = d / f"{name}.yaml"
            if f.exists():
                return yaml.safe_load(f.read_text(encoding="utf-8"))
        raise KeyError(name)
    if "ips" not in ACTORS_V3:
        ACTORS_V3["ips"] = ips_compose()
    try:
        act = english_keys(O.resolve_action(load(dkey[0]), to_collection(dkey[2] or None), to_collection(dkey[1]), to_collection(dkey[3]), load_scen=to_collection(load)))
        ip = ACTORS_V3["ips"].get(act.get("since") or act.get("service") or "")
    except (KeyError, SystemExit):
        ip = None
    cache[dkey] = ip
    return ip


def ms(iso: str) -> float:
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000.0


def zone_of(file: str) -> str:
    return file.split("_", 1)[0] if "_" in file else "?"


def zone_ip(ip: str) -> str:
    if ip.startswith("172.30.10."): return "field"
    if ip.startswith("172.30.20."): return "supervision"
    if ip.startswith("172.30.30."): return "iiot"
    return "autre"


def load_intervals(truth_dir: Path, recursive: bool = True) -> list[dict]:
    """Reads all *.truth.jsonl files, subfolders included, and returns the intervals sorted by start."""
    inter = []
    files = truth_dir.rglob("*.truth.jsonl") if recursive else truth_dir.glob("*.truth.jsonl")
    for f in sorted(files):
        recs = []
        for line in f.read_text(encoding="utf-8").splitlines():
            try:
                recs.append(english(json.loads(line)))
            except ValueError:
                continue
        actor, ip_atk, start = None, None, None
        for rec in recs:
            if rec.get("type") == "event" and rec.get("event") == "execution_start":
                actor, start = rec.get("actor"), rec
            elif rec.get("type") == "event" and rec.get("event") == "atk_started":
                ip_atk = rec.get("ip")
        ip = ip_atk if actor == "atk" else IP_ACTOR.get(actor or "")
        if actor == "iiot" and ACTORS_V3["active"] and start is not None:
            ip = ip_actor_v3(start)
        for rec in recs:
            if rec.get("type") == "interval":
                rec["_d"], rec["_f"] = ms(rec["t_start"]), ms(rec["t_end"])
                rec["_actor"], rec["_ip"] = actor, ip
                rec["_file"] = str(f)
                inter.append(rec)
    inter.sort(key=lambda r: r["_d"])
    return inter


class Index:
    """Search for the interval containing t (first by start order), in O(log n)."""

    def __init__(self, intervals: list[dict]) -> None:
        self.iv = intervals
        self.starts = [r["_d"] for r in intervals]
        self.end_max, m = [], float("-inf")
        for r in intervals:
            m = max(m, r["_f"])
            self.end_max.append(m)

    def find(self, t: float) -> int:
        j = bisect.bisect_left(self.end_max, t)
        k = bisect.bisect_right(self.starts, t)
        for i in range(j, k):
            r = self.iv[i]
            if r["_d"] <= t <= r["_f"]:
                return i
        return -1


def label_for(t_ms: float, intervals: list[dict]) -> dict:
    """Interval whose [t_start, t_end] contains t_ms (the most specific one)."""
    i = Index(intervals).find(t_ms)
    return labels_of(intervals[i]) if i >= 0 else dict(EMPTY)


def labels_of(r: dict) -> dict:
    return {k: ("" if r.get(k) is None else r.get(k, "")) for k in LABEL}


def key_flows(r: dict) -> tuple:
    a = (r.get("src_ip", ""), r.get("src_port", ""))
    b = (r.get("dst_ip", ""), r.get("dst_port", ""))
    return (r.get("protocol", ""), tuple(sorted([a, b])))


def candidate_transit(src_ip: str, dst_ip: str) -> bool:
    """Only a flow between two zones (routed) can be captured on two bridges."""
    zs, zd = zone_ip(src_ip), zone_ip(dst_ip)
    return zs != zd or zs == "autre"


def _port(v) -> str:
    try:
        return str(int(float(v)))
    except (TypeError, ValueError):
        return str(v)


ZEEK_ELSEWHERE: dict[str, Path] = {}


WRITES_V3: dict = {"dossier": None, "clients": set(), "cache": {}}


def writes_v3(zone: str) -> dict[tuple, list[float]] | None:
    """{(a, b): [ts ms]} of the write requests (fc 5, 6, 15, 16) of HMI clients; None if the transaction file is missing."""
    cache = WRITES_V3["cache"]
    if zone in cache:
        return cache[zone]
    f = Path(WRITES_V3["dossier"]) / f"{zone}.transactions.csv.gz"
    if not f.exists():
        cache[zone] = None
        return None
    clients, idx = WRITES_V3["clients"], defaultdict(list)
    with gzip.open(f, "rt", newline="", encoding="utf-8") as h:
        reader = csv.reader(h)
        col = {c: i for i, c in enumerate(next(reader))}
        i_o, i_fc, i_ts = col["orig_h"], col["fc"], col["ts_req"]
        i_op, i_r, i_rp = col["orig_p"], col["resp_h"], col["resp_p"]
        for r in reader:
            if r[i_fc] not in ("5", "6", "15", "16") or not r[i_ts]:
                continue
            if clients and r[i_o] not in clients:
                continue
            a, b = (r[i_o], _port(r[i_op])), (r[i_r], _port(r[i_rp]))
            ts = float(r[i_ts]) * 1000.0
            idx[(a, b)].append(ts)
            idx[(b, a)].append(ts)
    cache[zone] = idx
    return idx


def writes_zeek(flows_csv: Path) -> dict[tuple, list[float]] | None:
    """Modbus writes of the Zeek journal of the same slice; None if the archive is missing or unreadable."""
    if WRITES_V3["dossier"] is not None:
        return writes_v3(zone_of(flows_csv.name))
    name = flows_csv.name.split(".", 1)[0]
    merge = flows_csv.with_name(name + ".merge.json")
    if merge.exists():
        return writes_zeek_merge(merge)
    tgz = flows_csv.with_name(name + ".zeek.tar.gz")
    return writes_zeek_tgz(tgz if tgz.exists() else ZEEK_ELSEWHERE.get(name))


class WritesPeriod(dict):
    """Index of the writes of a merged pcap; `gaps` = periods whose Zeek archive is missing."""
    gaps: list


def writes_zeek_merge(merge_json: Path) -> WritesPeriod:
    j = english(json.loads(merge_json.read_text(encoding="utf-8")))
    idx, srcs = WritesPeriod(), j.get("sources", [])
    idx.gaps = []
    for k, s in enumerate(srcs):
        name = s["file"].split(".", 1)[0]
        tgz = merge_json.with_name(name + ".zeek.tar.gz")
        part = writes_zeek_tgz(tgz if tgz.exists() else ZEEK_ELSEWHERE.get(name))
        if part is None:
            a = s.get("premier")
            b = srcs[k + 1].get("premier") if k + 1 < len(srcs) else s.get("dernier")
            if a is not None:
                idx.gaps.append((a * 1000.0 - MARGIN_ZEEK_MS, (b or a) * 1000.0 + MARGIN_ZEEK_MS))
            continue
        for dkey, ts in part.items():
            idx.setdefault(dkey, []).extend(ts)
    return idx


def writes_zeek_tgz(tgz: Path | None) -> dict[tuple, list[float]] | None:
    """Same as the Zeek writes reader, from the archive path."""
    if tgz is None or not tgz.exists():
        return None
    idx: dict[tuple, list[float]] = defaultdict(list)
    try:
        with tarfile.open(tgz) as t:
            for m in t.getmembers():
                if Path(m.name).name != "modbus.log":
                    continue
                for line in io.TextIOWrapper(t.extractfile(m), encoding="utf-8", errors="replace"):
                    if not line.startswith("{") or "WRITE" not in line.upper():
                        continue
                    try:
                        z = english(json.loads(line))
                    except ValueError:
                        continue
                    if "WRITE" not in str(z.get("func", "")).upper():
                        continue
                    if z.get("pdu_type") not in (None, "REQ"):
                        continue
                    a = (z.get("id.orig_h", ""), _port(z.get("id.orig_p")))
                    b = (z.get("id.resp_h", ""), _port(z.get("id.resp_p")))
                    ts = float(z.get("ts", 0)) * 1000.0
                    idx[(a, b)].append(ts)
                    idx[(b, a)].append(ts)
    except (tarfile.TarError, OSError, EOFError):
        return None
    return idx


class Actions:
    """ACTIVE phases of the changes, for the "action prevails" rule.
    
    The label of a flow is that of the interval containing its START; a persistent flow that carries the
    action of a change is relabelled with that change.
    """

    def __init__(self, intervals: list[dict]) -> None:
        self.iv = sorted((r for r in intervals if r.get("phase") == "active"
                          and r.get("class") in CHANGES and r.get("_ip")), key=lambda r: r["_d"])
        self.starts = [r["_d"] for r in self.iv]
        self.duration_max = max((r["_f"] - r["_d"] for r in self.iv), default=0.0)
        self.ips = {r["_ip"] for r in self.iv}

    def find(self, row: dict, writes) -> dict | None:
        """Active phase whose action is carried by this flow, or None."""
        s, d = row.get("src_ip", ""), row.get("dst_ip", "")
        if s not in self.ips and d not in self.ips:
            return None
        try:
            a = float(row["bidirectional_first_seen_ms"])
            b = float(row["bidirectional_last_seen_ms"])
        except (KeyError, ValueError):
            return None
        i = bisect.bisect_right(self.starts, b) - 1
        while i >= 0 and self.starts[i] >= a - self.duration_max:
            iv = self.iv[i]
            i -= 1
            if not (iv["_d"] <= b and iv["_f"] >= a) or iv["_ip"] not in (s, d):
                continue
            if iv["_actor"] == "hmi":
                idx = writes()
                if idx is None:
                    continue
                dkey = ((s, _port(row.get("src_port"))), (d, _port(row.get("dst_port"))))
                lo, hi = max(a, iv["_d"]) - MARGIN_ZEEK_MS, min(b, iv["_f"]) + MARGIN_ZEEK_MS
                if not any(lo <= t <= hi for t in idx.get(dkey, ())):
                    continue
            return iv
        return None


def apply_action(row: dict, iv: dict | None, actions: "Actions | None", writes) -> tuple[dict | None, bool]:
    """Final interval of the flow ("action prevails" rule) and relabelled flag."""
    if actions is None:
        return iv, False
    act = actions.find(row, writes)
    if act is None or act is iv:
        return iv, False
    if iv is not None and iv.get("class") in CHANGES and iv.get("execution_id") != act.get("execution_id"):
        return iv, False
    return act, True


def indexer_archives_zeek(dirs: list[Path]) -> dict[str, Path]:
    """{<zone>_<timestamp>: archive} to find the Zeek archive of a slice stored on the NAS."""
    idx: dict[str, Path] = {}
    for d in dirs:
        for p in d.rglob("*.zeek.tar.gz"):
            idx.setdefault(p.name[: -len(".zeek.tar.gz")], p)
    return idx


def _writes_in_cache(zeek_cache: dict, src: Path):
    if src not in zeek_cache:
        zeek_cache.clear()
        zeek_cache[src] = writes_zeek(src)
    return zeek_cache[src]


def involved(row: dict, iv: dict, zeek_cache: dict, src: Path) -> str:
    """involves_actor value for a flow attached to interval iv."""
    if iv.get("class") not in CHANGES:
        return ""
    actor, ip = iv.get("_actor"), iv.get("_ip")
    if not actor or not ip:
        return ""
    s, d = row.get("src_ip", ""), row.get("dst_ip", "")
    if actor != "hmi":
        return "1" if ip in (s, d) else "0"
    if ip not in (s, d):
        return "0"
    idx = _writes_in_cache(zeek_cache, src)
    if idx is None:
        return ""
    try:
        t0 = float(row.get("bidirectional_first_seen_ms", "")) - MARGIN_ZEEK_MS
        t1 = float(row.get("bidirectional_last_seen_ms", "")) + MARGIN_ZEEK_MS
    except ValueError:
        return ""
    if any(a < t1 and t0 < b for a, b in getattr(idx, "gaps", ())):
        return ""
    dkey = ((s, _port(row.get("src_port"))), (d, _port(row.get("dst_port"))))
    return "1" if any(t0 <= t <= t1 for t in idx.get(dkey, ())) else "0"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--truth", type=Path, required=True, help="dossier des *.truth.jsonl")
    ap.add_argument("--flow-rows", type=Path, required=True, help="dossier des *.flows.csv")
    ap.add_argument("--start-col", default="bidirectional_first_seen_ms")
    ap.add_argument("--zeek", type=Path, action="append", default=[],
                    help="other folder of *.zeek.tar.gz archives (recursive, repeatable; e.g. NAS)")
    ap.add_argument("--without-action-prime", action="store_true",
                    help="label by flow start only (behaviour before 2026-11-08)")
    ap.add_argument("--writes-v3", type=Path, default=None,
                    help="folder modbus-v3/<batch>: HMI writes taken from the v3 transactions (RA.2) instead of Zeek")
    ap.add_argument("--actors-v3", action="store_true",
                    help="RB.13: address of the iiot actor resolved per execution (v3 scenarios, compose)")
    o = ap.parse_args()
    if o.actors_v3:
        ACTORS_V3["active"] = True
    ZEEK_ELSEWHERE.update(indexer_archives_zeek(o.zeek))

    intervals = load_intervals(o.truth)
    if o.writes_v3 is not None:
        WRITES_V3["dossier"] = o.writes_v3
        WRITES_V3["clients"] = {iv["_ip"] for iv in intervals if iv.get("_actor") == "hmi" and iv.get("_ip")}
        print(f"HMI writes: v3 transactions of {o.writes_v3} (clients {sorted(WRITES_V3['clients'])}).")
    else:
        print("HMI writes: Zeek journals (modbus.log).")
    if not intervals:
        print("No field truth interval found.", file=sys.stderr)
    print(f"{len(intervals)} field truth intervals loaded.")
    index = Index(intervals)
    actions = None if o.without_action_prime else Actions(intervals)
    files = sorted(o.flow_rows.glob("*.flows.csv"))

    attached: list[array] = []
    cand: dict[tuple, list[tuple]] = defaultdict(list)
    for k, src in enumerate(files):
        a = array("i")
        with open(src, newline="", encoding="utf-8") as fh:
            for n, row in enumerate(csv.DictReader(fh)):
                try:
                    t_ms = float(row[o.start_col])
                except (KeyError, ValueError):
                    a.append(-2)
                    continue
                a.append(index.find(t_ms))
                if candidate_transit(row.get("src_ip", ""), row.get("dst_ip", "")):
                    zone = zone_of(row.get("capture_file", src.name))
                    cand[key_flows(row)].append((k, n, zone, t_ms, zone_ip(row.get("src_ip", ""))))
        attached.append(a)

    transit: set[tuple[int, int]] = set()
    for group in cand.values():
        if len({g[2] for g in group}) < 2:
            continue
        for g in group:
            twin = any(h is not g and h[2] != g[2] and abs(h[3] - g[3]) < WINDOW_TRANSIT_MS
                         for h in group)
            if twin and g[2] != g[4]:
                transit.add((g[0], g[1]))
    del cand

    sup = LABEL + ["zone", "transit", "involves_actor"]
    by_cls, imp = Counter(), Counter()
    n_all = n_transit = n_exploitable = n_action = 0
    zeek_cache: dict = {}
    for k, src in enumerate(files):
        out = src.with_name(src.name.replace(".flows.csv", ".labeled.csv"))
        with open(src, newline="", encoding="utf-8") as fh, \
                open(out, "w", newline="", encoding="utf-8") as fo:
            reader = csv.DictReader(fh)
            base_cols = reader.fieldnames or []
            cols = base_cols + [c for c in sup if c not in base_cols]
            w = csv.DictWriter(fo, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            for n, row in enumerate(reader):
                i = attached[k][n]
                if i == -2:
                    continue
                iv = intervals[i] if i >= 0 else None
                iv, relabeled = apply_action(row, iv, actions,
                                                  lambda: _writes_in_cache(zeek_cache, src))
                n_action += relabeled
                row["zone"] = zone_of(row.get("capture_file", src.name))
                row.update(labels_of(iv) if iv else EMPTY)
                row["transit"] = 1 if (k, n) in transit else 0
                row["involves_actor"] = ("1" if relabeled else
                                          involved(row, iv, zeek_cache, src) if iv else "")
                w.writerow(row)
                n_all += 1
                n_transit += row["transit"]
                by_cls[row["class"]] += 1
                if row["class"] in CANONICAL and row["transit"] == 0:
                    n_exploitable += 1
                if row["class"] in CHANGES and row["transit"] == 0:
                    imp[row["involves_actor"] or "inconnu"] += 1

    print(f"\n{n_all} flows labelled in {len(files)} file(s).")
    for cl, n in sorted(by_cls.items(), key=lambda x: -x[1]):
        mark = "  (excluded by default)" if cl == "restore" else ""
        print(f"  {cl:18s} {n:8d}{mark}")
    print(f"  {'(incl. transit)':18s} {n_transit:8d}  (excluded from training by default)")
    print(f"  {'relabelled action':18s} {n_action:8d}  (rule: the action prevails)")
    print(f"  {'exploitable':18s} {n_exploitable:8d}  (4 classes, without transit and restore)")
    if imp:
        print("  involves_actor (changes, without transit): "
              + ", ".join(f"{v}={n}" for v, n in sorted(imp.items())))


if __name__ == "__main__":
    main()
