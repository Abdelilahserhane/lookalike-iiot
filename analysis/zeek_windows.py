#!/usr/bin/env python3
"""Per-window Modbus features from the Zeek journals (J4 and J4+ datasets).

Flow features depend on the connection model of each client; 10 s windows per pair describe the
Modbus content instead.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import gzip
import io
import json
import math
import re
import sys
import tarfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import label_flows as E

NAME = re.compile(r"^(?P<zone>[a-z]+)_(?P<ts>\d{8}T\d{6}Z)\.zeek\.tar\.gz$")
CODES = {"READ_COILS": 1, "READ_DISCRETE_INPUTS": 2, "READ_HOLDING_REGISTERS": 3,
         "READ_INPUT_REGISTERS": 4, "WRITE_SINGLE_COIL": 5, "WRITE_SINGLE_REGISTER": 6,
         "WRITE_MULTIPLE_COILS": 15, "WRITE_MULTIPLE_REGISTERS": 16}
FC_TRACKED = (1, 2, 3, 4, 5, 6, 15, 16)
FIELDS_VALUES = ("request_values", "values", "register_values", "coil_values")
MARGIN_FLUSH_MS = 5000
ADDRESSES_MAX = 4096

COL_ID = ["start_ms", "end_ms", "zone", "orig_h", "resp_h", "has_modbus", "spans_boundary"]
COL_LABEL = E.LABEL + ["involves_actor"]
COL_MB = (["mb_requests", "mb_rate_hz", "mb_iat_min_ms", "mb_iat_mean_ms", "mb_iat_std_ms",
           "mb_iat_max_ms"] + [f"mb_share_fc{c:02d}" for c in FC_TRACKED] +
          ["mb_share_other", "mb_writes", "mb_exceptions", "mb_unmatched",
           "mb_distinct_addresses", "mb_quantity_mean", "mb_quantity_max",
           "mb_written_value_min", "mb_written_value_max", "mb_written_value_n"])
COL_CX = ["cx_connections", "cx_s0", "cx_rej", "cx_rst", "cx_sf", "cx_distinct_ports"]
COLUMNS = COL_ID + COL_LABEL + COL_MB + COL_CX


def ts_name(name: str) -> tuple[str, float] | None:
    m = NAME.match(name)
    if not m:
        return None
    t = datetime.strptime(m["ts"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    return m["zone"], t.timestamp() * 1000.0


def code_function(func) -> int | None:
    if isinstance(func, (int, float)):
        return int(func)
    s = str(func or "").upper()
    if s.isdigit():
        return int(s)
    return CODES.get(s.replace("_EXCEPTION", ""))


def values(v) -> list[float]:
    if v is None:
        return []
    if isinstance(v, (int, float)):
        return [float(v)]
    if isinstance(v, str):
        v = [x for x in v.replace(";", ",").split(",") if x.strip()]
    out = []
    for x in v if isinstance(v, list) else []:
        try:
            out.append(float(x))
        except (TypeError, ValueError):
            continue
    return out


class Window:
    __slots__ = ("ts", "fc", "write", "exc", "non_app", "addr", "q_n", "q_s", "q_max",
                 "v_min", "v_max", "v_n", "cx", "states", "ports")

    def __init__(self) -> None:
        self.ts: list[float] = []
        self.fc: Counter = Counter()
        self.write = self.exc = self.non_app = self.q_n = self.v_n = self.cx = 0
        self.q_s = 0.0
        self.q_max = self.v_min = self.v_max = None
        self.addr: set = set()
        self.states: Counter = Counter()
        self.ports: set = set()


def rows_json(t: tarfile.TarFile, name_log: str):
    for m in t.getmembers():
        if Path(m.name).name != name_log:
            continue
        f = t.extractfile(m)
        if f is None:
            continue
        for line in io.TextIOWrapper(f, encoding="utf-8", errors="replace"):
            if line.startswith("{"):
                try:
                    yield english(json.loads(line))
                except ValueError:
                    continue


class Extractor:
    def __init__(self, w_ms: float, intervals: list[dict], start: float, end: float,
                 writer: csv.DictWriter) -> None:
        self.w, self.iv, self.idx = w_ms, intervals, E.Index(intervals)
        self.start, self.end, self.out = start, end, writer
        self.open_: dict[tuple, Window] = {}
        self.tally: Counter = Counter()

    def _f(self, zone: str, a: str, b: str, ts_ms: float) -> Window | None:
        if E.zone_ip(a) not in (zone, "autre"):
            self.tally["duplicates_transit"] += 1
            return None
        k = (zone, a, b, math.floor(ts_ms / self.w))
        f = self.open_.get(k)
        if f is None:
            f = self.open_[k] = Window()
        return f

    def archive(self, zone: str, tgz: Path) -> None:
        try:
            with tarfile.open(tgz) as t:
                for z in rows_json(t, "modbus_detailed.log"):
                    ts = float(z.get("ts", 0)) * 1000.0
                    f = self._f(zone, z.get("id.orig_h", ""), z.get("id.resp_h", ""), ts)
                    if f is None:
                        continue
                    f.ts.append(ts)
                    c = code_function(z.get("func"))
                    f.fc[c if c in FC_TRACKED else "autre"] += 1
                    if z.get("matched") is False:
                        f.non_app += 1
                    if z.get("address") is not None and len(f.addr) < ADDRESSES_MAX:
                        f.addr.add(z.get("address"))
                    q = z.get("quantity")
                    if isinstance(q, (int, float)):
                        f.q_n += 1
                        f.q_s += q
                        f.q_max = q if f.q_max is None else max(f.q_max, q)
                    if c in (5, 6, 15, 16) or "WRITE" in str(z.get("func", "")).upper():
                        f.write += 1
                        vs = []
                        for champ in FIELDS_VALUES:
                            vs = values(z.get(champ))
                            if vs:
                                break
                        if vs:
                            f.v_n += len(vs)
                            f.v_min = min(vs) if f.v_min is None else min(f.v_min, *vs)
                            f.v_max = max(vs) if f.v_max is None else max(f.v_max, *vs)
                for z in rows_json(t, "modbus.log"):
                    if not (z.get("exception") or "EXCEPTION" in str(z.get("func", "")).upper()):
                        continue
                    if z.get("pdu_type") not in (None, "RESP"):
                        continue
                    f = self._f(zone, z.get("id.orig_h", ""), z.get("id.resp_h", ""),
                                float(z.get("ts", 0)) * 1000.0)
                    if f is not None:
                        f.exc += 1
                for z in rows_json(t, "conn.log"):
                    if z.get("proto") not in (None, "tcp"):
                        continue
                    f = self._f(zone, z.get("id.orig_h", ""), z.get("id.resp_h", ""),
                                float(z.get("ts", 0)) * 1000.0)
                    if f is None:
                        continue
                    f.cx += 1
                    f.states[str(z.get("conn_state", ""))] += 1
                    f.ports.add(z.get("id.resp_p"))
            self.tally["archives_lues"] += 1
        except (tarfile.TarError, OSError, EOFError):
            self.tally["archives_illisibles"] += 1

    def clear(self, before_ms: float) -> None:
        """Writes and forgets the windows that end before avant_ms."""
        for k in [k for k in self.open_ if (k[3] + 1) * self.w <= before_ms]:
            self._write(k, self.open_.pop(k))

    def _write(self, k: tuple, f: Window) -> None:
        zone, a, b, n = k
        d, fn = n * self.w, (n + 1) * self.w
        if d < self.start or fn > self.end:
            self.tally["outside_period"] += 1
            return
        i0, i1 = self.idx.find(d), self.idx.find(fn - 1)
        r: dict = {"start_ms": int(d), "end_ms": int(fn), "zone": zone, "orig_h": a, "resp_h": b,
                   "has_modbus": int(bool(f.ts)), "spans_boundary": int(i0 != i1)}
        if i0 != i1:
            r.update({c: "" for c in COL_LABEL})
            r["class"] = ""
        else:
            iv = self.iv[i0] if i0 >= 0 else None
            r.update(E.labels_of(iv) if iv else E.EMPTY)
            r["involves_actor"] = self._involved(iv, a, b, f) if iv else ""
        n_req = len(f.ts)
        r["mb_requests"], r["mb_rate_hz"] = n_req, round(n_req / (self.w / 1000.0), 4)
        ts = sorted(f.ts)
        iat = [y - x for x, y in zip(ts, ts[1:])]
        if iat:
            mean_iat = sum(iat) / len(iat)
            r.update({"mb_iat_min_ms": round(min(iat), 3), "mb_iat_mean_ms": round(mean_iat, 3),
                      "mb_iat_std_ms": round(math.sqrt(sum((x - mean_iat) ** 2 for x in iat) / len(iat)), 3),
                      "mb_iat_max_ms": round(max(iat), 3)})
        else:
            r.update({c: "" for c in ("mb_iat_min_ms", "mb_iat_mean_ms", "mb_iat_std_ms", "mb_iat_max_ms")})
        for c in FC_TRACKED:
            r[f"mb_share_fc{c:02d}"] = round(f.fc[c] / n_req, 4) if n_req else 0
        r["mb_share_other"] = round(f.fc["autre"] / n_req, 4) if n_req else 0
        r.update({"mb_writes": f.write, "mb_exceptions": f.exc, "mb_unmatched": f.non_app,
                  "mb_distinct_addresses": len(f.addr),
                  "mb_quantity_mean": round(f.q_s / f.q_n, 3) if f.q_n else "",
                  "mb_quantity_max": f.q_max if f.q_max is not None else "",
                  "mb_written_value_min": f.v_min if f.v_min is not None else "",
                  "mb_written_value_max": f.v_max if f.v_max is not None else "",
                  "mb_written_value_n": f.v_n})
        rst = sum(v for s, v in f.states.items() if s.startswith("RST"))
        r.update({"cx_connections": f.cx, "cx_s0": f.states["S0"], "cx_rej": f.states["REJ"],
                  "cx_rst": rst, "cx_sf": f.states["SF"], "cx_distinct_ports": len(f.ports)})
        self.out.writerow(r)
        self.tally["windows"] += 1
        self.tally["spans_boundary" if i0 != i1 else f"cls_{r['class']}"] += 1
        if not f.ts:
            self.tally["without_modbus"] += 1

    @staticmethod
    def _involved(iv: dict, a: str, b: str, f: Window) -> str:
        if iv.get("class") not in E.CHANGES:
            return ""
        actor, ip = iv.get("_actor"), iv.get("_ip")
        if not actor or not ip:
            return ""
        if ip not in (a, b):
            return "0"
        if actor != "hmi":
            return "1"
        return "1" if f.write > 0 else "0"


def period_of_batch(batch: Path) -> tuple[float, float]:
    t0, t1 = math.inf, -math.inf
    with batch.open(newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            try:
                a, b = float(r["bidirectional_first_seen_ms"]), float(r["bidirectional_last_seen_ms"])
            except (KeyError, ValueError):
                continue
            t0, t1 = min(t0, a), max(t1, b)
    if t0 == math.inf:
        raise SystemExit(f"{batch}: no timestamp")
    return t0, t1


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--truth", type=Path, required=True, help="folder of *.truth.jsonl (recursive)")
    ap.add_argument("--zeek", type=Path, action="append", required=True,
                    help="folder of *.zeek.tar.gz archives (recursive, repeatable)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--period-of", type=Path, help="CSV batch: period = [min first_seen, max last_seen]")
    g.add_argument("--start", help="UTC ISO start (with --end)")
    ap.add_argument("--end", help="fin UTC ISO")
    ap.add_argument("--window-s", type=float, default=10.0)
    ap.add_argument("--zones", default="field,supervision,iiot")
    ap.add_argument("--output", type=Path, required=True, help=".csv ou .csv.gz")
    o = ap.parse_args()

    if o.period_of:
        start, end = period_of_batch(o.period_of)
    else:
        if not o.end:
            ap.error("--start requires --end")
        start, end = E.ms(o.start), E.ms(o.end)
    w_ms = o.window_s * 1000.0
    start, end = math.floor(start / w_ms) * w_ms, math.ceil(end / w_ms) * w_ms
    zones = set(o.zones.split(","))

    archives: dict[str, tuple[float, str, Path]] = {}
    for d in o.zeek:
        for p in d.rglob("*.zeek.tar.gz"):
            z = ts_name(p.name)
            if z and z[0] in zones and start - 600_000 <= z[1] <= end:
                archives.setdefault(p.name, (z[1], z[0], p))
    list_ = sorted(archives.values(), key=lambda x: (x[0], x[1]))
    intervals = E.load_intervals(o.truth)
    print(f"Period {datetime.fromtimestamp(start / 1000, timezone.utc):%Y-%m-%dT%H:%M:%SZ} -> "
          f"{datetime.fromtimestamp(end / 1000, timezone.utc):%Y-%m-%dT%H:%M:%SZ}, window "
          f"{o.window_s:g} s : {len(list_)} archives, {len(intervals)} intervals.", flush=True)
    if not list_:
        raise SystemExit("no Zeek archive in the period")

    o.output.parent.mkdir(parents=True, exist_ok=True)
    open_ = gzip.open if o.output.suffix == ".gz" else open
    with open_(o.output, "wt", newline="", encoding="utf-8") as fo:
        w = csv.DictWriter(fo, fieldnames=COLUMNS)
        w.writeheader()
        ex = Extractor(w_ms, intervals, start, end, w)
        for i, (t, zone, p) in enumerate(list_):
            ex.clear(t - MARGIN_FLUSH_MS)
            ex.archive(zone, p)
            if (i + 1) % 500 == 0:
                print(f"  {i + 1}/{len(list_)} archives, {ex.tally['windows']} windows", flush=True)
        ex.clear(math.inf)
    b = ex.tally
    print(f"{o.output.name} : {b['windows']} windows ({b['without_modbus']} without Modbus, "
          f"{b['spans_boundary']} straddling); archives read {b['archives_lues']}, unreadable "
          f"{b['archives_illisibles']}; transit duplicates discarded {b['duplicates_transit']}.")
    print("  " + ", ".join(f"{k[4:]}={v}" for k, v in sorted(b.items()) if k.startswith("cls_")))


if __name__ == "__main__":
    main()
