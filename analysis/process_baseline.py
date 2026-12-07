#!/usr/bin/env python3
"""Process baseline: physical envelopes and invariants learned on normal operation.

Question: does a detector that looks at the PHYSICS (not at the traffic) separate legitimate changes
(B) from disguised attacks (D) better than the network IDS? Windows of 10 s are built either from
the Modbus values seen on the field network or from the noisy truth journal.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import gzip
import json
import math
import random
import re
import sys
import time
import zlib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

WIN_MS = 10_000
BLOCK_MS = 3_600_000
K = 5
RATE = 0.01
PROCESS = "172.30.10.10"
MEASURES = ["level", "level2", "q_in", "q_out", "q_demand", "v_p1", "v_p2", "valve", "temp", "temp2",
           "heater", "t_in"]
COMMANDS = ["c_p1", "c_p2", "c_ch", "sp_p1", "sp_p2", "sp_valve", "sp_ch", "perm_p", "perm_ch", "drain",
             "trip"]
LABEL = ["class", "scenario", "execution_id", "phase"]
COLUMNS = (["start_ms", "n"] + [f"m_{v}" for v in MEASURES] + [f"p_{v}" for v in MEASURES]
            + [f"m_{v}" for v in COMMANDS] + LABEL)
NOISE = {"level": 2.0, "level2": 3.0, "temp": 0.05, "temp2": 0.05, "t_in": 0.05}
NOISE_REL = {"q_in": 0.01, "q_out": 0.01, "q_demand": 0.01}
OFFSET_LT102_MM = 4.0
IR = {0: ("level", 1), 1: ("q_in", .1), 2: ("q_out", .1), 3: ("v_p1", .1), 4: ("valve", .1),
      5: ("v_p2", .1), 6: ("temp", .1), 7: ("level2", 1), 8: ("temp2", .1), 9: ("q_demand", .1),
      10: ("heater", .1), 11: ("t_in", .1)}
CO = {0: "c_p1", 1: "c_p2", 2: "c_ch", 3: "perm_p", 4: "perm_ch", 5: "drain"}
DI = {9: "trip"}
HR = {0: "sp_p1", 1: "sp_valve", 2: "sp_p2", 3: "sp_ch"}
NAME_PROCESS_TRUTH = re.compile(r"process_truth_(\d{8}T\d{2})\.jsonl$")
NAME_PCAP = re.compile(r"_(\d{8}T\d{6})Z\.pcap$")


def ms_iso(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() * 1000.0


class Windows:
    """Accumulates n, Σt, Σv, Σtv, Σt² per variable and 10 s window: mean and least-squares slope without keeping samples."""

    def __init__(self):
        self.f: dict[int, dict[str, list[float]]] = defaultdict(dict)

    def add(self, t_ms: float, values: dict[str, float]) -> None:
        w = int(t_ms // WIN_MS)
        x = (t_ms - w * WIN_MS) / 1000.0
        d = self.f[w]
        for k, v in values.items():
            if v is None:
                continue
            a = d.get(k)
            if a is None:
                d[k] = [1, x, v, x * v, x * x]
            else:
                a[0] += 1; a[1] += x; a[2] += v; a[3] += x * v; a[4] += x * x

    @staticmethod
    def mean_of(a):
        return a[2] / a[0]

    @staticmethod
    def slope(a):
        n, st, sv, stv, stt = a
        den = n * stt - st * st
        return (n * stv - st * sv) / den if n >= 3 and den > 1e-12 else None

    def lines(self, labeler, w0: int, w1: int, keep=lambda w: True):
        """All windows of [w0, w1[ (empty ones included: n = 0, empty values)."""
        for w in range(w0, w1):
            if not keep(w):
                continue
            d = self.f.get(w, {})
            r = {"start_ms": w * WIN_MS, "n": int(d["level"][0]) if "level" in d else 0}
            for v in MEASURES:
                a = d.get(v)
                r[f"m_{v}"] = _fmt(self.mean_of(a)) if a else ""
                r[f"p_{v}"] = _fmt(self.slope(a)) if a else ""
            for v in COMMANDS:
                a = d.get(v)
                r[f"m_{v}"] = _fmt(self.mean_of(a)) if a else ""
            r.update(labeler(w * WIN_MS + WIN_MS / 2))
            yield r


def _fmt(x):
    return "" if x is None else f"{x:.6g}"


def process_truth_index(dirs) -> dict[str, Path]:
    out = {}
    for d in dirs:
        d = Path(d)
        if d.is_dir():
            for p in sorted(d.rglob("process_truth_*.jsonl")):
                m = NAME_PROCESS_TRUTH.search(p.name)
                if m:
                    out.setdefault(m.group(1), p)
    return out


def sample(rec: dict, rng: random.Random) -> dict[str, float]:
    """One truth journal line -> what a PLC reads: sensor noise, register rounding; commands as they are."""
    g = rng.gauss
    lvl = rec["level_m"] * 1000.0
    v = {"level": round(lvl + g(0, NOISE["level"])),
         "level2": round(lvl + OFFSET_LT102_MM + g(0, NOISE["level2"])),
         "q_in": round(rec["q_in_lmin"] * (1 + g(0, NOISE_REL["q_in"])), 1),
         "q_out": round(rec["q_out_lmin"] * (1 + g(0, NOISE_REL["q_out"])), 1),
         "q_demand": round(rec["q_request_lmin"] * (1 + g(0, NOISE_REL["q_demand"])), 1),
         "v_p1": round(rec["pump_speed"] * 100, 1), "v_p2": round(rec["pump2_speed"] * 100, 1),
         "valve": round(rec["valve_pos"] * 100, 1),
         "temp": round(rec["temp_c"] + g(0, NOISE["temp"]), 1),
         "temp2": round(rec["temp_c"] + g(0, NOISE["temp2"]), 1),
         "heater": round(rec["heater_kw"], 1), "t_in": round(rec["t_in_c"] + g(0, NOISE["t_in"]), 1)}
    c = rec.get("cmd", {})
    v.update(c_p1=float(c.get("pump_run", 0)), c_p2=float(c.get("pump2_run", 0)),
             c_ch=float(c.get("heater_run", 0)), sp_p1=100 * c.get("pump_speed_sp", 0),
             sp_p2=100 * c.get("pump2_speed_sp", 0), sp_valve=100 * c.get("valve_sp", 0),
             sp_ch=100 * c.get("heater_sp", 0), perm_p=float(c.get("sis_pumps_permit", 1)),
             perm_ch=float(c.get("sis_heater_permit", 1)), drain=float(c.get("sis_drain_open", 0)),
             trip=float(rec.get("sis", {}).get("trip", False)))
    return v


def read_process_truth(index: dict[str, Path], t0: float, t1: float, step: int, seed: int, win: Windows,
                tally: Counter) -> None:
    """Lines of [t0, t1[ (ms), one out of `step` (10 Hz / 5 = 2 Hz, HMI rate); noise from a fixed-seed generator."""
    rng = random.Random(seed)
    h = int(t0 // BLOCK_MS) * BLOCK_MS
    while h < t1:
        dkey = datetime.fromtimestamp(h / 1000, tz=timezone.utc).strftime("%Y%m%dT%H")
        p = index.get(dkey)
        if p is None:
            tally["hours_absentes"] += 1
            tally.setdefault("list_hours_absentes", []).append(dkey)
        else:
            with p.open(encoding="utf-8") as f:
                for i, line in enumerate(f):
                    if i % step:
                        continue
                    try:
                        rec = english(json.loads(line))
                        t = ms_iso(rec["ts"])
                    except (ValueError, KeyError):
                        tally["rows_illisibles"] += 1
                        continue
                    if t0 <= t < t1:
                        win.add(t, sample(rec, rng))
                        tally["echantillons"] += 1
            tally["hours_lues"] += 1
        h += BLOCK_MS


def read_network(transactions, t0: float, t1: float, win: Windows, tally: Counter) -> None:
    """Modbus transactions (read values column) from the field network to the process: reads and writes of commands and measurements."""
    csv.field_size_limit(1 << 24)
    for f in transactions:
        with gzip.open(f, "rt", newline="", encoding="utf-8") as h:
            for r in csv.DictReader(h):
                if r["resp_h"] != PROCESS or r["status"] != "apparie" or r["exception"] != "":
                    continue
                fc, a = int(r["fc"]), int(r["address"] or 0)
                read = fc in (1, 2, 3, 4)
                t = float(r["ts_rep"] if read else r["ts_req"]) * 1000.0
                if not t0 <= t < t1:
                    continue
                vals = [int(x) for x in (r.get("values_lues", "") if read else r["values"]).split(";") if x != ""]
                if read and "values_lues" not in r:
                    raise SystemExit(f"{f}: no values_lues column (modbus_parser with read values)")
                d = {}
                for i, x in enumerate(vals):
                    j = a + i
                    if fc == 4 and j in IR:
                        d[IR[j][0]] = x * IR[j][1]
                    elif fc == 2 and j in DI:
                        d[DI[j]] = float(x)
                    elif fc in (1, 5, 15) and j in CO:
                        d[CO[j]] = float(x)
                    elif fc in (3, 6, 16) and j in HR:
                        d[HR[j]] = x * 0.1
                if d:
                    win.add(t, d)
                    tally[f"fc{fc}"] += 1


def labeler(intervals):
    import label_flows as E
    idx = E.Index(intervals)

    def f(t_ms):
        i = idx.find(t_ms)
        if i < 0:
            return {"class": "normal", "scenario": "", "execution_id": "", "phase": ""}
        r = intervals[i]
        return {k: ("" if r.get(k) is None else r.get(k, "")) for k in LABEL}
    return f


def period_unit(unite: str, repo: Path, base: Path):
    """(t0, t1, exclusions, intervals) of a unit of analysis/v3/lots.json."""
    import label_flows as E
    batches = english(json.loads((repo / "analysis" / "v3" / "batches.json").read_text(encoding="utf-8")))
    u = batches[unite]
    if "truth" in u:
        d = base / u["truth"]
        iv = E.load_intervals(d, recursive=False)
        if not iv:
            raise SystemExit(f"{unite}: no interval in {d}")
        return min(r["_d"] for r in iv), max(r["_f"] for r in iv), [], iv
    per = english(json.loads((repo / u["window"]).read_text(encoding="utf-8")))
    excl = [(ms_iso(e["start_utc"]), ms_iso(e["end_utc"])) for e in per.get("exclusions", [])]
    return ms_iso(per["effective_start_utc"]), ms_iso(per["actual_end_utc"]), excl, []


def write(lines, output: Path) -> int:
    output.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    tmp = output.with_name(output.name + ".part")
    with gzip.open(tmp, "wt", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=COLUMNS, lineterminator="\n")
        w.writeheader()
        for r in lines:
            w.writerow(r)
            n += 1
    tmp.replace(output)
    return n


def extract(o) -> dict:
    t_dep = time.time()
    t0, t1, excl, iv = period_unit(o.unite, o.repo, o.base)
    if o.start:
        t0, t1 = ms_iso(o.start), ms_iso(o.end)
    win, tally = Windows(), Counter()
    if o.source == "verite":
        read_process_truth(process_truth_index(o.process_truth), t0, t1, o.step, o.seed ^ zlib.crc32(o.unite.encode()), win, tally)
    else:
        read_network(o.transactions, t0, t1, win, tally)
    w0, w1 = int(math.ceil(t0 / WIN_MS)), int(t1 // WIN_MS)
    outside = lambda w: not any(a < (w + 1) * WIN_MS and w * WIN_MS < b for a, b in excl)
    n = write(win.lines(labeler(iv), w0, w1, outside), o.output)
    expected = WIN_MS / 1000 * o.hz / o.step if o.source == "verite" else None
    full = sum(1 for w in range(w0, w1) if outside(w) and "level" in win.f.get(w, {})
                  and (expected is None or win.f[w]["level"][0] >= 0.8 * expected))
    b = dict(unite=o.unite, source=o.source, windows=n, windows_full=full,
             coverage=round(full / n, 6) if n else 0.0, start_ms=t0, end_ms=t1, pas=o.step,
             seed=o.seed, duration_s=round(time.time() - t_dep, 1),
             **{k: v for k, v in tally.items()})
    o.output.with_name(o.output.name.replace(".csv.gz", ".summary.json")).write_text(
        json.dumps(b, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in b.items() if k != "list_hours_absentes"}, ensure_ascii=False))
    return b


def field(o) -> None:
    """For each comparison execution: field pcap, transactions with read values, then network windows."""
    import modbus_parser as M
    from pcap_coverage import read_manifest
    comp = english(json.loads((o.repo / "analysis" / "v3" / "comparison-zeek.json").read_text(encoding="utf-8")))
    plan = english(json.loads(Path(o.plan).read_text(encoding="utf-8")))
    man = read_manifest(o.manifest)
    idx = process_truth_index(o.process_truth)
    for e in comp["executions"]:
        eid, batch = e["execution_id"], e["batch"]
        _, _, _, iv = period_unit(batch, o.repo, o.base)
        mine = [r for r in iv if r.get("execution_id") == eid]
        if not mine:
            raise SystemExit(f"{eid}: missing from the journal of {batch}")
        t0, t1 = min(r["_d"] for r in mine), max(r["_f"] for r in mine)
        seg = plan[f"{batch}/field"]["segments"]
        pc = []
        for p in (p for s in seg for p in s):
            m = NAME_PCAP.search(Path(p).name)
            if m:
                tp = datetime.strptime(m.group(1), "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc).timestamp() * 1000
                if t0 - 300_000 <= tp <= t1:
                    pc.append(p)
        d = o.output / eid
        if not (d / "field.transactions.csv.gz").exists():
            M.analyse(pc, "field", d, man, read_vals=True)
        for src in ("network", "verite"):
            win, tally = Windows(), Counter()
            if src == "network":
                read_network([d / "field.transactions.csv.gz"], t0, t1, win, tally)
            else:
                read_process_truth(idx, t0, t1, o.step, o.seed ^ zlib.crc32(eid.encode()), win, tally)
            n = write(win.lines(labeler(iv), int(math.ceil(t0 / WIN_MS)), int(t1 // WIN_MS)),
                       d / f"windows-{src}.csv.gz")
            print(f"{eid} {batch} {src:6} : {len(pc)} pcap, {n} windows, {dict(tally) if src == 'network' else tally['echantillons']}",
                  flush=True)
    (o.output / "executions.json").write_text(json.dumps(comp["executions"], indent=1), encoding="utf-8")


def load(f: Path):
    import pandas as pd
    df = pd.read_csv(f, dtype={k: str for k in LABEL}, keep_default_na=False, na_values=[""])
    for k in LABEL:
        df[k] = df[k].fillna("")
    df["block"] = (df["start_ms"] // BLOCK_MS).astype("int64")
    return df


def variables(df):
    """Derived quantities in SI units for the invariants. No clock variable."""
    import numpy as np
    x = {}
    h = df["m_level"].to_numpy(float) / 1000.0
    x["h"] = h
    x["h2"] = df["m_level2"].to_numpy(float) / 1000.0
    x["T2"] = df["m_temp2"].to_numpy(float)
    x["dh"] = df["p_level"].to_numpy(float) / 1000.0
    for q in ("q_in", "q_out", "q_demand"):
        x[q] = df[f"m_{q}"].to_numpy(float) / 60_000.0
    x["sqrt_h"] = np.sqrt(np.clip(h, 0, None))
    x["T"], x["dT"], x["Tin"] = (df["m_temp"].to_numpy(float), df["p_temp"].to_numpy(float),
                                 df["m_t_in"].to_numpy(float))
    x["P"] = df["m_heater"].to_numpy(float)
    with np.errstate(invalid="ignore", divide="ignore"):
        inv_h = 1.0 / np.clip(h, 0.05, None)
    x["P_h"], x["melange_h"], x["inv_h"] = x["P"] * inv_h, x["q_in"] * (x["Tin"] - x["T"]) * inv_h, inv_h
    x["T_h"] = x["T"] * inv_h
    x["valve_sqrt_h"] = df["m_valve"].to_numpy(float) * x["sqrt_h"]
    for v in ("v_p1", "v_p2", "valve"):
        x[v] = df[f"m_{v}"].to_numpy(float)
    for c in COMMANDS:
        x[c] = df[f"m_{c}"].to_numpy(float)
    return x


INVARIANTS = [
    ("masse", "dh", ["q_in", "q_out", "q_demand"], True),
    ("valve", "q_out", ["valve_sqrt_h"], False),
    ("pompes", "q_in", ["v_p1", "v_p2"], True),
    ("thermique", "dT", ["P_h", "melange_h", "inv_h", "T_h"], True),
]
ENVELOPES = [f"m_{v}" for v in MEASURES] + [f"p_{v}" for v in MEASURES]
RESOLUTION = {"level": 5.0, "level2": 5.0, "q_in": 1.0, "q_out": 1.0, "q_demand": 1.0, "v_p1": 1.0, "v_p2": 1.0,
              "valve": 1.0, "temp": 0.2, "temp2": 0.2, "heater": 0.5, "t_in": 0.2}
FLOOR_RESIDUAL = {"masse": 5e-5, "valve": 1e-5, "pompes": 1e-5, "thermique": 2e-3, "cmd_p1": 1.0, "cmd_p2": 1.0,
                   "cmd_valve": 1.0, "cmd_heater": 0.5, "level_redundancy": 1.0, "temp_redundancy": 0.05}


def floor_envelope(c: str) -> float:
    v = c[2:]
    return RESOLUTION[v] if c.startswith("m_") else RESOLUTION[v] / 10.0


def _expected_commands(x):
    """Expected effect of the commands in steady state; judged only when the commands are stable."""
    import numpy as np

    def stable(*v):
        ok = np.ones(len(x["h"]), bool)
        for c in v:
            ok &= np.isin(x[c], (0.0, 1.0))
        return ok
    nan = np.nan
    return {"cmd_p1": np.where(stable("c_p1", "perm_p"), x["v_p1"] - x["c_p1"] * x["sp_p1"] * x["perm_p"], nan),
            "cmd_p2": np.where(stable("c_p2", "perm_p"), x["v_p2"] - x["c_p2"] * x["sp_p2"] * x["perm_p"], nan),
            "cmd_valve": np.where(stable("drain"), x["valve"] - np.where(x["drain"] >= 0.5, 100.0, x["sp_valve"]), nan),
            "cmd_heater": np.where(stable("c_ch", "perm_ch"), x["P"] - 0.5 * x["c_ch"] * x["sp_ch"] * x["perm_ch"], nan)}


NON_OBSERVABLES = {"heater", "t_in", "sp_ch", "sp_p2"}
COMPONENTS_NON_OBSERVABLES = {"thermique", "cmd_heater", "cmd_p2", "env_m_heater", "env_p_heater",
                               "env_m_t_in", "env_p_t_in"}


class Process:
    """Envelopes and invariants learned on normal operation; score = largest standardized deviation.
    
    observables=True (main variant): only what the field network shows; False: every quantity of the
    truth journal (upper bound).
    """

    def __init__(self, observables: bool = True):
        self.observables = observables

    def guard(self, name: str) -> bool:
        return not (self.observables and name in COMPONENTS_NON_OBSERVABLES)

    def fit(self, df):
        import numpy as np
        x = variables(df)
        self.coef, self.scale = {}, {}
        R = self._residuals(x, learn=True)
        for k, r in R.items():
            r = r[np.isfinite(r)]
            med = float(np.median(r)) if len(r) else 0.0
            mad = float(np.median(np.abs(r - med))) * 1.4826 if len(r) else 0.0
            sd = float(np.std(r)) if len(r) else 0.0
            self.scale[k] = (med, max(mad, 0.2 * sd, FLOOR_RESIDUAL.get(k, 1e-12)))
        mode = self._mode(x)
        self.env = {}
        for c in ENVELOPES:
            if not self.guard(f"env_{c}"):
                continue
            v = df[c].to_numpy(float)
            for m in (0, 1, 2, 3, -1):
                s = v[np.isfinite(v) & ((mode == m) if m >= 0 else True)]
                if len(s) >= 200:
                    lo, q01, q99, hi = np.quantile(s, [0.001, 0.01, 0.99, 0.999])
                    f = floor_envelope(c)
                    self.env[(c, m)] = (float(lo), float(hi), max(float(q01 - lo), f), max(float(hi - q99), f))
        return self

    @staticmethod
    def _mode(x):
        import numpy as np
        p = (np.nan_to_num(x["c_p1"]) >= 0.5) | (np.nan_to_num(x["c_p2"]) >= 0.5)
        c = np.nan_to_num(x["c_ch"]) >= 0.5
        return p.astype(int) * 2 + c.astype(int)

    def _residuals(self, x, learn=False):
        import numpy as np
        R = {}
        for name, target, reg, cst in INVARIANTS:
            if not self.guard(name):
                continue
            A = np.column_stack([x[r] for r in reg] + ([np.ones(len(x[target]))] if cst else []))
            y = x[target]
            ok = np.isfinite(A).all(1) & np.isfinite(y)
            if learn:
                self.coef[name] = np.linalg.lstsq(A[ok], y[ok], rcond=None)[0] if ok.sum() > A.shape[1] else np.zeros(A.shape[1])
            r = np.full(len(y), np.nan)
            r[ok] = y[ok] - A[ok] @ self.coef[name]
            R[name] = r
        R.update({k: v for k, v in _expected_commands(x).items() if self.guard(k)})
        R["level_redundancy"] = (x["h"] - x["h2"]) * 1000.0
        R["temp_redundancy"] = x["T"] - x["T2"]
        return R

    def residuals(self, df):
        return self._residuals(variables(df))

    def components(self, df):
        """Standardized deviations (rows x components) and their names; an empty window gets an infinite coverage deviation."""
        import numpy as np
        x = variables(df)
        R = self._residuals(x)
        names, cols = [], []
        for k, r in R.items():
            if k not in self.scale:
                continue
            med, s = self.scale[k]
            names.append(k)
            cols.append(np.abs(r - med) / s)
        mode = self._mode(x)
        for c in ENVELOPES:
            if not self.guard(f"env_{c}"):
                continue
            v = df[c].to_numpy(float)
            z = np.zeros(len(v))
            for m in (0, 1, 2, 3):
                e = self.env.get((c, m)) or self.env.get((c, -1))
                if e is None:
                    continue
                lo, hi, s_low, s_high = e
                j = mode == m
                z[j] = np.maximum(np.maximum(0, v[j] - hi) / s_high, np.maximum(0, lo - v[j]) / s_low)
            names.append(f"env_{c}")
            cols.append(z)
        Z = np.nan_to_num(np.column_stack(cols), nan=0.0, posinf=1e12)
        empty = df["n"].to_numpy() == 0
        names.append("coverage")
        Z = np.column_stack([Z, np.where(empty, 1e12, 0.0)])
        return Z, names

    def score(self, df):
        import numpy as np
        Z, names = self.components(df)
        j = Z.argmax(1)
        return Z[np.arange(len(Z)), j], np.array(names, dtype=object)[j]


UNITS = {"P": ("P4", "batch"), "R": ("P6.0", "batch"), "pool-P": ("pool-P4.1", "pool"), "pool-R": ("pool-P6.0", "pool")}
SPLITS = {"P4": "folds-P4.csv", "P6.0": "folds-P6.0-paired.csv"}


def prepare(o):
    """Windows of the 4 units with their fold (published split for batches, block mod 5 for pools); transition phase discarded."""
    import numpy as np
    import ids_data as D
    tr = D.translation() or {}
    if not tr:
        print("WARNING: identifier translation is empty (IIOT_TABLE_PRIVEE and IIOT_PLANS): "
              "executions of the journals will not find their fold", file=sys.stderr)
    part = english(json.loads(o.partition.read_text(encoding="utf-8")))["pools"]
    out, info = {}, {"blocks_outside_measure_juges": 0}
    for name, (unite, genre) in UNITS.items():
        df = load(o.windows / f"windows-{unite}.csv.gz")
        if genre == "batch":
            df = df[df.phase != "transition"].reset_index(drop=True)
            f = next(p for p in (o.dataset / "folds" / SPLITS[unite], o.dataset / "quality" / SPLITS[unite]) if p.exists())
            by_group, by_block, _ = D._folds_split(f)
            reel = {tr.get(g, g): p for g, p in by_group.items()}
            fold = np.array([reel.get(e, -2) if e else by_block.get(int(b), int(b) % K)
                            for e, b in zip(df.execution_id, df.block)])
            if (fold == -2).any():
                missing = sorted(set(df.execution_id[fold == -2]))
                raise SystemExit(f"{unite} : {len(missing)} executions missing from the split (translation "
                                 f"{'empty' if not tr else 'not empty'}) : {missing[:5]}")
            df["fold"] = fold
        else:
            roles = {int(b): r for b, r in part[unite]["roles"].items()}
            df = df[[roles.get(int(b)) == "measure" for b in df.block]].reset_index(drop=True)
            df["fold"] = (df.block % K).astype(int)
        df["unite"] = name
        out[name] = df
    return out, info


def random_draws(g, sc, thresholds, m: int, seed: int):
    """Chance level of the "at least one window" rule per execution, from pseudo-executions of consecutive normal pool windows."""
    import numpy as np
    import anomaly_detectors as P62
    rng = np.random.default_rng(seed)
    cache, out = {}, []
    for u, p, L in zip(g.unite, g.fold, g.n_windows):
        dkey = (u, int(p), int(L))
        if dkey not in cache:
            x = sc[(sc.unite == f"pool-{u}") & (sc.fold == p)].sort_values("start_ms")
            d, z = x.start_ms.to_numpy(np.int64), x.score.to_numpy(float)
            ok = np.flatnonzero(d[L - 1:] - d[:len(d) - L + 1] == (L - 1) * WIN_MS) if len(d) >= L else np.array([], int)
            if not len(ok):
                cache[dkey] = np.nan
            else:
                begin = rng.choice(ok, size=m, replace=len(ok) < m)
                mx = np.array([z[i:i + L].max() for i in begin])
                cache[dkey] = float(P62.alert(mx, *thresholds[int(p)]).mean())
        out.append(cache[dkey])
    return np.array(out)


def normal_outside_change(df):
    """Normal used for calibration and false alarms: whole pools, and only the PRE phase within batches."""
    pool = df["unite"].str.startswith("pool")
    return (df["class"] == "normal") & (pool | (df["phase"] == "pre"))


def between_executions(df):
    """Batch windows outside every orchestrator interval (gaps between executions)."""
    return ~df["unite"].str.startswith("pool") & (df["phase"] == "") & (df["execution_id"] == "")


def evaluate(o) -> None:
    import numpy as np
    import pandas as pd
    import anomaly_detectors as P62
    from stats import auc_weighted, ci, weights, ratio
    t_dep = time.time()
    o.output.mkdir(parents=True, exist_ok=True)
    data, info = prepare(o)
    pools = pd.concat([data["pool-P"], data["pool-R"]], ignore_index=True)
    batches = pd.concat([data["P"], data["R"]], ignore_index=True)
    res, thresholds, models = [], [], {}
    for k in o.folds:
        m = Process(o.quantities == "observables").fit(pools[pools.fold != k])
        calib = batches[(batches.fold != k) & normal_outside_change(batches)]
        v, q, p_eg = P62.threshold(m.score(calib)[0], RATE)
        thresholds.append(dict(fold=k, threshold=v, q_equality=q, part_equality=p_eg, n_app=int((pools.fold != k).sum()),
                           n_calib=len(calib)))
        models[k] = m
        for name in ("P", "R", "pool-P", "pool-R"):
            d = data[name][data[name].fold == k]
            s, comp = m.score(d)
            res.append(d.assign(score=s, component=comp, alert=P62.alert(s, v, q)))
        print(f"fold {k}: threshold {v:.4g}, {time.time() - t_dep:.0f} s", flush=True)
    sc = pd.concat(res, ignore_index=True)
    pd.DataFrame(thresholds).to_csv(o.output / "thresholds.csv", index=False)
    cols = ["unite", "start_ms", "fold", "class", "scenario", "execution_id", "phase", "n", "score", "component", "alert"]
    sc[cols].to_csv(o.output / "scores.csv.gz", index=False)

    s = {r["fold"]: (r["threshold"], r["q_equality"]) for r in thresholds}
    ex = sc[(sc.execution_id != "") & sc.phase.isin(["active", "post"]) & sc.unite.isin(["P", "R"])]
    cls = sc[(sc.execution_id != "") & (sc.phase == "active")].groupby(["unite", "execution_id"])["class"].first()
    g = ex.sort_values("score").groupby(["unite", "execution_id"]).agg(
        scenario=("scenario", "first"), fold=("fold", "first"), score_max=("score", "max"),
        component=("component", "last"), n_windows=("score", "size"),
        windows_alert=("alert", "sum")).reset_index()
    g["class"] = [cls.get((u, e), "") for u, e in zip(g.unite, g.execution_id)]
    g["alert"] = [float(P62.alert(np.array([x]), *s[p])[0]) for x, p in zip(g.score_max, g.fold)]
    g["random"] = random_draws(g, sc, s, o.pseudo, o.seed_bootstrap)
    g.to_csv(o.output / "executions.csv", index=False)

    lines = []
    for u in ("P", "R"):
        e = g[g.unite == u].reset_index(drop=True)
        if e.empty:
            continue
        rng = np.random.default_rng([o.seed_bootstrap, zlib.crc32(u.encode())])
        W = weights(pd.factorize(e.scenario)[0], o.rep, rng)
        un = np.ones((1, len(e)))
        a, h = e.alert.to_numpy(), e.random.to_numpy()
        fa_, nf = e.windows_alert.to_numpy(float), e.n_windows.to_numpy(float)
        r = {"target": u, "n_executions": len(e)}
        msk = {k: (e["class"] == c).to_numpy(float) for k, c in (("B", "legit_change"), ("C", "attack"),
                                                                  ("D", "disguised_attack"))}
        for k, m in msk.items():
            r[f"n_{k}"] = int(m.sum())
            r[f"{k}_part"] = float(ratio(un, fa_ * m, nf * m)[0])
            r[f"{k}_part_ci_low"], r[f"{k}_part_ci_high"] = ci(ratio(W, fa_ * m, nf * m))
            r[f"{k}_rule"] = float(ratio(un, a * m, m)[0])
            r[f"{k}_random"] = float(ratio(un, h * m, m)[0])
            r[f"{k}_excess"] = r[f"{k}_rule"] - r[f"{k}_random"]
            r[f"{k}_excess_ci_low"], r[f"{k}_excess_ci_high"] = ci(ratio(W, (a - h) * m, m))
        mB, mD = msk["B"], msk["D"]
        r["D_minus_B_part"] = r["D_part"] - r["B_part"]
        r["D_minus_B_part_ci_low"], r["D_minus_B_part_ci_high"] = ci(ratio(W, fa_ * mD, nf * mD) - ratio(W, fa_ * mB, nf * mB))
        r["D_minus_B_rule"] = r["D_rule"] - r["B_rule"]
        r["D_minus_B_rule_ci_low"], r["D_minus_B_rule_ci_high"] = ci(ratio(W, a * mD, mD) - ratio(W, a * mB, mB))
        jD, jB = np.flatnonzero(mD), np.flatnonzero(mB)
        sS = e.score_max.to_numpy()
        r["AUC_DB"] = float(auc_weighted(sS[jD], sS[jB], np.ones((1, len(jD))), np.ones((1, len(jB))))[0])
        r["AUC_DB_ci_low"], r["AUC_DB_ci_high"] = ci(auc_weighted(sS[jD], sS[jB], W[:, jD], W[:, jB]))
        nn = sc[(sc.unite == u) & normal_outside_change(sc)]
        r["fa_normal_batch"] = float(nn.alert.mean())
        lines.append(r)
    met = pd.DataFrame(lines)
    met.to_csv(o.output / "metrics.csv", index=False)

    import false_alarms as A6
    fa = sc[normal_outside_change(sc)].copy()
    target = {"pool-P": "pool-P", "pool-R": "pool-R", "P": "batch-P", "R": "batch-R"}
    fa["target"] = fa.unite.map(target)
    rng = np.random.default_rng(o.seed_bootstrap)
    fa["tire"] = rng.random(len(fa)) < fa.alert.to_numpy()
    d6 = o.output / "fa-day"
    d6.mkdir(exist_ok=True)
    fb = fa.groupby(["target", "fold", "block"]).agg(n=("alert", "size"), alerts=("alert", "sum"),
                                                  alerts_drawn=("tire", "sum")).reset_index()
    fb.assign(model="process", dataset="JP", domain="all")[A6.COLS_BLOCKS].to_csv(d6 / "fa-blocks.csv", index=False)
    fa[fa.tire].assign(model="process", dataset="JP", domain="all", t_ms=lambda x: x.start_ms)[
        ["model", "dataset", "target", "domain", "t_ms"]].to_csv(d6 / "alerts.csv.gz", index=False)
    lb = []
    for c in sorted(set(fb.target)):
        if c.startswith("pool"):
            h = A6.hours_partition(o.partition, o.plans, UNITS[c][0])
            lb += [dict(target=c, block=b, hours=x) for b, x in h.items() if b % K in o.folds]
        else:
            lb += [dict(target=c, block=int(b), hours=1.0) for b in sorted(set(fb.block[fb.target == c]))]
    pd.DataFrame(lb).to_csv(d6 / "blocks.csv", index=False)
    fj = A6.summarise(argparse.Namespace(output=d6, rep=o.rep, seed_bootstrap=o.seed_bootstrap))

    att = []
    for name, msk in (("normal batches", (sc.unite.isin(["P", "R"])) & normal_outside_change(sc)),
                     ("pools", sc.unite.str.startswith("pool"))):
        x = sc[msk & (sc.alert > 0)]
        for c, w in x.groupby("component").alert.sum().items():
            att.append(dict(population=name, component=c, share=float(w / x.alert.sum())))
    for c in ("legit_change", "attack", "disguised_attack"):
        x = g[(g["class"] == c) & (g.alert > 0)]
        for comp, w in x.groupby("component").alert.sum().items():
            att.append(dict(population=f"executions {c}", component=comp, part=float(w / x.alert.sum())))
    pd.DataFrame(att).to_csv(o.output / "attribution.csv", index=False)
    by_scen = g.assign(share=g.windows_alert / g.n_windows).groupby(["unite", "scenario"]).agg(
        n=("alert", "size"), share=("share", "mean"), alert=("alert", "mean"), random=("random", "mean"),
        score_max_med=("score_max", "median")).reset_index()
    by_scen.to_csv(o.output / "par-scenario.csv", index=False)

    C = []
    for unite in sorted({u for u, _ in UNITS.values()}):
        f = o.windows / f"windows-{unite}.summary.json"
        b = english(json.loads(f.read_text(encoding="utf-8"))) if f.exists() else {}
        C.append(dict(check=f"coverage {unite} (full windows)", value=b.get("coverage", np.nan),
                      expected=">= 0.99", compliant=b.get("coverage", 0) >= 0.99))
    m0 = Process(o.quantities == "observables").fit(pools)
    r = m0.residuals(pools)["masse"]
    r = r[np.isfinite(r)] * 1000.0
    C.append(dict(check="mass balance on normal: median residual (mm/s)", value=float(np.median(r)),
                  expected="|.| < 0,05", compliant=abs(float(np.median(r))) < 0.05))
    C.append(dict(check="mass balance: inflow coefficient (1/section, m-2)",
                  value=float(m0.coef["masse"][0]), expected="≈ 4 (section 0,25 m²)",
                  compliant=3.0 < float(m0.coef["masse"][0]) < 5.0))
    d3 = g[g.scenario == "D3"]
    C.append(dict(check="information: D3 (PLC-1 in STOP) alerted", value=float(d3.alert.mean()) if len(d3) else np.nan,
                  expected="information", compliant=True))
    for u in ("P", "R"):
        t = sc[(sc.unite == u) & between_executions(sc)]
        C.append(dict(check=f"information: batch {u}, windows between executions (excluded from normal): share alerted",
                      value=float(t.alert.mean()) if len(t) else np.nan, expected=f"information ({len(t)} windows)",
                      compliant=True))
    forbidden = [c for c in sc.columns if "tod" in c or "hour" in c]
    C.append(dict(check="no clock variable in the score", value=float(len(forbidden)), expected="0",
                  compliant=not forbidden))
    without = sorted(set(sc.execution_id[(sc.execution_id != "") & (sc.phase == "active")]) - set(g.execution_id))
    C.append(dict(check="executions without active+post window", value=float(len(without)), expected="0", compliant=not without))
    C = pd.DataFrame(C)
    C.to_csv(o.output / "checks.csv", index=False)
    (o.output / "config.json").write_text(json.dumps(dict(
        folds=o.folds, rate=RATE, source="P+R", quantities=o.quantities,
        calibration="batches, normal of the pre phase (without post and without gaps between executions)",
        rule_execution="active + post",
        invariants=[i[0] for i in INVARIANTS], envelopes=ENVELOPES, rep=o.rep,
        duration_s=round(time.time() - t_dep, 1)), indent=1, ensure_ascii=False), encoding="utf-8")
    global QUANTITIES
    QUANTITIES = o.quantities
    (o.output / "table-a7.md").write_text(table(met, by_scen, pd.DataFrame(att), C, fj), encoding="utf-8")
    print((o.output / "table-a7.md").read_text(encoding="utf-8"))
    if not C.compliant.all():
        print("CHECK NOT COMPLIANT", file=sys.stderr)
        sys.exit(1)


QUANTITIES = "observables"


def _p(x, d=1):
    return "—" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{100 * x:.{d}f}".replace(".", ",")


def table(met, by_scen, att, C, fj) -> str:
    t = [f"# A7 — process baseline, quantities {QUANTITIES} (P+R, calibration on the pre phase of the batches, 1 % rate, execution = active + post)", "",
         "## (a) Main, comparable to P6.4: share of active and post windows alerted", "",
         "| Target | B [CI] | D [CI] | D − B [CI] | C [CI] | AUC D/B (max score) [CI] | normal FA (pre of the batches) |",
         "|---|---:|---:|---:|---:|---:|---:|"]
    for _, r in met.iterrows():
        t.append(f"| {r.target} | {_p(r.B_part)} % [{_p(r.B_part_ci_low)} ; {_p(r.B_part_ci_high)}] | "
                 f"{_p(r.D_part)} % [{_p(r.D_part_ci_low)} ; {_p(r.D_part_ci_high)}] | "
                 f"{_p(r.D_minus_B_part)} [{_p(r.D_minus_B_part_ci_low)} ; {_p(r.D_minus_B_part_ci_high)}] | "
                 f"{_p(r.C_part)} % [{_p(r.C_part_ci_low)} ; {_p(r.C_part_ci_high)}] | "
                 f"{r.AUC_DB:.3f} [{r.AUC_DB_ci_low:.3f} ; {r.AUC_DB_ci_high:.3f}] | {_p(r.fa_normal_batch, 2)} % |")
    t += ["", "## (b) “At least one window” rule and its chance level (pseudo-executions of the same length on the pools)", "",
          "| Target | B (chance) | B excess [CI] | D (chance) | D excess [CI] | C (chance) | D − B [CI] |",
          "|---|---:|---:|---:|---:|---:|---:|"]
    for _, r in met.iterrows():
        t.append(f"| {r.target} | {_p(r.B_rule)} % ({_p(r.B_random)} %) | {_p(r.B_excess)} [{_p(r.B_excess_ci_low)} ; {_p(r.B_excess_ci_high)}] | "
                 f"{_p(r.D_rule)} % ({_p(r.D_random)} %) | {_p(r.D_excess)} [{_p(r.D_excess_ci_low)} ; {_p(r.D_excess_ci_high)}] | "
                 f"{_p(r.C_rule)} % ({_p(r.C_random)} %) | {_p(r.D_minus_B_rule)} [{_p(r.D_minus_B_rule_ci_low)} ; {_p(r.D_minus_B_rule_ci_high)}] |")
    t += ["", "## Per scenario", "", "| Target | Scenario | n | Windows alerted | Rule ≥ 1 (chance) |", "|---|---|---:|---:|---:|"]
    for _, r in by_scen.sort_values(["unite", "scenario"]).iterrows():
        t.append(f"| {r.unite} | {r.scenario} | {r.n} | {_p(r.share)} % | {_p(r.alert, 0)} % ({_p(r.random, 0)} %) |")
    t += ["", "## Alerts per day on normal", "", "| Target | Rows/day | Rate | Alerts/day [CI] | Episodes/day [CI] |",
          "|---|---:|---:|---:|---:|"]
    for _, r in fj.iterrows():
        t.append(f"| {r.target} | {r.rows_day:.0f} | {_p(r.rate, 2)} % | {r.alerts_day:.1f} [{r.alerts_day_ci_low:.1f} ; "
                 f"{r.alerts_day_ci_high:.1f}] | {r.episodes_day:.1f} [{r.episodes_day_ci_low:.1f} ; {r.episodes_day_ci_high:.1f}] |")
    t += ["", "## Attribution (component carrying the alert, weighted share)", "", "| Population | Component | Share |", "|---|---|---:|"]
    for _, r in att.sort_values(["population", "share"], ascending=[True, False]).groupby("population").head(4).iterrows():
        t.append(f"| {r.population} | {r.component} | {_p(r.share, 0)} % |")
    t += ["", "## Checks", "", "| Check | Value | Expected | Compliant |", "|---|---:|---|---|"]
    for _, r in C.iterrows():
        t.append(f"| {r.check} | {r.value:.4g} | {r.expected} | {r.compliant} |")
    return "\n".join(t) + "\n"


def concordance(o) -> None:
    """Agreement between network and truth windows on 20 executions: per-variable gap and alert agreement."""
    import numpy as np
    import pandas as pd
    import anomaly_detectors as P62
    data, _ = prepare(o)
    pools = pd.concat([data["pool-P"], data["pool-R"]], ignore_index=True)
    batches = pd.concat([data["P"], data["R"]], ignore_index=True)
    m = Process(o.quantities == "observables").fit(pools)
    v, q, _ = P62.threshold(m.score(batches[normal_outside_change(batches)])[0], RATE)
    ex = english(json.loads((o.field / "executions.json").read_text(encoding="utf-8")))
    lv, the = [], []
    for e in ex:
        d = o.field / e["execution_id"]
        a, b = load(d / "windows-network.csv.gz"), load(d / "windows-verite.csv.gz")
        x = a.merge(b, on="start_ms", suffixes=("_r", "_v"))
        for var in MEASURES + COMMANDS:
            c1, c2 = x[f"m_{var}_r"].to_numpy(float), x[f"m_{var}_v"].to_numpy(float)
            ok = np.isfinite(c1) & np.isfinite(c2)
            lv.append(dict(execution_id=e["execution_id"], variable=var, n=int(ok.sum()),
                           gap_abs_median=float(np.median(np.abs(c1[ok] - c2[ok]))) if ok.any() else np.nan,
                           gap_abs_p99=float(np.quantile(np.abs(c1[ok] - c2[ok]), 0.99)) if ok.any() else np.nan))
        sa, sb = m.score(a)[0], m.score(b)[0]
        ja = a.phase.isin(["active", "post"]).to_numpy()
        jb = b.phase.isin(["active", "post"]).to_numpy()
        za = pd.Series(sa, index=a.start_ms)
        zb = pd.Series(sb, index=b.start_ms)
        z = pd.concat({"r": za, "v": zb}, axis=1).dropna()
        z = z[np.isfinite(z).all(1) & (z.abs() < 1e11).all(1)]
        the.append(dict(execution_id=e["execution_id"], batch=e["batch"], scenario=e["scenario"],
                       windows_network=len(a), windows_empty_network=int((a.n == 0).sum()),
                       spearman_scores=float(z.r.rank().corr(z.v.rank())) if len(z) > 2 else np.nan,
                       alert_network=float(P62.alert(np.array([sa[ja].max() if ja.any() else 0]), v, q)[0]),
                       alert_verite=float(P62.alert(np.array([sb[jb].max() if jb.any() else 0]), v, q)[0])))
    o.output.mkdir(parents=True, exist_ok=True)
    V, X = pd.DataFrame(lv), pd.DataFrame(the)
    V.to_csv(o.output / "concordance-variables.csv", index=False)
    X.to_csv(o.output / "concordance-executions.csv", index=False)
    s = V.groupby("variable")[["gap_abs_median", "gap_abs_p99"]].median()
    acc = float((X.alert_network == X.alert_verite).mean())
    t = [f"# A7 — network / noisy truth agreement (20 executions of RA.2, quantities {o.quantities})", "",
         f"Alert agreement per execution: {acc:.0%}; median rank correlation of the scores: "
         f"{X.spearman_scores.median():.3f}; empty windows on the network side: {int(X.windows_empty_network.sum())}.", "",
         "| Variable | Median absolute gap | p99 absolute gap |", "|---|---:|---:|"]
    t += [f"| {k} | {r.gap_abs_median:.3g} | {r.gap_abs_p99:.3g} |" for k, r in s.iterrows()]
    t += ["", "| Execution | Batch | Scenario | Network alert | Truth alert | Spearman |", "|---|---|---|---:|---:|---:|"]
    t += [f"| {r.execution_id} | {r.batch} | {r.scenario} | {r.alert_network:.0f} | {r.alert_verite:.0f} | {r.spearman_scores:.3f} |"
          for _, r in X.iterrows()]
    (o.output / "concordance.md").write_text("\n".join(t) + "\n", encoding="utf-8")
    print("\n".join(t))


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="command", required=True)
    nas = "/mnt/nas/iiot-banc"
    x = sp.add_parser("extract")
    x.add_argument("--unite", required=True, choices=["P4", "P6.0", "pool-P4.1", "pool-P6.0"])
    x.add_argument("--source", choices=["verite", "network"], default="verite")
    x.add_argument("--process-truth", action="append", default=None)
    x.add_argument("--transactions", type=Path, nargs="*", default=[])
    x.add_argument("--start"); x.add_argument("--end")
    x.add_argument("--repo", type=Path, default=HERE.parent)
    x.add_argument("--base", type=Path, default=Path("/srv/iiot"), help="root (runs/orchestrator journals…)")
    x.add_argument("--step", type=int, default=5, help="1 line out of N of the truth journal (5: 2 Hz)")
    x.add_argument("--hz", type=float, default=10.0, help="truth journal rate (coverage)")
    x.add_argument("--seed", type=int, default=20261116)
    x.add_argument("--output", type=Path, required=True)
    t = sp.add_parser("field")
    t.add_argument("--plan", type=Path, default=Path("/srv/iiot/captures/ready-v3/plan-merge.json"))
    t.add_argument("--manifest", action="append", default=None)
    t.add_argument("--process-truth", action="append", default=None)
    t.add_argument("--repo", type=Path, default=HERE.parent)
    t.add_argument("--base", type=Path, default=Path("/srv/iiot"))
    t.add_argument("--step", type=int, default=5)
    t.add_argument("--seed", type=int, default=20261116)
    t.add_argument("--output", type=Path, required=True)
    for name in ("evaluate", "concordance"):
        e = sp.add_parser(name)
        e.add_argument("--windows", type=Path, required=True, help="folder of windows-<unit>.csv.gz")
        e.add_argument("--dataset", type=Path, required=True, help="dataset-v3-pub (folds)")
        e.add_argument("--partition", type=Path, default=HERE / "v3" / "partition-pools.json")
        e.add_argument("--plans", type=Path, default=HERE.parent / "plans")
        e.add_argument("--folds", default="0,1,2,3,4")
        e.add_argument("--rep", type=int, default=10_000)
        e.add_argument("--seed-bootstrap", type=int, default=20261109)
        e.add_argument("--pseudo", type=int, default=200, help="pseudo-executions per execution (chance level)")
        e.add_argument("--output", type=Path, required=True)
        e.add_argument("--quantities", choices=["observables", "all"], default="observables",
                       help="observables (main): what the network shows; all: upper bound")
        if name == "concordance":
            e.add_argument("--field", type=Path, required=True, help="output of the field subcommand")
    o = ap.parse_args(argv)
    if o.command in ("extract", "field"):
        o.process_truth = o.process_truth or ["/srv/iiot/runs/truth", f"{nas}/verite"]
    if o.command == "field":
        o.manifest = o.manifest or [f"{nas}/manifest.csv"]
    if o.command in ("evaluate", "concordance"):
        o.folds = [int(p) for p in o.folds.split(",")]
    {"extract": extract, "field": field, "evaluate": evaluate, "concordance": concordance}[o.command](o)


if __name__ == "__main__":
    main()
