#!/usr/bin/env python3
"""Orchestrator instrumentation traffic in the earlier batches.

Before v3 the orchestrator read the PLC state from the engineering workstation around each change;
these connections are identified and removed from the published data.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import bisect
import csv
import gzip
import json
from collections import Counter
from pathlib import Path

from ground_truth import SUFFIX, eid_of, ms

EWS = "172.30.20.22"
MARGIN_RESTORE_MS = 500.0
TOLERANCE_FLOWS_MS = 1000.0
COL_WIN = ["journal", "execution_id", "nature", "d_ms", "f_ms"]
COL_CX = ["zone", "cx", "orig_h", "orig_p", "resp_h", "resp_p", "start", "execution_id", "nature"]


def windows_journal(f: Path) -> tuple[list[tuple[float, float, str]], Counter]:
    """Windows (d_ms, f_ms, kind) of an execution journal, and counted anomalies."""
    ev, inter = {}, []
    for line in f.read_text(encoding="utf-8").splitlines():
        try:
            r = english(json.loads(line))
        except ValueError:
            continue
        if r.get("type") == "event" and r.get("event") in ("signature_before", "change_applied",
                                                            "signature_after"):
            ev.setdefault(r["event"], ms(r["ts"]))
        elif r.get("type") == "interval":
            inter.append((r.get("phase"), ms(r["t_start"]), ms(r["t_end"])))
    out, n = [], Counter()
    start_active = next((d for p, d, _ in inter if p == "active"), None)
    if start_active is None:
        start_active = next((fi for p, _, fi in inter if p == "pre"), None)
    if "signature_before" in ev and start_active is not None and start_active <= ev["signature_before"]:
        out.append((start_active, ev["signature_before"], "signature_before"))
    elif "signature_before" in ev:
        n["signature_before_without_start"] += 1
    else:
        n["without_signature_before"] += 1
    if "change_applied" in ev and "signature_after" in ev:
        out.append((ev["change_applied"], ev["signature_after"], "signature_after"))
    else:
        n["without_signature_after"] += 1
    for p, d, fi in inter:
        if p == "restore":
            out.append((d - MARGIN_RESTORE_MS, fi, "restoration"))
    return out, n


class Windows:
    """Search for the windows containing a time instant (bisection)."""

    def __init__(self, win: list[dict]) -> None:
        self.f = sorted(win, key=lambda x: x["d_ms"])
        self.d = [x["d_ms"] for x in self.f]
        self.end_max, m = [], float("-inf")
        for x in self.f:
            m = max(m, x["f_ms"])
            self.end_max.append(m)

    def __len__(self) -> int:
        return len(self.f)

    def find(self, t: float) -> dict | None:
        j = bisect.bisect_left(self.end_max, t)
        k = bisect.bisect_right(self.d, t)
        for i in range(j, k):
            if self.f[i]["d_ms"] <= t <= self.f[i]["f_ms"]:
                return self.f[i]
        return None


def windows_orchestrateur(orch: Path) -> tuple[list[dict], Counter]:
    """All windows of all journals."""
    win, n = [], Counter()
    for f in sorted(orch.rglob("*" + SUFFIX)):
        e = eid_of(f)
        if e is None:
            continue
        w, a = windows_journal(f)
        n.update(a)
        n["logs"] += 1
        rel = str(f.relative_to(orch))
        win += [dict(journal=rel, execution_id=e, nature=nat, d_ms=d, f_ms=fi) for d, fi, nat in w]
    return win, n


def read_windows(f: Path) -> Windows:
    with f.open(encoding="utf-8", newline="") as h:
        return Windows([dict(r, d_ms=float(r["d_ms"]), f_ms=float(r["f_ms"])) for r in csv.DictReader(h)])


def connections_instrumentation(file_cx: Path, win: Windows):
    """Connections opened by the EWS whose start falls inside a window."""
    with gzip.open(file_cx, "rt", newline="", encoding="utf-8") as h:
        for r in csv.DictReader(h):
            if r["orig_h"] != EWS:
                continue
            w = win.find(float(r["start"]) * 1000.0)
            if w is not None:
                yield {**{k: r[k] for k in COL_CX[:7]}, "execution_id": w["execution_id"], "nature": w["nature"]}


class Mapping:
    """Recognizes an instrumentation NFStream flow."""

    def __init__(self, connections: list[dict], win: Windows) -> None:
        self.cx = {}
        for c in connections:
            k = (c["orig_h"], str(c["orig_p"]), c["resp_h"], str(c["resp_p"]))
            self.cx.setdefault(k, []).append(float(c["start"]) * 1000.0)
        self.win = win

    def nature(self, r: dict) -> str | None:
        """Kind of match (connection rule, or time rule only), or None."""
        try:
            t = float(r["bidirectional_first_seen_ms"])
        except (KeyError, ValueError):
            return None
        k = (r.get("src_ip"), str(r.get("src_port")), r.get("dst_ip"), str(r.get("dst_port")))
        if any(abs(t - d) <= TOLERANCE_FLOWS_MS for d in self.cx.get(k, ())):
            return "connection"
        if r.get("src_ip") == EWS and self.win.find(t) is not None:
            return "temps"
        return None


def read_connections(f: Path) -> list[dict]:
    if not f.exists():
        return []
    with gzip.open(f, "rt", newline="", encoding="utf-8") as h:
        return list(csv.DictReader(h))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--engine", type=Path, required=True)
    ap.add_argument("--modbus", type=Path, required=True, help="captures/modbus-v3")
    ap.add_argument("--batches", default="P4,P6.0,P3.5,pool-P4.1,pool-P6.0")
    ap.add_argument("--zones", default="field,supervision,iiot")
    ap.add_argument("--output", type=Path, required=True)
    o = ap.parse_args()
    o.output.mkdir(parents=True, exist_ok=True)
    win, anomalies = windows_orchestrateur(o.engine)
    ff = o.output / "windows-instrumentation.csv"
    with ff.open("w", encoding="utf-8", newline="") as h:
        w = csv.DictWriter(h, fieldnames=COL_WIN)
        w.writeheader()
        w.writerows(win)
    idx = Windows(win)
    tally = dict(windows=len(win), par_nature=dict(Counter(x["nature"] for x in win)),
                 anomalies=dict(anomalies), batches={})
    for batch in o.batches.split(","):
        n = Counter()
        part = o.output / f"{batch}.connections.csv.gz.part"
        with gzip.open(part, "wt", newline="", encoding="utf-8") as h:
            w = csv.DictWriter(h, fieldnames=COL_CX)
            w.writeheader()
            for z in o.zones.split(","):
                fcx = o.modbus / batch / f"{z}.connections.csv.gz"
                if not fcx.exists():
                    n[f"absent_{z}"] += 1
                    continue
                for c in connections_instrumentation(fcx, idx):
                    w.writerow(c)
                    n[c["nature"]] += 1
                    n[f"zone_{z}"] += 1
        part.replace(o.output / f"{batch}.connections.csv.gz")
        tally["batches"][batch] = dict(n)
        print(f"{batch} : {sum(v for k, v in n.items() if k in ('signature_before', 'signature_after', 'restoration'))}"
              f" instrumentation connections {dict(n)}", flush=True)
    (o.output / "summary.json").write_text(json.dumps(tally, ensure_ascii=False, indent=1) + "\n",
                                         encoding="utf-8")
    print(json.dumps({k: tally[k] for k in ("windows", "par_nature", "anomalies")}, ensure_ascii=False))


if __name__ == "__main__":
    main()
