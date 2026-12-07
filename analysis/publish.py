#!/usr/bin/env python3
"""Publishable v3 batches: opaque identifiers, revealing columns removed, orchestrator
instrumentation removed. The private working dataset is left intact.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import gzip
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "orchestrator"))
import identifiers as ID
import instrumentation as INS

csv.field_size_limit(1 << 24)
REMOVED = ("execution_id", "ticket_id", "baseline_id", "capture_file", "id")
LABELS = ("class", "scenario", "phase", "difficulty", "zone", "transit", "involves_actor")
COLLECTIONS = {"P4": ("p4", "P", "plan-P4.csv"), "P6.0": ("p60", "R", "plan-P6.0.csv"),
             "P3.5": ("p35", "P", "plan-P3.5.csv")}
BATCHES = {"batch-P4": ("P4", "P4"), "batch-P6.0": ("P6.0", "P6.0"), "batch-P3.5": ("P3.5", "P3.5"),
        "pool-P4.1": ("P4", "pool-P4.1"), "pool-P6.0": ("P6.0", "pool-P6.0")}
BATCH_FILES = {"batch-P4": "flows-P4.csv", "batch-P6.0": "flows-P6.0.csv", "batch-P3.5": "flows-P3.5.csv",
                 "pool-P4.1": "flows-pool-P4.1.csv", "pool-P6.0": "flows-pool-P6.0.csv"}
SPLITS = {"batch-P4": "quality/folds-P4.csv",
          "batch-P6.0": "quality/p6.0/folds-P6.0-paired.csv"}


class PublicationError(RuntimeError):
    pass


def read_plan(f: Path) -> list[dict]:
    with f.open(encoding="utf-8") as h:
        return list(map(english, csv.DictReader(l for l in h if not l.startswith("#"))))


def build_table(table: Path, plans: Path) -> dict[str, dict[str, str]]:
    """Private table (created or completed); returns collection -> {execution_id: public identifier}."""
    t = english_keys(ID.Table(to_collection(table)))
    lines = english_keys(t.read())
    existing = {(l["collection"], l["order"]): l for l in lines}
    already = {l["execution_id"] for l in lines}
    new = []
    for coll, (prefix, regime, plan_f) in COLLECTIONS.items():
        for r in read_plan(plans / plan_f):
            if (coll, r["order"]) in existing:
                l = existing[(coll, r["order"])]
                if l["scenario"] != r["scenario"]:
                    raise PublicationError(f"private table inconsistent with {plan_f} (order {r['order']})")
                continue
            ident = english_keys(ID.new(to_collection(prefix), to_collection(already)))
            already.add(ident)
            new.append(dict(execution_id=ident, collection=coll, scenario=r["scenario"], variant="",
                                  level=r.get("level", ""), regime=regime, order=r["order"]))
    if new:
        english_keys(t.write(to_collection(lines + new)))
    per = {l["collection"]: {} for l in lines + new}
    for coll, (_, _, plan_f) in COLLECTIONS.items():
        order_eid = {r["order"]: r["execution_id"] for r in read_plan(plans / plan_f)}
        for l in lines + new:
            if l["collection"] == coll:
                per[coll][order_eid[l["order"]]] = l["execution_id"]
    return per


def sha256(f: Path) -> str:
    h = hashlib.sha256()
    with f.open("rb") as x:
        for b in iter(lambda: x.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _open(f: Path, mode: str):
    if f.name.endswith((".gz", ".gz.part")):
        return gzip.open(f, mode + "t", newline="", encoding="utf-8")
    return f.open(mode, newline="", encoding="utf-8")


def columns_published(header: list[str]) -> list[str]:
    out = []
    for c in header:
        if c == "execution_id":
            out.append("execution_id")
        elif c not in REMOVED:
            out.append(c)
    return out


def identifier(eid: str, table: dict[str, str], n: Counter) -> str:
    if eid == "":
        return ""
    if eid not in table:
        n["identifier_inconnu"] += 1
        raise PublicationError(f"execution_id missing from the private table: {eid}")
    return table[eid]


def publish_flows(src: Path, dst: Path, table: dict[str, str], corr: INS.Mapping | None,
                 split_src: Path | None, split_dst: Path | None) -> Counter:
    """Filtered copy of a flow batch (and of its split, aligned row by row)."""
    n = Counter()
    hs = _open(split_src, "r") if split_src else None
    rs = csv.DictReader(hs) if hs else None
    with _open(src, "r") as h, _open(Path(f"{dst}.part"), "w") as o:
        r = csv.DictReader(h)
        cols = columns_published(r.fieldnames)
        w = csv.DictWriter(o, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        ws = so = None
        if rs is not None:
            so = _open(Path(f"{split_dst}.part"), "w")
            ws = csv.writer(so)
            ws.writerow(["row", "group", "fold"])
        k_pub = 0
        for k, row in enumerate(r):
            n["source_rows"] += 1
            s = next(rs) if rs is not None else None
            if s is not None and (s["capture_file"] != row["capture_file"] or s["id"] != row["id"]
                                  or int(s["row"]) != k):
                raise PublicationError(f"{split_src.name} misaligned with {src.name} (line {k})")
            nat = corr.nature(row) if corr else None
            if nat:
                n[f"instrumentation_{nat}"] += 1
                n[f"instrumentation_cls_{row.get('class', '')}"] += 1
                continue
            row["execution_id"] = identifier(row.get("execution_id", ""), table, n)
            w.writerow(row)
            if ws is not None:
                if row["execution_id"]:
                    g = row["execution_id"]
                elif s["group"].startswith("pool-"):
                    g = s["group"]
                else:
                    raise PublicationError(f"unexpected group for a background row: {s['group']}")
                ws.writerow([k_pub, g, s["fold"]])
            k_pub += 1
        n["published_rows"] = k_pub
        if rs is not None and next(rs, None) is not None:
            raise PublicationError(f"{split_src.name} longer than {src.name}")
    if hs:
        hs.close()
        so.close()
        Path(f"{split_dst}.part").replace(split_dst)
    Path(f"{dst}.part").replace(dst)
    return n


def publish_windows(src: Path, dst: Path, table: dict[str, str]) -> Counter:
    n = Counter()
    with _open(src, "r") as h, _open(Path(f"{dst}.part"), "w") as o:
        r = csv.DictReader(h)
        w = csv.DictWriter(o, fieldnames=columns_published(r.fieldnames), extrasaction="ignore")
        w.writeheader()
        for row in r:
            row["execution_id"] = identifier(row.get("execution_id", ""), table, n)
            w.writerow(row)
            n["windows"] += 1
    Path(f"{dst}.part").replace(dst)
    return n


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ds3", type=Path, required=True)
    ap.add_argument("--windows", type=Path, required=True, help="v3 windows without instrumentation (private)")
    ap.add_argument("--instrumentation", type=Path, required=True)
    ap.add_argument("--table", type=Path, required=True)
    ap.add_argument("--plans", type=Path, default=HERE.parent / "plans")
    ap.add_argument("--batches", default=",".join(BATCHES))
    ap.add_argument("--output", type=Path, required=True)
    o = ap.parse_args()
    if o.output.resolve() == o.ds3.resolve():
        raise SystemExit("the output must differ from dataset-v3")
    (o.output / "windows").mkdir(parents=True, exist_ok=True)
    (o.output / "folds").mkdir(parents=True, exist_ok=True)
    tables = build_table(o.table, o.plans)
    win = INS.read_windows(o.instrumentation / "windows-instrumentation.csv")
    report = {"private_table_sha256": sha256(o.table), "batches": {}}
    for batch in o.batches.split(","):
        coll, unite = BATCHES[batch]
        table = tables[coll]
        cx = INS.read_connections(o.instrumentation / f"{unite}.connections.csv.gz")
        corr = INS.Mapping(cx, win)
        sp = SPLITS.get(batch)
        split_src = o.ds3 / sp if sp else None
        split_dst = o.output / "folds" / Path(sp).name if sp else None
        nf = publish_flows(o.ds3 / BATCH_FILES[batch], o.output / BATCH_FILES[batch], table, corr, split_src,
                          split_dst)
        name_win = f"windows-{unite}.csv.gz"
        nw = publish_windows(o.windows / name_win, o.output / "windows" / name_win, table)
        report["batches"][batch] = dict(flows=dict(nf), windows=dict(nw), instrumentation_connections=len(cx))
        print(f"{batch} : {dict(nf)}; windows {nw['windows']}", flush=True)
    sums = []
    for f in sorted(p for p in o.output.rglob("*") if p.is_file() and p.name not in ("SHA256SUMS", "publication.json")):
        sums.append(f"{sha256(f)}  {f.relative_to(o.output)}")
    (o.output / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    (o.output / "publication.json").write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n",
                                               encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
