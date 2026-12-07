"""Inputs of the confirmatory evaluation as laid out in the dataset record (lookalike-iiot-cv3.zip).

The evaluation of the paper ran on the private layout of the confirmation batch: uncompressed flows
(`flows.csv`) and the ground-truth journals of the orchestrator (`*.truth.jsonl`), read for the
timeline of H6. The dataset record publishes the same rows as `flows.csv.gz` and the only part of
the journals that H6 reads as `evaluation-inputs/timeline.csv` (opaque execution identifier, phase,
start and end in milliseconds, in the order of the journals). These helpers let
`confirmatory_eval.py` read either layout and get identical inputs.
"""
from __future__ import annotations

import csv
from pathlib import Path

TIMELINE_COLUMNS = ("execution_id", "phase", "start_ms", "end_ms")


def flows_file(cv3: Path) -> Path:
    """Flow file of the batch: `flows.csv` if present, else the published `flows.csv.gz`."""
    plain, packed = cv3 / "flows.csv", cv3 / "flows.csv.gz"
    return packed if not plain.exists() and packed.exists() else plain


def read_timeline(f: Path) -> list[dict]:
    """Intervals of the published timeline, with the fields read from the journals (`_d`, `_f` in ms)."""
    with f.open(encoding="utf-8", newline="") as h:
        r = csv.DictReader(h)
        if tuple(r.fieldnames or ()) != TIMELINE_COLUMNS:
            raise SystemExit(f"{f.name}: columns {r.fieldnames}, expected {list(TIMELINE_COLUMNS)}")
        return [{"execution_id": x["execution_id"], "phase": x["phase"],
                 "_d": float(x["start_ms"]), "_f": float(x["end_ms"])} for x in r]


def timeline_intervals(engine: Path, load_journals) -> list[dict]:
    """--engine: the published timeline.csv (a file) or the folder of ground-truth journals."""
    if engine.is_file():
        return read_timeline(engine)
    return load_journals(engine, recursive=False)
