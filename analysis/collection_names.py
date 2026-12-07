"""Names used by the collection side (orchestrator) mapped to the names used by the analysis.

The orchestrator writes its internal files (truth journals, plans and their metadata, tickets, run
journals) with the field names and values of the original collection. The analysis reads them through
`english()`, which renames keys and string values listed in collection_names.json. The function is
idempotent: a record that already uses the analysis names is returned unchanged.
"""
from __future__ import annotations

import json
from pathlib import Path

_TABLE = json.loads((Path(__file__).resolve().parent / "collection_names.json").read_text(encoding="utf-8"))
NAMES: dict[str, str] = _TABLE["names"]
# capture zone prefix of collection file names (e.g. a field capture is named terrain_<date>Z.pcap)
FILE_PREFIXES: dict[str, str] = _TABLE.get("file_prefixes", {})


_TARGETS: dict[str, list[str]] = {}
for _k, _v in NAMES.items():
    _TARGETS.setdefault(_v, []).append(_k)
REVERSE: dict[str, str] = {v: ks[0] for v, ks in _TARGETS.items() if len(ks) == 1}


def english(obj):
    """Copy of `obj` (dict, list or scalar) with collection names replaced by analysis names."""
    if isinstance(obj, dict):
        return {NAMES.get(k, k) if isinstance(k, str) else k: english(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [english(v) for v in obj]
    if isinstance(obj, str):
        if obj in NAMES:
            return NAMES[obj]
        for a, b in FILE_PREFIXES.items():
            if obj.startswith(a) and "." in obj:
                return b + obj[len(a):]
        return obj
    return obj


def english_keys(obj):
    """Copy of `obj` with collection names replaced in dictionary keys only (values such as testbed service
    names are kept). Used on results returned directly by orchestrator functions."""
    if isinstance(obj, dict):
        return {NAMES.get(k, k) if isinstance(k, str) else k: english_keys(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [english_keys(v) for v in obj]
    return obj


def to_collection(value):
    """Analysis names -> collection names, for a value passed to an orchestrator function: strings, and the
    keys and values of dictionaries and lists (unambiguous entries only; anything else is unchanged)."""
    if isinstance(value, dict):
        return {to_collection(k): to_collection(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return type(value)(to_collection(v) for v in value)
    return REVERSE.get(value, value) if isinstance(value, str) else value


def english_columns(df):
    """pandas DataFrame read from a collection file: columns and string cells renamed."""
    df = df.rename(columns=lambda c: NAMES.get(c, c))
    for c in df.columns:
        if df[c].dtype == object:
            df[c] = df[c].map(lambda v: NAMES.get(v, v) if isinstance(v, str) else v)
    return df
