#!/usr/bin/env python3
"""Reading the frozen method (models-methode-v1) with the public code.

The frozen models, thresholds and allowlists were written by the original code, whose names are in
French, and they are published byte for byte (their SHA-256 digests are recorded in the freeze
manifest). This module translates them AT READ TIME, so that the public code can use them unchanged:

- dictionary keys of frozen states and JSON files (e.g. "seuils" -> "thresholds", "graine" -> "seed"),
  by exact match only: file names, feature names and library parameters are left as they are;
- the window feature names saved in the "columns" list of a model (e.g. "mb_requetes" -> "mb_requests"),
  the names of the published windows;
- a few string values compared by the code (detector "souche" -> "stump", calibration "lots" ->
  "batches", zone "terrain" -> "field", ...);
- format identifiers written by the original code (e.g. "p62-detecteur-v1");
- file names of the freeze ("seuils-<model>.json" for "thresholds-<model>.json").

Every function is idempotent: an object that already uses the public names is returned unchanged, so
models written by the public code are read the same way. The tables were derived from the export rules
of the repository (same names as the public code) and checked on a freeze written by the original code.
"""
from __future__ import annotations

from pathlib import Path

KEYS = {
    "adresse": "address",
    "alerte": "alert",
    "alertes_normal_apprentissage": "alerts_normal_training",
    "apprentissage": "training",
    "choix": "choice",
    "classes_tache": "classes_task",
    "cle_entree": "key_inlet",
    "cmd_vanne": "cmd_valve",
    "colonnes": "columns",
    "couches": "layers",
    "detecteur": "detector",
    "duree_s": "duration_s",
    "ech": "scale",
    "echelle": "scale",
    "entrees": "inputs",
    "erreurs": "errors",
    "f1_interne": "f1_internal",
    "fichier": "file",
    "fichiers": "files",
    "graine": "seed",
    "graine_k": "seed_k",
    "graines": "seeds",
    "grandeurs": "quantities",
    "jeu": "dataset",
    "listes": "lists",
    "m_niveau": "m_level",
    "m_niveau2": "m_level2",
    "m_q_dem": "m_q_demand",
    "m_vanne": "m_valve",
    "modele": "model",
    "modeles": "models",
    "n_app_avant_plafond": "n_app_before_cap",
    "n_controle": "n_check",
    "n_ecritures": "n_writes",
    "n_fenetres": "n_windows",
    "nom": "name",
    "p_niveau": "p_level",
    "p_niveau2": "p_level2",
    "p_q_dem": "p_q_demand",
    "p_vanne": "p_valve",
    "parametres": "params",
    "part_egalite": "part_equality",
    "plafond_app": "cap_app",
    "plage_utilisee": "range_used",
    "pli": "fold",
    "pretraitement": "preprocessing",
    "q_egalite": "q_equality",
    "quantite": "quantity",
    "redondance_niveau": "level_redundancy",
    "redondance_temp": "temp_redundancy",
    "resume": "summary",
    "seuil": "threshold",
    "seuils": "thresholds",
    "souche": "stump",
    "sous_echantillon": "sub_sample",
    "taux": "rate",
    "vanne": "valve",
    "variante": "variant",
}

VALUES = {
    "souche": "stump",
    "lots": "batches",
    "tout": "all",
    "evenement": "event",
    "terrain": "field",
    "fond-P4.1": "pool-P4.1",
    "fond-P6.0": "pool-P6.0",
}

# window feature names saved in the "columns" list of frozen models (J4-J6 windows) -> published names;
# flow features (nfstream) keep their names
COLUMNS = {
    "cx_connexions": "cx_connections",
    "cx_ports_distincts": "cx_distinct_ports",
    "mb_adresses_distinctes": "mb_distinct_addresses",
    "mb_debit_hz": "mb_rate_hz",
    "mb_ecritures": "mb_writes",
    "mb_iat_et_ms": "mb_iat_std_ms",
    "mb_iat_moy_ms": "mb_iat_mean_ms",
    "mb_non_apparies": "mb_unmatched",
    "mb_part_autre": "mb_share_other",
    "mb_part_fc01": "mb_share_fc01",
    "mb_part_fc02": "mb_share_fc02",
    "mb_part_fc03": "mb_share_fc03",
    "mb_part_fc04": "mb_share_fc04",
    "mb_part_fc05": "mb_share_fc05",
    "mb_part_fc06": "mb_share_fc06",
    "mb_part_fc15": "mb_share_fc15",
    "mb_part_fc16": "mb_share_fc16",
    "mb_quantite_max": "mb_quantity_max",
    "mb_quantite_moy": "mb_quantity_mean",
    "mb_requetes": "mb_requests",
    "mb_val_ecrite_max": "mb_written_value_max",
    "mb_val_ecrite_min": "mb_written_value_min",
    "mb_val_ecrite_n": "mb_written_value_n",
}

# format identifiers of the original code -> identifiers of the public code
FORMATS = {
    "p62-detecteur-v1": "p62-detector-v1",
    "a7-procede-v1": "a7-process-v1",
    "a8-liste-v1": "a8-list-v1",
}

# file name prefixes of the freeze: public name -> name in the published freeze
FILE_PREFIXES = {"thresholds-": "seuils-"}


def _key(k):
    if isinstance(k, str):
        return KEYS.get(k, k)
    if isinstance(k, tuple):
        return tuple(_key(x) for x in k)
    return k


def english_state(obj):
    """Copy of a frozen state (dict, list, tuple or scalar) with the public names."""
    if isinstance(obj, dict):
        out = {_key(k): english_state(v) for k, v in obj.items()}
        if isinstance(out.get("columns"), (list, tuple)):
            out["columns"] = type(out["columns"])(COLUMNS.get(c, c) if isinstance(c, str) else c
                                                  for c in out["columns"])
        if isinstance(out.get("format"), str):
            out["format"] = FORMATS.get(out["format"], out["format"])
        return out
    if isinstance(obj, list):
        return [english_state(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(english_state(v) for v in obj)
    if isinstance(obj, str):
        return VALUES.get(obj, obj)
    return obj


def frozen_file(p: Path) -> Path:
    """Path of a freeze file: the public name if it exists, otherwise the name used in the freeze."""
    p = Path(p)
    if p.exists():
        return p
    for public, frozen in FILE_PREFIXES.items():
        if p.name.startswith(public):
            q = p.with_name(frozen + p.name[len(public):])
            if q.exists():
                return q
    return p


def read_csv(f: Path, dtype: dict | None = None, **kw):
    """pandas.read_csv of a frozen table (A8 allowlists): columns and listed values translated."""
    import pandas as pd
    dtype = dict(dtype or {})
    dtype.update({fr: dtype[en] for fr, en in KEYS.items() if en in dtype})
    df = pd.read_csv(f, dtype=dtype, **kw).rename(columns=KEYS)
    for c in df.columns:
        if not pd.api.types.is_numeric_dtype(df[c]):
            df[c] = df[c].map(lambda v: VALUES.get(v, v) if isinstance(v, str) else v)
    return df
