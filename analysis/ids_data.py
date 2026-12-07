"""Data loading for the IDS evaluation: flow batches, normal-only pools, Modbus windows and the
feature sets J0 to J6.

Common rules: the four canonical classes only (restore, transition and discarded windows are
excluded); folds group the rows of one execution, or of one hourly block for pools.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

CLASSES = ["normal", "legit_change", "attack", "disguised_attack"]
CHANGES = CLASSES[1:]
ALERT = {"attack", "disguised_attack"}
DIRS = ("bidirectional", "src2dst", "dst2src")
_PS = ("min_ps", "mean_ps", "stddev_ps", "max_ps")
_PIAT = ("min_piat_ms", "mean_piat_ms", "stddev_piat_ms", "max_piat_ms")
_CONN = ("duration_ms", "packets", "bytes", "syn_packets", "ack_packets", "psh_packets",
        "rst_packets", "fin_packets")
_ORDER = ("duration_ms", "packets", "bytes") + _PS + _PIAT + _CONN[3:]

J1 = ["protocol"] + [f"{d}_{m}" for d in DIRS for m in _ORDER]
J2 = ["protocol"] + [f"{d}_{m}" for d in DIRS for m in _PS + _PIAT]
J3 = ["protocol"] + [f"{d}_{m}" for d in DIRS for m in ("min_ps", "max_ps")]
J0_EXTRA = ["src_port", "dst_port", "src_ip_octet", "dst_ip_octet"]
J0 = J1 + J0_EXTRA
REMOVED_J2 = [c for c in J1 if c not in J2]
REMOVED_J3 = [c for c in J2 if c not in J3]

FC = (1, 2, 3, 4, 5, 6, 15, 16)
J4 = (["mb_requests", "mb_rate_hz", "mb_iat_min_ms", "mb_iat_mean_ms", "mb_iat_std_ms",
       "mb_iat_max_ms"] + [f"mb_share_fc{c:02d}" for c in FC] +
      ["mb_share_other", "mb_writes", "mb_exceptions", "mb_unmatched",
       "mb_distinct_addresses", "mb_quantity_mean", "mb_quantity_max",
       "mb_written_value_min", "mb_written_value_max", "mb_written_value_n"])
CX = ["cx_connections", "cx_s0", "cx_rej", "cx_rst", "cx_sf", "cx_distinct_ports"]
J4P = J4 + CX
CADENCE = ["mb_requests", "mb_rate_hz", "mb_iat_min_ms", "mb_iat_mean_ms", "mb_iat_std_ms", "mb_iat_max_ms"]
J5 = [c for c in J4 if c not in CADENCE]
J6 = (["mb_share_fc01", "mb_share_fc02", "mb_share_fc05", "mb_share_fc06", "mb_share_fc15", "mb_share_fc16",
       "mb_share_other", "mb_writes", "mb_exceptions", "mb_quantity_max", "mb_written_value_min",
       "mb_written_value_max", "mb_written_value_n"] + ["cx_s0", "cx_rej", "cx_rst"])

J6V3 = [c for c in J4P if c not in ("cx_distinct_ports", "cx_connections", "cx_sf", "mb_iat_max_ms",
                                     "mb_iat_min_ms", "mb_iat_std_ms", "mb_iat_mean_ms")]

DATASETS = {"J0": J0, "J1": J1, "J2": J2, "J3": J3, "J4": J4, "J4+": J4P, "J5": J5, "J6": J6, "J6V3": J6V3,
        "J6L2": J6}
LEVEL = {"J0": "flows", "J1": "flows", "J2": "flows", "J3": "flows", "J4": "window", "J4+": "window",
          "J5": "window", "J6": "window", "J6V3": "window", "J6L2": "window"}


def dataset_count(dset: str, v3: bool) -> list[str]:
    """Feature list of a feature set (J6 is the J6V3 set chosen on the selection blocks)."""
    return J6V3 if (v3 and dset == "J6") else DATASETS[dset]


_TRANSLATION: dict[str, str] | None = None


def translation() -> dict[str, str]:
    """Opaque identifier -> private execution identifier, for internal analyses only; read from the
    private table named by IIOT_TABLE_PRIVEE, empty when it is not available.
    """
    global _TRANSLATION
    if _TRANSLATION is None:
        import csv, os
        _TRANSLATION = {}
        t, pl = os.environ.get("IIOT_TABLE_PRIVEE"), os.environ.get("IIOT_PLANS")
        if t and pl:
            plans = {"P4": "plan-P4.csv", "P6.0": "plan-P6.0.csv", "P3.5": "plan-P3.5.csv"}
            order = {}
            for coll, f in plans.items():
                with open(Path(pl) / f, encoding="utf-8") as h:
                    for r in csv.DictReader(l for l in h if not l.startswith("#")):
                        order[(coll, r["order"])] = r["execution_id"]
            with open(t, encoding="utf-8") as h:
                for r in csv.DictReader(h):
                    _TRANSLATION[r["execution_id"]] = order[(r["collection"], r["order"])]
    return _TRANSLATION


def _translate(b: "Block") -> "Block":
    tr = translation()
    if not tr:
        return b
    f = np.vectorize(lambda x: tr.get(x, x), otypes=[object])
    b.execution = f(b.execution) if len(b.execution) else b.execution
    b.group = f(b.group) if len(b.group) else b.group
    b.meta["identifiers"] = "translated (private table)"
    return b
MISSING = -1.0

_ISO = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z?$")
BLOCK_MS = 3_600_000
# columns removed when a file is published: a file that still has one of them is a private file
PRIVATE_COLUMNS = {"capture_file", "id", "ticket_id", "baseline_id"}
WINDOW_MS = 10_000


@dataclass
class Block:
    """A set of rows ready for training or testing."""
    name: str
    regime: str
    X: pd.DataFrame
    y: np.ndarray
    group: np.ndarray
    fold: np.ndarray
    involved: np.ndarray
    execution: np.ndarray
    scenario: np.ndarray
    meta: dict = field(default_factory=dict)
    brut: dict = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.y)

    def sub(self, mask: np.ndarray, name: str | None = None) -> "Block":
        return Block(name or self.name, self.regime, self.X[mask].reset_index(drop=True),
                    self.y[mask], self.group[mask], self.fold[mask], self.involved[mask],
                    self.execution[mask], self.scenario[mask], dict(self.meta),
                    {k: v[mask] for k, v in self.brut.items()})

    @staticmethod
    def concat(blocks: list["Block"], name: str) -> "Block":
        return Block(name, "+".join(sorted({b.regime for b in blocks})),
                    pd.concat([b.X for b in blocks], ignore_index=True),
                    *(np.concatenate([getattr(b, a) for b in blocks])
                      for a in ("y", "group", "fold", "involved", "execution", "scenario")),
                    {}, {k: np.concatenate([b.brut[k] for b in blocks])
                         for k in (set.intersection(*(set(b.brut) for b in blocks)) if blocks else set())})


def _octet(s: pd.Series) -> pd.Series:
    return pd.to_numeric(s.astype(str).str.rsplit(".", n=1).str[-1], errors="coerce").fillna(MISSING)


def _str(df: pd.DataFrame, c: str) -> np.ndarray:
    return df[c].fillna("").astype(str).to_numpy() if c in df else np.full(len(df), "", dtype=object)


def _folds_split(split: Path) -> tuple[dict[str, int], dict[int, int], pd.DataFrame]:
    s = pd.read_csv(split, dtype={"group": str}, keep_default_na=False)
    by_group = dict(zip(s["group"], s["fold"].astype(int)))
    by_block = {}
    for g, p in by_group.items():
        if g.startswith("pool-"):
            m = _ISO.search(g)
            if m:
                t = pd.Timestamp(m.group(1), tz="UTC").value // 1_000_000
                by_block[int(t // BLOCK_MS)] = p
    return by_group, by_block, s


def load_flows(batch: Path, name: str, regime: str, dset: str, split: Path | None = None,
                 involved: Path | None = None) -> Block:
    header = pd.read_csv(batch, nrows=0).columns
    v3 = not PRIVATE_COLUMNS & set(header)     # published file (opaque execution_id)
    feats = dataset_count(dset, v3)
    read = [c for c in feats if c not in J0_EXTRA] + ["bidirectional_duration_ms", "bidirectional_packets"]
    if dset == "J0":
        read += ["src_ip", "dst_ip", "src_port", "dst_port"]
    and_ = ["class", "execution_id", "scenario", "transit",
          "bidirectional_first_seen_ms"] + ([] if v3 else ["capture_file", "id"])
    for c in ("involves_actor", "bidirectional_last_seen_ms"):
        if c in header:
            and_.append(c)
    missing = [c for c in read if c not in header]
    if missing:
        raise SystemExit(f"{batch.name}: missing columns {missing[:5]}")
    df = pd.read_csv(batch, usecols=sorted(c for c in set(read + and_) if c in header),
                     keep_default_na=False, low_memory=False,
                     dtype={c: str for c in ("class", "execution_id", "scenario", "transit",
                                             "capture_file", "involves_actor", "src_ip", "dst_ip")})
    if involved is not None:
        imp = pd.read_csv(involved, keep_default_na=False, dtype=str)
        if len(imp) != len(df) or not (imp["id"].to_numpy() == df["id"].astype(str).to_numpy()).all():
            raise SystemExit(f"{involved.name} misaligned with {batch.name}")
        df["involves_actor"] = imp["involves_actor"].to_numpy()
    if split is not None:
        by_group, _, s = _folds_split(split)
        if v3:
            aligned = len(s) == len(df) and (s["row"].astype(int).to_numpy() == np.arange(len(df))).all()
        else:
            aligned = len(s) == len(df) and (s["id"].astype(str).to_numpy() == df["id"].astype(str).to_numpy()).all()
        if not aligned:
            raise SystemExit(f"{split.name} misaligned with {batch.name}")
        df["_group"], df["_fold"] = s["group"].to_numpy(), s["fold"].astype(int).to_numpy()
    else:
        ts = pd.to_numeric(df["bidirectional_first_seen_ms"], errors="coerce").fillna(0)
        df["_group"] = np.where(df["execution_id"] != "", df["execution_id"],
                                 "pool-" + (ts // BLOCK_MS).astype(int).astype(str))
        df["_fold"] = -1
    for c in ("execution_id", "scenario", "transit"):
        if c not in df:
            df[c] = ""
    guard = df["class"].isin(CLASSES) & df["transit"].astype(str).isin(["0", ""])
    df = df[guard].reset_index(drop=True)
    X = pd.DataFrame(index=df.index)
    for c in feats:
        if c in ("src_ip_octet", "dst_ip_octet"):
            X[c] = _octet(df[c.replace("_octet", "")])
        else:
            X[c] = pd.to_numeric(df[c], errors="coerce").fillna(MISSING)
    duration = pd.to_numeric(df["bidirectional_duration_ms"], errors="coerce").to_numpy()
    start = pd.to_numeric(df["bidirectional_first_seen_ms"], errors="coerce").to_numpy(dtype=float)
    end = (pd.to_numeric(df["bidirectional_last_seen_ms"], errors="coerce").to_numpy(dtype=float)
           if "bidirectional_last_seen_ms" in df else start + np.nan_to_num(duration))
    b = Block(name, regime, X.astype("float32"), df["class"].to_numpy(), df["_group"].to_numpy(),
             df["_fold"].to_numpy(), _str(df, "involves_actor"), _str(df, "execution_id"),
             _str(df, "scenario"), {"source": str(batch), "dataset": dset, "level": "flows", "v3": v3},
             {"duration_ms": duration,
              "packets": pd.to_numeric(df["bidirectional_packets"], errors="coerce").to_numpy(),
              "t_start_ms": start, "t_end_ms": end})
    return _translate(b) if v3 else b


def load_windows(file: Path, name: str, regime: str, dset: str, split: Path | None = None,
                     k: int = 5) -> Block:
    header = pd.read_csv(file, nrows=0).columns
    v3 = not PRIVATE_COLUMNS & set(header)     # published file (opaque execution_id)
    feats = dataset_count(dset, v3)
    if "label_rule" not in header:
        raise SystemExit(f"{file.name}: windows not relabelled (label_windows.py)")
    and_ = ["start_ms", "class", "execution_id", "scenario", "involves_actor",
          "has_modbus", "label_rule"]
    df = pd.read_csv(file, usecols=feats + and_, keep_default_na=False, low_memory=False,
                     dtype={c: str for c in ("class", "execution_id", "scenario",
                                             "involves_actor", "label_rule")})
    guard = df["class"].isin(CLASSES) & (df["label_rule"] != "discarded")
    if dset in ("J4", "J5"):
        guard &= pd.to_numeric(df["has_modbus"], errors="coerce").fillna(0) == 1
    df = df[guard].reset_index(drop=True)
    block = (pd.to_numeric(df["start_ms"]) // BLOCK_MS).astype(int).to_numpy()
    eid = df["execution_id"].to_numpy()
    group = np.where(eid != "", eid, np.char.add("pool-", block.astype(str)))
    if split is not None:
        by_group, by_block, _ = _folds_split(split)
        fold = np.array([by_group.get(e, -2) if e else by_block.get(b, b % k)
                        for e, b in zip(eid, block)], dtype=int)
        if (fold == -2).any():
            missing = sorted(set(eid[fold == -2]))[:5]
            raise SystemExit(f"{file.name}: executions missing from the split: {missing}…")
    else:
        fold = np.full(len(df), -1, dtype=int)
    X = df[feats].apply(pd.to_numeric, errors="coerce").fillna(MISSING).astype("float32")
    start = pd.to_numeric(df["start_ms"], errors="coerce").to_numpy(dtype=float)
    b = Block(name, regime, X, df["class"].to_numpy(), group, fold, _str(df, "involves_actor"),
             eid.astype(object), _str(df, "scenario"),
             {"source": str(file), "dataset": dset, "level": "window", "v3": v3},
             {"t_start_ms": start, "t_end_ms": start + WINDOW_MS,
              "has_modbus": (pd.to_numeric(df["has_modbus"], errors="coerce").fillna(0) == 1).to_numpy()})
    return _translate(b) if v3 else b


PARTITION_DEFAULT = Path(__file__).resolve().parent / "v3" / "partition-pools.json"
POOL_BATCH = {"pool-P": "pool-P4.1", "pool-R": "pool-P6.0"}
ROLES = ("measure", "selection")


def block_of_group(group: np.ndarray) -> np.ndarray:
    """Hourly block of a pool row (group `pool-<block>`); -1 otherwise."""
    out = np.full(len(group), -1, dtype=np.int64)
    for i, g in enumerate(group):
        if isinstance(g, str) and g.startswith("pool-") and g[5:].isdigit():
            out[i] = int(g[5:])
    return out


@dataclass
class Sources:
    """Input paths (published dataset with folds/ and windows/)."""
    dataset: Path
    windows: Path
    quality: Path
    role: str = "measure"
    partition: Path | None = None
    blocks_read: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.v3 = (Path(self.dataset) / "folds").is_dir()
        if self.role not in ROLES:
            raise SystemExit(f"unknown role: {self.role}")
        self.roles, self.partition_sha256 = {}, ""
        if self.v3:
            self.quality = Path(self.dataset) / "folds"
            self.partition = Path(self.partition or PARTITION_DEFAULT)
            if not self.partition.exists():
                raise SystemExit(f"pool partition missing: {self.partition}")
            from pool_partition import load
            self.roles, self.partition_sha256 = load(self.partition)

    def _pool(self, b: "Block", name: str) -> "Block":
        if not self.v3:
            return b
        r = self.roles[POOL_BATCH[name]]
        blocks = block_of_group(b.group)
        guard = np.array([r.get(int(x)) == self.role for x in blocks], dtype=bool)
        self.blocks_read[name] = sorted({int(x) for x in blocks[guard]})
        out = b.sub(guard)
        out.meta.update(role=self.role, partition_sha256=self.partition_sha256,
                        rows_discarded_partition=int((~guard).sum()))
        return out

    def _find(self, name: str) -> Path:
        r = sorted(self.quality.rglob(name))
        if not r:
            raise SystemExit(f"not found under {self.quality} : {name}")
        return r[0]

    def _involved(self, batch: str) -> Path | None:
        """Optional per-batch file of the involves_actor label (older batches only)."""
        p = self.dataset / f"{batch}.involved.csv"
        return p if p.exists() else None

    def batches(self, dset: str) -> dict[str, Block]:
        """Batches P, R (with folds), pool-P, pool-R and P3.5 (without folds)."""
        d = self.dataset
        if self.v3:
            return self._batches_v3(dset)
        if LEVEL[dset] == "flows":
            return {
                "P": load_flows(d / "flows-P4.csv", "P", "P", dset, self._find("folds-P4.csv"),
                                  self._involved("batch-P4")),
                "R": load_flows(d / "flows-P6.0.csv", "R", "R", dset,
                                  self._find("folds-P6.0-paired.csv"), self._involved("batch-P6.0")),
                "pool-P": load_flows(d / "flows-pool-P4.1.csv", "pool-P", "P", dset),
                "pool-R": load_flows(d / "flows-pool-P6.0.csv", "pool-R", "R", dset),
                "P3.5": load_flows(d / "flows-P3.5.csv", "P3.5", "P", dset,
                                     involved=self._involved("batch-P3.5")),
            }
        f = self.windows
        return {
            "P": load_windows(f / "windows-batch-P4.label.csv.gz", "P", "P", dset,
                                  self._find("folds-P4.csv")),
            "R": load_windows(f / "windows-batch-P6.0.label.csv.gz", "R", "R", dset,
                                  self._find("folds-P6.0-paired.csv")),
            "pool-P": load_windows(f / "windows-pool-P4.1.label.csv.gz", "pool-P", "P", dset),
            "pool-R": load_windows(f / "windows-pool-P6.0.label.csv.gz", "pool-R", "R", dset),
            "P3.5": load_windows(f / "windows-batch-P3.5.label.csv.gz", "P3.5", "P", dset),
        }

    def _batches_v3(self, dset: str) -> dict[str, Block]:
        """Published batches; pools restricted to the measurement blocks of the partition."""
        d, f = Path(self.dataset), Path(self.windows)
        if LEVEL[dset] == "flows":
            out = {"P": load_flows(d / "flows-P4.csv", "P", "P", dset, self._find("folds-P4.csv")),
                   "R": load_flows(d / "flows-P6.0.csv", "R", "R", dset,
                                     self._find("folds-P6.0-paired.csv")),
                   "pool-P": load_flows(d / "flows-pool-P4.1.csv", "pool-P", "P", dset),
                   "pool-R": load_flows(d / "flows-pool-P6.0.csv", "pool-R", "R", dset),
                   "P3.5": load_flows(d / "flows-P3.5.csv", "P3.5", "P", dset)}
        else:
            out = {"P": load_windows(f / "windows-P4.csv.gz", "P", "P", dset, self._find("folds-P4.csv")),
                   "R": load_windows(f / "windows-P6.0.csv.gz", "R", "R", dset,
                                         self._find("folds-P6.0-paired.csv")),
                   "pool-P": load_windows(f / "windows-pool-P4.1.csv.gz", "pool-P", "P", dset),
                   "pool-R": load_windows(f / "windows-pool-P6.0.csv.gz", "pool-R", "R", dset),
                   "P3.5": load_windows(f / "windows-P3.5.csv.gz", "P3.5", "P", dset)}
        for name in POOL_BATCH:
            out[name] = self._pool(out[name], name)
        return out
