#!/usr/bin/env python3
"""Opaque execution identifiers and private correspondence table.

A public identifier has the form `<prefix>-<8 random hex>`: the prefix names the collection and
nothing in the identifier reveals the scenario.
"""
from __future__ import annotations

import csv
import re
import secrets
from pathlib import Path

COLUMNS = ("identifiant", "collecte", "scenario", "variante", "niveau", "regime", "ordre")
MOTIF_PREFIX = re.compile(r"^[a-z0-9]{2,8}$")
MOTIF = re.compile(r"^(?P<prefixe>[a-z0-9]{2,8})-(?P<suffixe>[0-9a-f]{8})$")
_TELLING = re.compile(r"(?i)(^|[^0-9a-f])([bcdx][0-9]|n[123]|ce|reuse|intrus|chg)")


class IdentifierError(ValueError):
    pass


def new(prefix: str, existing: set[str], draw=secrets.token_hex) -> str:
    """New opaque identifier for the collection `prefixe`."""
    if not MOTIF_PREFIX.match(prefix):
        raise IdentifierError(f"invalid collection prefix: {prefix!r}")
    for _ in range(1000):
        ident = f"{prefix}-{draw(4)}"
        if ident not in existing:
            return ident
    raise IdentifierError("could not draw a new identifier")


def is_opaque(ident: str) -> bool:
    """Expected form and no revealing fragment outside the hexadecimal suffix."""
    m = MOTIF.match(ident)
    return bool(m) and not _TELLING.search(m.group("prefixe"))


class Table:
    """Private table identifier -> scenario (CSV)."""

    def __init__(self, fpath: Path) -> None:
        self.fpath = Path(fpath)

    def read(self) -> list[dict]:
        if not self.fpath.exists():
            return []
        with self.fpath.open(encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))

    def write(self, lines: list[dict]) -> None:
        ids = [l["identifiant"] for l in lines]
        if len(ids) != len(set(ids)):
            raise IdentifierError("duplicate identifier in the table")
        for l in lines:
            if not is_opaque(l["identifiant"]):
                raise IdentifierError(f"identifier is not opaque: {l['identifiant']}")
        self.fpath.parent.mkdir(parents=True, exist_ok=True)
        with self.fpath.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=COLUMNS)
            w.writeheader()
            for l in lines:
                w.writerow({c: l.get(c, "") for c in COLUMNS})

    def assign(self, prefix: str, lines: list[dict], draw=secrets.token_hex) -> list[dict]:
        """Assigns an opaque identifier to each row, appends them to the table and returns the completed rows."""
        table = self.read()
        existing = {l["identifiant"] for l in table}
        output = []
        for l in lines:
            ident = new(prefix, existing, draw)
            existing.add(ident)
            output.append({**{c: "" for c in COLUMNS}, **l, "identifiant": ident,
                           "collecte": prefix})
        self.write(table + output)
        return output
