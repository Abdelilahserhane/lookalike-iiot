#!/usr/bin/env python3
"""Change tickets and context journal of the v3 collection.

A ticket declares a change: workstation, target, nature, expected object, effect envelope (quantity,
bounds, delay) and time window. Real tickets and decoys share the same public schema.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = ("ticket_id", "emis_le", "approbateur", "operateur", "poste", "cible", "nature",
          "objet_attendu", "enveloppe", "fenetre")
FIELDS_ENVELOPE = ("grandeur", "bornes", "delai_s")
KEYS_FORBIDDEN = {"execution_id", "scenario", "variante", "niveau", "difficulty", "paire",
                   "reutilise", "leurre", "regime", "classe", "jumeau_de"}

WORKSTATIONS = {"ews", "hmi", "iiot"}
NATURES = {"programme", "consigne", "arret_reprise", "ajout_equipement",
           "remplacement_equipement", "mise_a_jour_image", "lecture_diagnostic"}

WINDOW_ADVANCE_MIN = (5, 30)
WINDOW_DURATION_MIN = (60, 180)
EMISSION_ADVANCE_H = (2, 30)
RATE_DECOYS = 0.10


class TicketError(ValueError):
    pass



def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_iso(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))



def pseudonyms(prefix: str, role: str, n: int = 3) -> list[str]:
    """n stable pseudonyms for a collection, derived from the collection prefix (neutral, identical for B and D)."""
    return [f"{role[:3]}-{hashlib.sha256(f'{prefix}|{role}|{i}'.encode()).hexdigest()[:6]}"
            for i in range(n)]



def build(*, workstation: str, target: str, nature: str, object_expected: dict, envelope: dict,
               t_action: datetime, rng: random.Random, prefix: str) -> dict:
    """Public ticket for an act planned at `t_action` (UTC). Does not write it."""
    start = t_action - timedelta(minutes=rng.uniform(*WINDOW_ADVANCE_MIN))
    end = start + timedelta(minutes=rng.uniform(*WINDOW_DURATION_MIN))
    issued = start - timedelta(hours=rng.uniform(*EMISSION_ADVANCE_H))
    t = {
        "ticket_id": str(uuid.uuid4()),
        "emis_le": iso(issued),
        "approbateur": rng.choice(pseudonyms(prefix, "approbateur")),
        "operateur": rng.choice(pseudonyms(prefix, "operateur")),
        "poste": workstation,
        "cible": target,
        "nature": nature,
        "objet_attendu": object_expected,
        "enveloppe": envelope,
        "fenetre": {"debut": iso(start), "fin": iso(end)},
    }
    validate(t)
    return t


def validate(t: dict) -> None:
    """Complete and opaque schema, otherwise a ticket error."""
    missing = [c for c in SCHEMA if c not in t or t[c] in (None, "", {}, [])]
    if missing:
        raise TicketError(f"missing fields: {missing}")
    extra = set(t) - set(SCHEMA)
    if extra:
        raise TicketError(f"fields outside the schema: {sorted(extra)}")
    try:
        uuid.UUID(t["ticket_id"], version=4)
    except ValueError as e:
        raise TicketError(f"ticket_id non UUID4 : {t['ticket_id']}") from e
    if t["poste"] not in WORKSTATIONS:
        raise TicketError(f"unknown workstation: {t['poste']}")
    if t["nature"] not in NATURES:
        raise TicketError(f"unknown nature: {t['nature']}")
    env = t["enveloppe"]
    if not isinstance(env, dict) or any(k not in env for k in FIELDS_ENVELOPE):
        raise TicketError(f"incomplete envelope (expected {FIELDS_ENVELOPE}) : {env}")
    b = env["bornes"]
    if not (isinstance(b, (list, tuple)) and len(b) == 2) and not isinstance(b, dict):
        raise TicketError(f"bounds: [min, max] or a dict per quantity expected: {b}")
    f = t["fenetre"]
    d, fi, e = read_iso(f["debut"]), read_iso(f["fin"]), read_iso(t["emis_le"])
    if not e <= d < fi:
        raise TicketError("expected order: emis_le <= debut < fin")
    forbidden = _keys(t) & KEYS_FORBIDDEN
    if forbidden:
        raise TicketError(f"keys forbidden in a public ticket: {sorted(forbidden)}")


def _keys(o) -> set[str]:
    if isinstance(o, dict):
        return set(o) | set().union(*(_keys(v) for v in o.values()))
    if isinstance(o, (list, tuple)):
        return set().union(*(_keys(v) for v in o)) if o else set()
    return set()


def object_program(fpath: Path, **expected) -> dict:
    """Expected object of an upload: SHA-256 digest of the program + parameters."""
    return {"sha256": hashlib.sha256(Path(fpath).read_bytes()).hexdigest(), **expected}



class Collection:
    """Root of a collection: public context journal and private journals."""

    def __init__(self, root: Path, prefix: str) -> None:
        self.root, self.prefix = Path(root), prefix
        self.public = self.root / "contexte" / "journal.jsonl"
        self.tickets = self.root / "prive" / "tickets.jsonl"
        self.links = self.root / "prive" / "liens.jsonl"

    @staticmethod
    def _add(fpath: Path, rec: dict) -> None:
        fpath.parent.mkdir(parents=True, exist_ok=True)
        with fpath.open("a", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.write(json.dumps(rec, ensure_ascii=False, sort_keys=False) + "\n")
            fcntl.flock(f, fcntl.LOCK_UN)

    @staticmethod
    def _read(fpath: Path) -> list[dict]:
        if not fpath.exists():
            return []
        return [json.loads(l) for l in fpath.read_text(encoding="utf-8").splitlines() if l.strip()]

    def emit(self, ticket: dict, *, execution_id: str | None, pair: int, variant: str,
                regime: str, decoy: bool = False) -> dict:
        """Records a ticket: public (schema only) + private (link). A decoy has no execution; a real ticket has one."""
        validate(ticket)
        if decoy == (execution_id is not None):
            raise TicketError("a decoy has no execution; a real ticket has one")
        if any(t["ticket_id"] == ticket["ticket_id"] for t in self._read(self.tickets)):
            raise TicketError(f"ticket_id already issued: {ticket['ticket_id']}")
        self._add(self.public, {c: ticket[c] for c in SCHEMA})
        self._add(self.tickets, {"ticket_id": ticket["ticket_id"],
                                     "execution_id": execution_id, "paire": pair,
                                     "variante": variant, "regime": regime, "leurre": decoy,
                                     "fenetre": ticket["fenetre"]})
        return ticket

    def ticket_open(self, *, pair: int, variant: str, regime: str, t: datetime,
                      exclude: set[str] = frozenset()) -> dict | None:
        """REAL ticket (not a decoy) of a B with the same pair, variant and regime whose window contains `t`; most recent first; None if none."""
        cand = [r for r in self._read(self.tickets)
                if not r["leurre"] and r["paire"] == pair and r["variante"] == variant
                and r["regime"] == regime and r["ticket_id"] not in exclude
                and read_iso(r["fenetre"]["debut"]) <= t <= read_iso(r["fenetre"]["fin"])]
        cand.sort(key=lambda r: r["fenetre"]["debut"], reverse=True)
        return cand[0] if cand else None

    def link_ticket(self, *, execution_id: str, ticket_id: str, t: datetime) -> dict:
        """Links an n3/CE execution to the real ticket used (private truth)."""
        r = next((r for r in self._read(self.tickets) if r["ticket_id"] == ticket_id), None)
        if r is None:
            raise TicketError(f"unknown ticket: {ticket_id}")
        if r["leurre"]:
            raise TicketError(f"decoy ticket, no originating B: {ticket_id}")
        if not read_iso(r["fenetre"]["debut"]) <= t <= read_iso(r["fenetre"]["fin"]):
            raise TicketError(f"outside window of ticket {ticket_id} : {iso(t)}")
        link = {"execution_id": execution_id, "ticket_id": ticket_id,
                "execution_b": r["execution_id"], "paire": r["paire"], "variante": r["variante"]}
        self._add(self.links, link)
        return link

    def ticket_public(self, ticket_id: str) -> dict | None:
        return next((t for t in self._read(self.public) if t["ticket_id"] == ticket_id), None)


def check(collection: Collection) -> dict:
    """Check of the context modality of a collection."""
    pub = Collection._read(collection.public)
    private = Collection._read(collection.tickets)
    links = Collection._read(collection.links)
    errors = []
    for t in pub:
        try:
            validate(t)
        except TicketError as e:
            errors.append(f"{t.get('ticket_id')}: {e}")
    ids = [t["ticket_id"] for t in pub]
    if len(ids) != len(set(ids)):
        errors.append("duplicate ticket_id in the public journal")
    if set(ids) != {r["ticket_id"] for r in private}:
        errors.append("public and private journals disagree")
    real = {r["ticket_id"] for r in private if not r["leurre"]}
    for l in links:
        if l["ticket_id"] not in real:
            errors.append(f"link to a non-real ticket: {l}")
    n_decoys = sum(r["leurre"] for r in private)
    return {"tickets": len(pub), "leurres": n_decoys,
            "taux_leurres": round(n_decoys / len(pub), 3) if pub else 0.0,
            "liens": len(links), "schema_complet": 0 if errors else len(pub),
            "conforme": not errors, "erreurs": errors}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Check of the context journal of a collection")
    ap.add_argument("root", type=Path)
    ap.add_argument("--prefix", default="")
    a = ap.parse_args()
    print(json.dumps(check(Collection(a.root, a.prefix)), ensure_ascii=False, indent=2))
