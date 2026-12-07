#!/usr/bin/env python3
"""Generator of the v3 confirmation collection plan.

FIXED and REPLAYABLE plan, drawn from a seed published after the method freeze:
seed = SHA-256(manifest bytes || hash of the first Bitcoin block after the timestamp).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import identifiers as idf

COMPOSITION = HERE.parent / "plans" / "v3" / "composition.yaml"
PROFILES_NETEM = ["nominal", "degrade", "perte_forte"]
WEIGHTS_NETEM = [0.5, 0.3, 0.2]
SLOTS = [("matin", 7.0), ("jour", 12.0), ("soir", 19.0), ("creux", 3.0)]
ATK_RANGE = (100, 199)

COLUMNS = ["ordre", "identifiant", "segment", "regime", "bloc", "scenario", "classe", "paire",
            "variante", "niveau", "forme", "acteur", "ticket", "source_b", "sim_seed", "atk_ip",
            "pre_s", "post_s", "maintien_s", "creneau", "tod_h", "profil_netem",
            "amplitude_eng", "surcharge", "duree_s", "decalage_s",
            "cadence_hmi_ms", "cadence_opcua_s"]



def seed_freeze(manifest: bytes, block_hash: str) -> str:
    """SHA-256(manifest || block hash, lowercase ASCII hexadecimal) in hexadecimal."""
    h = block_hash.strip().lower()
    if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
        raise ValueError("expected block hash: 64 hexadecimal characters")
    return hashlib.sha256(manifest + h.encode("ascii")).hexdigest()


def load_composition(fpath: Path = COMPOSITION) -> dict:
    return yaml.safe_load(Path(fpath).read_text(encoding="utf-8"))



def _row(block, scenario, cls, pair="", variant="", level="", form="", actor="",
           ticket="aucun"):
    return {"bloc": block, "scenario": scenario, "classe": cls, "paire": pair,
            "variante": variant, "niveau": level, "forme": form, "acteur": actor,
            "ticket": ticket, "source_b": None}


def executions_regime(comp: dict) -> list[dict]:
    """All executions of ONE regime, without order or draw."""
    out, b = [], comp["blocs"]
    for pair, actors in sorted(comp["paires"].items()):
        n_count = {**b["B"]["variantes"], **b["B"].get("par_paire", {}).get(pair, {})}
        for v in sorted(n_count):
            out += [_row("B", f"B{pair}", "legit_change", pair, v, actor=actors["b"],
                           ticket="genere") for _ in range(n_count[v])]
    for lvl in ("n1", "n2"):
        for pair in b[lvl]["paires"]:
            for i in range(b[lvl]["n"]):
                v = "abc"[i % 3] if pair == 1 else ""
                out.append(_row(lvl, f"D{pair}", "disguised_attack", pair, v, lvl,
                                  actor=comp["paires"][pair][lvl]))
    for pair, actors in sorted(comp["paires"].items()):
        shapes = b["n3"].get("formes", {}).get(pair, [""] * 8)
        variants = [v for v in sorted(b["n3"]["variantes"]) for _ in range(b["n3"]["variantes"][v])]
        for v, f in zip(variants, shapes):
            out.append(_row("n3", f"D{pair}", "disguised_attack", pair, v, "n3", f,
                              actors["b"], "fenetre_b"))
    for pair in b["CE"]["paires"]:
        out += [_row("CE", f"CE{pair}", "disguised_attack", pair, "", "ce",
                       actor=comp["paires"][pair]["b"], ticket="fenetre_b")
                for _ in range(b["CE"]["n"])]
    pl = b["post_long"]
    for v in sorted(pl["B2"]):
        out += [_row("post_long", "B2", "legit_change", 2, v, actor=comp["paires"][2]["b"],
                       ticket="genere") for _ in range(pl["B2"][v])]
    for v in sorted(pl["D2_n3"]):
        out += [_row("post_long", "D2", "disguised_attack", 2, v, "n3",
                       actor=comp["paires"][2]["b"], ticket="fenetre_b")
                for _ in range(pl["D2_n3"][v])]
    for s in b["C"]["scenarios"]:
        out += [_row("C", s, "attack", actor="atk") for _ in range(b["C"]["n"])]
    if comp.get("aveugle"):
        out += [_row("aveugle", f"X{i:02d}", "", actor="") for i in range(1, 7)]
    return out


def match(lines: list[dict], rng: random.Random) -> list[list[dict]]:
    """Scheduling units: [B, D] (D using the ticket of B) or [x] alone."""
    sources = defaultdict(list)
    for l in lines:
        if l["bloc"] == "B":
            sources[(l["paire"], l["variante"])].append(l)
    for k in sorted(sources):
        rng.shuffle(sources[k])
    units, served = [], set()
    requesters = [l for l in lines if l["ticket"] == "fenetre_b"]
    requesters.sort(key=lambda l: (l["bloc"] == "CE", l["paire"], l["variante"]))
    for d in requesters:
        if d["bloc"] == "CE":
            keys = [k for k in sorted(sources) if k[0] == d["paire"] and sources[k]]
            if not keys:
                raise ValueError(f"no more B ticket for CE pair {d['paire']}")
            k = rng.choice(keys)
            d["variante"] = k[1]
        else:
            k = (d["paire"], d["variante"])
            if not sources[k]:
                raise ValueError(f"no more B ticket for {d['scenario']} variant {k[1]}")
        b = sources[k].pop()
        d["source_b"] = id(b)
        served.add(id(b))
        units.append([b, d])
    units += [[l] for l in lines if l["ticket"] != "fenetre_b" and id(l) not in served]
    return units


def _key_stratum(u: list[dict]) -> tuple:
    d = u[-1]
    return (d["bloc"], d["scenario"], d["variante"], d["niveau"], d["forme"])


def split_in_two(units: list[list[dict]], rng: random.Random) -> tuple[list, list]:
    """Two stratified halves (block, scenario, variant, level, form), filled alternately."""
    strata = defaultdict(list)
    for u in units:
        strata[_key_stratum(u)].append(u)
    a, b = [], []
    for k in sorted(strata, key=str):
        s = strata[k]
        rng.shuffle(s)
        a_first = len(a) < len(b) or (len(a) == len(b) and rng.random() < 0.5)
        first, second = (a, b) if a_first else (b, a)
        for i, u in enumerate(s):
            (first if i % 2 == 0 else second).append(u)
    return a, b



def build(comp: dict, seed: str, prefix: str) -> list[dict]:
    rng = random.Random(int(seed, 16))
    halves = {}
    for regime in comp["regimes"]:
        halves[regime] = list(split_in_two(match(executions_regime(comp), rng), rng))
    n_norm = comp["normal"]["blocs_par_regime"] // 2
    plan = []
    for seg, regime in enumerate(comp["segments"], 1):
        units = halves[regime].pop(0)
        rng.shuffle(units)
        cuts = sorted(rng.sample(range(1, len(units)), n_norm - 1))
        normal = lambda: {**_row("normal", "normal", "normal"), "duree_s": comp["normal"]["duree_s"]}
        ranks = [normal()]
        for i, u in enumerate(units):
            if i in cuts:
                ranks.append(normal())
            ranks += u
        models = [(l["paire"], l["variante"]) for l in ranks if l["ticket"] == "genere"]
        n_tickets = len(models)
        n_decoys = round(n_tickets * comp["leurres"]["taux"])
        normals = [i for i, l in enumerate(ranks) if l["bloc"] == "normal"]
        places = defaultdict(list)
        for _ in range(n_decoys):
            places[rng.choice(normals)].append(None)
        final = []
        for i, l in enumerate(ranks):
            l.update(segment=seg, regime=regime)
            final.append(l)
            for _ in places.get(i, []):
                pair, variant = rng.choice(models)
                lr = _row("leurre", "", "", pair, variant,
                            actor=comp["paires"][pair]["b"], ticket="leurre")
                lr.update(segment=seg, regime=regime,
                          decalage_s=round(rng.uniform(*comp["leurres"]["decalage_s"])))
                final.append(lr)
        plan += final
    draw_conditions(plan, comp, rng)
    assign_identifiers(plan, prefix, rng)
    draw_cadences(plan, comp, random.Random(f"cadences:{seed}"))
    for i, l in enumerate(plan, 1):
        l["ordre"] = i
    return plan


def round_(x: float, n: int):
    """Rounding to n decimals; integer for n = 0."""
    return int(round(x)) if int(n) == 0 else round(x, int(n))


def draw_conditions(plan: list[dict], comp: dict, rng: random.Random) -> None:
    d, high_volume = comp["durees"], comp.get("volume_eleve", {})
    for i, l in enumerate(plan):
        if l["bloc"] in ("normal", "leurre"):
            continue
        l["sim_seed"] = f"{rng.getrandbits(32):#010x}"
        l["atk_ip"] = f"172.30.20.{rng.randint(*ATK_RANGE)}" if l["acteur"] == "atk" else ""
        l["pre_s"] = round(rng.uniform(*d["pre"]))
        v = high_volume.get(l["scenario"], {})
        l["post_s"] = d["post_long"] if l["bloc"] == "post_long" else \
            v.get("post", round(rng.uniform(*d["post"])))
        l["maintien_s"] = d["maintien_b"] if l["classe"] == "legit_change" else 0
        l["creneau"], l["tod_h"] = SLOTS[rng.randrange(len(SLOTS))]
        l["profil_netem"] = rng.choices(PROFILES_NETEM, weights=WEIGHTS_NETEM, k=1)[0]
        amp = None
        if l["paire"] == 2 and l["bloc"] != "CE":
            amp = comp["amplitude"]["B2" if l["classe"] == "legit_change" else "D2"]
        l["amplitude_eng"] = round_(rng.uniform(*amp), comp["amplitude"].get("arrondi", 1)) \
            if amp else ""
        l["surcharge"] = ";".join(f"{k}={x}" for k, x in v.get("surcharge", {}).items())


def _grille(bounds: list, rng: random.Random) -> float:
    lo, hi, step = bounds
    n = round((hi - lo) / step)
    return round(lo + step * rng.randint(0, n), 6)


def draw_cadences(plan: list[dict], comp: dict, rng: random.Random) -> None:
    """Polling periods (HMI in ms, OPC UA gateway in s) per normal block."""
    cad = comp.get("cadences")
    if not cad:
        return
    for l in plan:
        if l["bloc"] == "normal":
            l["cadence_hmi_ms"] = int(_grille(cad["hmi_ms"], rng))
            l["cadence_opcua_s"] = round(_grille(cad["opcua_s"], rng), 1)


def assign_identifiers(plan: list[dict], prefix: str, rng: random.Random) -> None:
    seen, by_object = set(), {}
    for l in plan:
        if l["bloc"] == "leurre":
            continue
        l["identifiant"] = idf.new(prefix, seen,
                                       draw=lambda n: f"{rng.getrandbits(8 * n):0{2 * n}x}")
        seen.add(l["identifiant"])
        by_object[id(l)] = l["identifiant"]
    for l in plan:
        l["source_b"] = by_object[l["source_b"]] if l.get("source_b") else ""



def check(plan: list[dict], comp: dict) -> dict:
    errors = []
    expected = Counter()
    for regime in comp["regimes"]:
        for l in executions_regime(comp):
            expected[(regime, l["bloc"], l["scenario"], l["niveau"], l["forme"])] += 1
    obtained = Counter((l["regime"], l["bloc"], l["scenario"], l["niveau"], l["forme"])
                     for l in plan if l["bloc"] not in ("normal", "leurre"))
    if expected != obtained:
        errors.append(f"counts: {dict((expected - obtained) + (obtained - expected))}")
    segs = [l["regime"] for l in plan]
    order_segs = [s for i, s in enumerate(segs) if i == 0 or plan[i - 1]["segment"] != plan[i]["segment"]]
    if order_segs != comp["segments"]:
        errors.append(f"segments : {order_segs}")
    for seg in range(1, len(comp["segments"]) + 1):
        ls = [l for l in plan if l["segment"] == seg]
        if ls[0]["bloc"] != "normal":
            errors.append(f"segment {seg} does not open on a normal block")
        n = sum(l["bloc"] == "normal" for l in ls)
        if n != comp["normal"]["blocs_par_regime"] // 2:
            errors.append(f"segment {seg} : {n} normal blocks")
    real = [l for l in plan if l["bloc"] not in ("normal", "leurre")]
    precedent = {}
    prev = None
    for l in plan:
        if l["bloc"] in ("normal", "leurre"):
            continue
        precedent[l["identifiant"]] = prev
        prev = l
    by_id = {l["identifiant"]: l for l in real}
    sources = Counter()
    for l in real:
        if l["ticket"] != "fenetre_b":
            continue
        b = by_id.get(l["source_b"])
        if b is None or precedent[l["identifiant"]] is not b:
            errors.append(f"{l['identifiant']} does not follow its source")
            continue
        if b["bloc"] != "B" or b["paire"] != l["paire"] or b["segment"] != l["segment"] \
                or b["variante"] != l["variante"]:
            errors.append(f"{l['identifiant']} : source incompatible")
        sources[b["identifiant"]] += 1
    if any(n > 1 for n in sources.values()):
        errors.append("source ticket used several times")
    ids = [l["identifiant"] for l in real]
    if len(ids) != len(set(ids)) or not all(idf.is_opaque(i) for i in ids):
        errors.append("duplicate or non-opaque identifiers")
    cad = comp.get("cadences")
    if cad:
        for l in plan:
            if l["bloc"] != "normal":
                continue
            h, o = l.get("cadence_hmi_ms"), l.get("cadence_opcua_s")
            if h is None or o is None or not (cad["hmi_ms"][0] <= h <= cad["hmi_ms"][1]) \
                    or not (cad["opcua_s"][0] <= o <= cad["opcua_s"][1]):
                errors.append(f"{l['identifiant']}: cadences missing or out of bounds")
    n_t = sum(l["ticket"] == "genere" for l in plan)
    n_l = sum(l["bloc"] == "leurre" for l in plan)
    return {"executions": len(real), "par_regime": dict(Counter(l["regime"] for l in real)),
            "blocs_normaux": sum(l["bloc"] == "normal" for l in plan),
            "tickets_b": n_t, "leurres": n_l, "n3_ce": sum(sources.values()),
            "conforme": not errors, "erreurs": errors}



def csv_text(plan: list[dict], header: str) -> str:
    f = io.StringIO()
    f.write(header)
    w = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for l in plan:
        w.writerow({c: ("" if l.get(c) is None else l.get(c, "")) for c in COLUMNS})
    return f.getvalue()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--seed", help="64 hex (trial, acceptance)")
    g.add_argument("--manifest", type=Path, help="freeze manifest (with --block)")
    ap.add_argument("--block", help="hash of the first Bitcoin block after the OTS confirmation")
    ap.add_argument("--composition", type=Path, default=COMPOSITION)
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--output", type=Path, required=True, help="PRIVATE folder")
    o = ap.parse_args()
    if o.manifest:
        if not o.block:
            ap.error("--block required with --manifest")
        seed = seed_freeze(o.manifest.read_bytes(), o.block)
    else:
        seed = o.seed.lower()
    comp = load_composition(o.composition)
    plan = build(comp, seed, o.prefix)
    ctl = check(plan, comp)
    comp_sha = hashlib.sha256(Path(o.composition).read_bytes()).hexdigest()
    header = (f"# plan v3 — graine={seed} prefixe={o.prefix} composition_sha256={comp_sha}\n"
              f"# executions={ctl['executions']} blocs_normaux={ctl['blocs_normaux']} PRIVE\n")
    o.output.mkdir(parents=True, exist_ok=True)
    (o.output / "plan.csv").write_text(csv_text(plan, header), encoding="utf-8")
    meta = {"graine": seed, "prefixe": o.prefix, "composition_sha256": comp_sha,
            "manifeste": str(o.manifest) if o.manifest else None, "bloc": o.block,
            "controle": ctl}
    (o.output / "plan.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2),
                                             encoding="utf-8")
    idf.Table(o.output / "identifiants.csv").write(
        [{"identifiant": l["identifiant"], "collecte": o.prefix, "scenario": l["scenario"],
          "variante": l["variante"], "niveau": l["niveau"], "regime": l["regime"],
          "ordre": l["ordre"]} for l in plan if l["bloc"] not in ("normal", "leurre")])
    print(json.dumps(ctl, ensure_ascii=False, indent=2))
    if not ctl["conforme"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
