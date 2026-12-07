#!/usr/bin/env python3
"""SHA-256 manifest of the method freeze `methode-v1`: construction and verification.

The manifest fixes, by digest, what decides the results of the confirmation collection: the files
tracked by Git at the freeze commit and the serialized models.
"""
from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "methode-v1"
EXCLUDED_PREFIXES = ("docs/",)
EXCLUDED_FILES = {"protocol/manifeste-v1.sha256", "protocol/graine-v1.json"}
EXCLUDED_SUFFIXES = (".ots",)
FORBIDDEN = ("testbed/.env",)


def git(repo: Path, *args: str, binary: bool = False):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True)
    return r.stdout if binary else r.stdout.decode()


def excluded(fpath: str) -> bool:
    return (fpath.startswith(EXCLUDED_PREFIXES) or fpath in EXCLUDED_FILES
            or fpath.endswith(EXCLUDED_SUFFIXES))


def repo_objects(repo: Path, commit: str) -> dict[str, str]:
    """path -> sha256 of the Git content at the commit (blobs, symbolic links included)."""
    output = git(repo, "ls-tree", "-r", "-z", "--full-tree", commit, binary=True)
    out = {}
    for ent in output.split(b"\0"):
        if not ent:
            continue
        meta, fpath = ent.split(b"\t", 1)
        mode, typ, oid = meta.split()
        fpath = fpath.decode()
        if fpath in FORBIDDEN:
            raise SystemExit(f"STOP: {fpath} is tracked by Git; it must not be (secret)")
        if typ != b"blob" or excluded(fpath):
            continue
        out[fpath] = hashlib.sha256(git(repo, "cat-file", "blob", oid.decode(), binary=True)).hexdigest()
    return out


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def objects_external(roots: list[Path]) -> dict[str, str]:
    out = {}
    for r in roots:
        if not r.is_dir():
            raise SystemExit(f"STOP: external root missing: {r}")
        files = sorted(p for p in r.rglob("*") if p.is_file())
        if not files:
            raise SystemExit(f"STOP: external root empty: {r}")
        for p in files:
            out[f"externe:{r.name}/{p.relative_to(r).as_posix()}"] = sha256_file(p)
    return out


def objects_images(images: list[str], inspect=None) -> dict[str, str]:
    inspect = inspect or (lambda n: subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", n],
        capture_output=True, text=True, check=True).stdout.strip())
    out = {}
    for n in images:
        i = inspect(n)
        if not i.startswith("sha256:") or len(i) != 71:
            raise SystemExit(f"STOP: unexpected image identifier for {n} : {i!r}")
        out[f"docker:{n}"] = i[len("sha256:"):]
    return out


def build(repo: Path, commit: str, external: list[Path], images: list[str],
               inspect=None, now: str | None = None) -> str:
    rev = git(repo, "rev-parse", f"{commit}^{{commit}}").strip()
    objects = {**repo_objects(repo, commit), **objects_external(external),
              **objects_images(images, inspect)}
    header = [f"# manifeste {VERSION}",
            f"# commit-source {rev}",
            f"# construit {now or datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
            f"# objets {len(objects)} (depot sans docs/, externes {len(external)}, images {len(images)})"]
    return "\n".join(header + [f"{h}  {c}" for c, h in sorted(objects.items())]) + "\n"


def read(text: str) -> dict[str, str]:
    out = {}
    for l in text.splitlines():
        if not l or l.startswith("#"):
            continue
        h, c = l.split("  ", 1)
        if len(h) != 64 or c in out:
            raise SystemExit(f"STOP: invalid or duplicate manifest line: {l!r}")
        out[c] = h
    return out


def compare(expected: dict[str, str], seen: dict[str, str]) -> dict:
    missing = sorted(set(expected) - set(seen))
    added = sorted(set(seen) - set(expected))
    different = sorted(c for c in set(expected) & set(seen) if expected[c] != seen[c])
    return {"objets": len(expected), "manquants": missing, "ajoutes": added,
            "differents": different, "conforme": not (missing or added or different)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    for n in ("construire", "verifier"):
        p = sp.add_parser(n)
        p.add_argument("--repo", type=Path, default=Path("."))
        p.add_argument("--commit", default="HEAD")
        p.add_argument("--external", type=Path, action="append", default=[])
        p.add_argument("--image", action="append", default=[])
    sp.choices["construire"].add_argument("--output", type=Path, required=True)
    sp.choices["verifier"].add_argument("--manifest", type=Path, required=True)
    o = ap.parse_args()
    if o.cmd == "construire":
        t = build(o.repo, o.commit, o.external, o.image)
        o.output.write_text(t, encoding="utf-8", newline="\n")
        print(f"{o.output} : {len(read(t))} objets, sha256 {hashlib.sha256(t.encode()).hexdigest()}")
        return
    expected = read(o.manifest.read_text(encoding="utf-8"))
    seen = {**repo_objects(o.repo, o.commit), **objects_external(o.external), **objects_images(o.image)}
    families = {"depot"} | ({"externe"} if o.external else set()) | ({"docker"} if o.image else set())
    fam = lambda c: c.split(":", 1)[0] if c.startswith(("externe:", "docker:")) else "depot"
    expected = {c: h for c, h in expected.items() if fam(c) in families}
    r = compare(expected, seen)
    print(("MANIFEST COMPLIANT" if r["conforme"] else "MANIFEST NOT COMPLIANT")
          + f" ({r['objets']} objects; missing {len(r['manquants'])}, added {len(r['ajoutes'])},"
          f" different {len(r['differents'])})")
    for k in ("manquants", "ajoutes", "differents"):
        for c in r[k][:20]:
            print(f"  {k} : {c}")
    sys.exit(0 if r["conforme"] else 1)


if __name__ == "__main__":
    main()
