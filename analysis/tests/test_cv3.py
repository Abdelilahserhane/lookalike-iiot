"""Tests of the confirmation batch on fake data: segments, continuous extraction, iiot actor per execution, assembly, compliance check, EQ checks and publishable form."""
import csv
import gzip
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cv3_assemble as A
import cv3_extract as X
import label_flows as E
from test_flows import write_pcap
from test_modbus_parser import Conv, mbap

J0 = datetime(2026, 11, 18, 14, 0, 0, tzinfo=timezone.utc)


def z(t: datetime) -> str:
    return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_truth(d: Path, eid: str, intervals, start=None, end_ok=True, events=()):
    lines = []
    if start is not None:
        lines.append({"type": "event", "event": "execution_start", **start})
    for ev in events:
        lines.append({"type": "event", "event": ev})
    for phase, a, b, cls, extra in intervals:
        lines.append({"type": "interval", "phase": phase, "t_start": z(a), "t_end": z(b), "class": cls,
                       "execution_id": eid, **extra})
    if start is not None:
        lines.append({"type": "event", "event": "execution_end", "restauration_ok": end_ok})
    (d / f"{eid}.truth.jsonl").write_text("".join(json.dumps(l) + "\n" for l in lines), encoding="utf-8")


class Cuts(unittest.TestCase):
    def test_cut_in_normal_block_closest_to_midnight(self):
        t0 = J0.timestamp()
        midnight = datetime(2026, 11, 19, tzinfo=timezone.utc).timestamp()
        normals = [(midnight - 10 * 3600, midnight - 4 * 3600), (midnight + 2 * 3600, midnight + 8 * 3600)]
        c = X.cuts(t0, t0 + 2 * 86400, normals)
        self.assertEqual(len(c), 1)
        self.assertEqual(c[0], midnight + 2 * 3600 + X.MARGIN_START_S)
        for t in c:
            self.assertTrue(any(a + X.MARGIN_START_S <= t <= b - X.MARGIN_END_S for a, b in normals))

    def test_no_cut_without_close_normal_block(self):
        t0 = J0.timestamp()
        self.assertEqual(X.cuts(t0, t0 + 86400, []), [])
        far = [(t0 + 20 * 86400, t0 + 20 * 86400 + 6 * 3600)]
        self.assertEqual(X.cuts(t0, t0 + 86400, far), [])


class Segments(unittest.TestCase):
    def test_each_pcap_in_one_segment_and_gaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            truth, nas = tmp / "orch", tmp / "nas"
            truth.mkdir()
            t0 = J0 + timedelta(minutes=29)
            midnight = datetime(2026, 11, 19, tzinfo=timezone.utc)
            write_truth(truth, "cv3-00000001", [
                ("transition", midnight - timedelta(hours=1), midnight - timedelta(minutes=45), "transition", {"scenario": "normal"}),
                ("normal", midnight - timedelta(minutes=45), midnight + timedelta(hours=5), "normal", {"scenario": "normal"})])
            write_truth(truth, "cv3-00000002", [("active", t0, t0 + timedelta(minutes=5), "legit_change", {})])
            write_truth(truth, "cv3-00000003", [("post", midnight + timedelta(hours=20), midnight + timedelta(hours=21), "normal", {})])
            lines = ["date_copie_utc,fichier,categorie,taille_octets,sha256"]
            t = t0 - timedelta(seconds=100)
            end = midnight + timedelta(hours=21)
            n = 0
            while t <= end:
                if not (midnight + timedelta(hours=10) < t < midnight + timedelta(hours=11)):
                    name = f"field_{t:%Y%m%dT%H%M%S}Z.pcap"
                    lines.append(f"x,{name},captures,10,{'a' * 64}")
                    n += 1
                t += timedelta(seconds=307)
            nas.mkdir()
            (nas / "manifest.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
            r = X.segments(truth, nas, [nas / "manifest.csv"], zones=("field",))
            self.assertEqual(len(r["cuts"]), 1)
            segs = r["zones"]["field"]
            self.assertEqual(len(segs), 2)
            names = [Path(p).name for s in segs for p, _, _ in s["files"]]
            self.assertEqual(len(names), len(set(names)))
            self.assertEqual(len(names), n)
            self.assertEqual(len(r["gaps"]["field"]), 1)
            self.assertIn("/captures/2026-11-18/", segs[0]["files"][0][0])


def persistent_traffic(t0: float, duration_s: float, step_s: float = 5.0):
    c = Conv("172.30.20.21", 40001, t0).handshake()
    k = 1
    while c.t < t0 + duration_s:
        c.cli(mbap(k, struct.pack("!BHH", 3, 1024, 2)))
        c.srv(mbap(k, struct.pack("!BBHH", 3, 4, 800, 1200)))
        c.t += step_s
        k += 1
    return c.pk


class Extraction(unittest.TestCase):
    def test_modbus_continuous_across_segments_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            nas, output = tmp / "nas", tmp / "ext"
            nas.mkdir()
            t0 = J0.timestamp()
            pk = sorted(persistent_traffic(t0 + 1, 4 * 307 - 10), key=lambda x: x[0])
            files = []
            for i in range(4):
                a = t0 + i * 307
                name = f"supervision_{datetime.fromtimestamp(a, timezone.utc):%Y%m%dT%H%M%S}Z.pcap"
                f = write_pcap(nas / name, [p for p in pk if a <= p[0] < a + 307])
                files.append([str(f), f.stat().st_size, hashlib.sha256(f.read_bytes()).hexdigest()])
            segs = [{"id": "s01", "files": files[:2]}, {"id": "s02", "files": files[2:]}]
            calls = []

            def nf(pcap, flow_rows):
                self.assertTrue(pcap.exists())
                calls.append(flow_rows.name)
                flow_rows.write_text("capture_file,id\n")
                Path(f"{flow_rows}.sha256").write_text("x\n")
            r = X.extract_zone(segs, "supervision", output, nf, journal=lambda m: None)
            self.assertEqual(len(calls), 2)
            self.assertEqual(list(output.glob("*.pcap")), [])
            with gzip.open(output / "supervision.connections.csv.gz", "rt") as h:
                cx = list(csv.DictReader(h))
            self.assertEqual(len(cx), 1)
            with gzip.open(output / "supervision.transactions.csv.gz", "rt") as h:
                tr = list(csv.DictReader(h))
            self.assertTrue(tr and all(t["status"] == "apparie" for t in tr))
            self.assertEqual(r["segments"][0]["digests_ok"], 2)
            X.extract_zone(segs, "supervision", output, nf, journal=lambda m: None)
            self.assertEqual(len(calls), 2)
            r = X.extract_zone(segs, "supervision", tmp / "pilote", nf, until="s01", journal=lambda m: None)
            self.assertEqual(len(r["segments"]), 1)
            self.assertFalse(r["complete"])

    def test_different_digest_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            f = write_pcap(tmp / "field_20261118T130000Z.pcap", persistent_traffic(J0.timestamp(), 20))
            segs = [{"id": "s01", "files": [[str(f), f.stat().st_size, "0" * 64]]}]
            with self.assertRaises(X.F.MergeError):
                X.extract_zone(segs, "field", tmp / "ext", lambda p, q: None, journal=lambda m: None)


@unittest.skipUnless(__import__("importlib.util").util.find_spec("yaml"), "needs PyYAML")
class ActorV3(unittest.TestCase):
    def test_addresses_per_execution(self):
        expected = {("B4", "a", None, None): ".26", ("B4", "b", None, None): ".27", ("B4", "c", None, None): ".28",
                   ("B5", "c", None, None): ".26", ("CE4", "b", "ce", None): ".27", ("CE4", "c", "ce", None): ".28",
                   ("D4", "b", "n3", "topic"): ".27", ("D4", "c", "n3", "topic"): ".28",
                   ("D4", None, "n2", None): ".22", ("D5", "c", "n3", "m8"): ".26", ("D5", None, "n2", None): ".26"}
        for (s, v, n, f), end in expected.items():
            ip = E.ip_actor_v3({"scenario": s, "variant": v, "level": n, "form": f})
            self.assertEqual(ip, "172.30.30" + end, (s, v, n, f))

    def test_inactive_option_behaviour_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_truth(d, "cv3-0000000b", [("active", J0, J0 + timedelta(minutes=5), "legit_change", {"scenario": "B4"})],
                          start={"scenario": "B4", "actor": "iiot", "variant": "b"})
            before = E.ACTORS_V3["active"]
            try:
                E.ACTORS_V3["active"] = False
                self.assertEqual(E.load_intervals(d)[0]["_ip"], "172.30.30.26")
                E.ACTORS_V3["active"] = True
                self.assertEqual(E.load_intervals(d)[0]["_ip"], "172.30.30.27")
            finally:
                E.ACTORS_V3["active"] = before



COLS = ["capture_file", "id", "src_ip", "dst_ip", "src_port", "dst_port", "bidirectional_first_seen_ms",
        "bidirectional_last_seen_ms", "bidirectional_packets", "class", "scenario", "execution_id", "phase",
        "baseline_id", "difficulty", "ticket_id", "zone", "transit", "involves_actor"]
PLAN_COLS = ["order", "execution_id", "segment", "regime", "block", "scenario", "class", "pair", "variant",
             "level", "form"]


@unittest.skipUnless((A.HERE.parent / "protocol" / "B13-controle.json").exists(), "needs the repository (protocol/): run from a clone")
class Batch(unittest.TestCase):
    def build(self, tmp: Path, actor_d: bool = True):
        orch, ext = tmp / "orch", tmp / "ext"
        orch.mkdir()
        ext.mkdir()
        t = J0
        N, B, D = "cv3-0000000a", "cv3-0000000b", "cv3-0000000d"
        write_truth(orch, N, [("transition", t, t + timedelta(minutes=15), "transition", {"scenario": "normal"}),
                                ("normal", t + timedelta(minutes=15), t + timedelta(hours=2), "normal", {"scenario": "normal"})])
        tb = t + timedelta(hours=2)
        etb = {"scenario": "B1", "difficulty": None, "ticket_id": "tk-1"}
        write_truth(orch, B, [("restore", tb, tb + timedelta(minutes=1), "restore", etb),
                                ("pre", tb + timedelta(minutes=1), tb + timedelta(minutes=6), "normal", etb),
                                ("active", tb + timedelta(minutes=6), tb + timedelta(minutes=11), "legit_change", etb),
                                ("post", tb + timedelta(minutes=11), tb + timedelta(minutes=16), "normal", etb),
                                ("restore", tb + timedelta(minutes=16), tb + timedelta(minutes=17), "restore", etb)],
                      start={"scenario": "B1", "actor": "ews"})
        td = tb + timedelta(minutes=20)
        etd = {"scenario": "D1", "difficulty": "n2", "ticket_id": None}
        write_truth(orch, D, [("restore", td, td + timedelta(minutes=1), "restore", etd),
                                ("pre", td + timedelta(minutes=1), td + timedelta(minutes=6), "normal", etd),
                                ("active", td + timedelta(minutes=6), td + timedelta(minutes=11), "disguised_attack", etd),
                                ("post", td + timedelta(minutes=11), td + timedelta(minutes=16), "disguised_attack", etd),
                                ("restore", td + timedelta(minutes=16), td + timedelta(minutes=17), "restore", etd)],
                      start={"scenario": "D1", "actor": "ews"})
        (orch / "plan.progress.jsonl").write_text("".join(json.dumps({"execution_id": e, "ok": True}) + "\n" for e in (N, B, D)))
        plan = tmp / "plan.csv"
        with plan.open("w", newline="") as h:
            w = csv.DictWriter(h, fieldnames=PLAN_COLS)
            w.writeheader()
            w.writerow(dict(order=1, execution_id=N, segment=1, regime="P", block="normal", scenario="normal", **{"class": "normal"},
                            pair="", variant="", level="", form=""))
            w.writerow(dict(order=2, execution_id="", segment=1, regime="P", block="decoy", scenario="", **{"class": ""},
                            pair=1, variant="a", level="", form=""))
            w.writerow(dict(order=3, execution_id=B, segment=1, regime="P", block="B", scenario="B1", **{"class": "legit_change"},
                            pair=1, variant="a", level="", form=""))
            w.writerow(dict(order=4, execution_id=D, segment=2, regime="R", block="D", scenario="D1", **{"class": "disguised_attack"},
                            pair=1, variant="", level="n2", form=""))
        ms = lambda x: x.timestamp() * 1000
        lines, k = [], 0

        def flow_rows(t, cls="normal", sc="", eid="", ph="", dif="", tk="", transit="0", imp="", base=""):
            nonlocal k
            k += 1
            lines.append(dict(capture_file="field_x.pcap", id=k, src_ip="172.30.20.22", dst_ip="172.30.10.11",
                               src_port=40000 + k, dst_port=502, bidirectional_first_seen_ms=ms(t),
                               bidirectional_last_seen_ms=ms(t) + 500, bidirectional_packets=4, **{"class": cls},
                               scenario=sc, execution_id=eid, phase=ph, baseline_id=base, difficulty=dif, ticket_id=tk,
                               zone="field", transit=transit, involves_actor=imp))
        flow_rows(t - timedelta(minutes=5))
        flow_rows(t + timedelta(minutes=5), "transition", "normal", N, "transition")
        for i in range(5):
            flow_rows(t + timedelta(minutes=20 + i), "normal", "normal", N, "normal", base=0)
        flow_rows(tb + timedelta(seconds=20), "restore", "B1", B, "restore")
        flow_rows(tb + timedelta(minutes=2), "normal", "B1", B, "pre", tk="tk-1", base=0)
        flow_rows(tb + timedelta(minutes=7), "legit_change", "B1", B, "active", tk="tk-1", imp="1", base=0)
        flow_rows(tb + timedelta(minutes=8), "legit_change", "B1", B, "active", tk="tk-1", imp="0", base=0)
        flow_rows(tb + timedelta(minutes=8), "legit_change", "B1", B, "active", tk="tk-1", imp="1", transit="1", base=0)
        flow_rows(tb + timedelta(minutes=12), "normal", "B1", B, "post", tk="tk-1", base=1)
        flow_rows(tb + timedelta(minutes=18))
        flow_rows(td + timedelta(minutes=2), "normal", "D1", D, "pre", "n2", base=1)
        flow_rows(td + timedelta(minutes=7), "disguised_attack", "D1", D, "active", "n2", imp="1" if actor_d else "0", base=1)
        flow_rows(td + timedelta(minutes=12), "disguised_attack", "D1", D, "post", "n2", imp="0", base=1)
        with (ext / "field_20261118T130000Z.labeled.csv").open("w", newline="") as h:
            w = csv.DictWriter(h, fieldnames=COLS)
            w.writeheader()
            w.writerows(lines)
        seg = tmp / "segments.json"
        t0, t1 = J0.timestamp(), (td + timedelta(minutes=17)).timestamp()
        seg.write_text(json.dumps({"window": [z(J0), z(td + timedelta(minutes=17))], "window_s": [t0, t1],
                                   "gaps": {"field": []}}))
        return SimpleNamespace(extraction=ext, windows=None, truth=orch, progress=None, plan=plan, segments=seg,
                               rule=Path(A.HERE.parent / "protocol" / "B13-controle.json"), output=tmp / "ds",
                               dataset=tmp / "ds", ids=(N, B, D))

    def test_compliant_then_publishable_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            o = self.build(Path(tmp))
            r = A.assembler(o)
            self.assertEqual(r["non_conformes"], {})
            self.assertEqual(r["flows"]["discarded"], {"outside window": 1, "class transition": 1, "class restore": 1, "transit": 1})
            self.assertEqual(r["flows"]["kept"], 13)
            self.assertEqual(r["plan"], {"executions": 2, "blocks_normal": 1})
            with (o.output / "flows.csv").open() as h:
                rows = list(csv.DictReader(h))
            self.assertEqual({x["regime"] for x in rows if x["execution_id"] == o.ids[2]}, {"R"})
            self.assertEqual({x["regime"] for x in rows if x["execution_id"] == o.ids[1]}, {"P"})
            q = A.check(o)
            self.assertTrue(q["compliant"], q["failures"])
            self.assertTrue((o.output / "flows.without-id.csv.gz").exists())
            with gzip.open(o.output / "flows.without-id.csv.gz", "rt") as h:
                self.assertNotIn("src_ip", next(csv.reader(h)))
            p = A.publishable(SimpleNamespace(dataset=o.output, output=Path(tmp) / "pub"))
            with gzip.open(Path(tmp) / "pub" / "flows.csv.gz", "rt") as h:
                ent = next(csv.reader(h))
            public_id = "execution_id"
            self.assertIn(public_id, ent)
            for c in ("execution_id", "ticket_id", "baseline_id", "capture_file", "id"):
                if c != public_id:
                    self.assertNotIn(c, ent)
            self.assertIn("segment", ent)
            self.assertEqual(p["files"]["flows.csv.gz"]["rows"], 13)

    def test_execution_without_actor_flow_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            o = self.build(Path(tmp), actor_d=False)
            r = A.assembler(o)
            self.assertEqual(list(r["non_conformes"]), [o.ids[2]])
            self.assertIn("N4", r["non_conformes"][o.ids[2]][0])
            with (o.output / "flows.csv").open() as h:
                self.assertNotIn(o.ids[2], {x["execution_id"] for x in csv.DictReader(h)})
            self.assertTrue(A.check(o)["compliant"])

    def test_actor_seen_only_in_post_compliant(self):
        """v2 rule: CE4 / D4-n3 (active phase of a few seconds, sensor publishing afterwards)."""
        with tempfile.TemporaryDirectory() as tmp:
            o = self.build(Path(tmp), actor_d=False)
            f = next(o.extraction.glob("*.labeled.csv"))
            rows = list(csv.DictReader(f.open()))
            for r in rows:
                if r["execution_id"] == o.ids[2] and r["phase"] == "post":
                    r["involves_actor"] = "1"
            with f.open("w", newline="") as h:
                w = csv.DictWriter(h, fieldnames=COLS)
                w.writeheader()
                w.writerows(rows)
            r = A.assembler(o)
            self.assertEqual(r["non_conformes"], {})
            self.assertEqual(r["rule_version"], 2)

    def test_c5_n4_not_applicable(self):
        p = {"block": "C", "scenario": "C5"}
        v = {"start": 1.0, "end": 2.0, "intervals": {"active": (1, 2), "post": (2, 3)},
             "events": __import__("collections").Counter(), "end_ok": True}
        self.assertEqual(A.non_compliance("e", p, v, {"e": True}, [], [], 0, {"C5"}), [])
        self.assertTrue(A.non_compliance("e", {**p, "scenario": "C4"}, v, {"e": True}, [], [], 0, {"C5"})[0].startswith("N4"))

    def test_eq03_v3_detects_inconsistencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            o = self.build(Path(tmp))
            A.assembler(o)
            f = o.output / "flows.csv"
            rows = list(csv.DictReader(f.open()))
            cols = list(rows[0])
            rows[-1]["class"] = "attack"
            rows[0]["difficulty"] = "n1"
            with f.open("w", newline="") as h:
                w = csv.DictWriter(h, fieldnames=cols)
                w.writeheader()
                w.writerows(rows + [rows[3]])
            q = A.check(o)
            self.assertFalse(q["compliant"])
            self.assertGreaterEqual(q["rules"]["family"]["violations"], 1)
            self.assertGreaterEqual(q["rules"]["difficulty"]["violations"], 1)
            self.assertEqual(q["rows_doublees"], 1)

    def test_family(self):
        self.assertEqual(A.family("CE4"), "disguised_attack")
        self.assertEqual(A.family("C5"), "attack")
        self.assertEqual(A.family("B2"), "legit_change")
        self.assertEqual(A.family("normal"), "normal")

    def test_n1_n2_n3_n5(self):
        p = {"block": "D"}
        v = {"start": 100.0, "end": 200.0, "intervals": {"active": (1, 2)}, "events": __import__("collections").Counter(abort=1),
             "end_ok": False}
        r = A.non_compliance("e", p, v, {}, [("field", 150.0, 900.0)], [(190.0, 300.0, "x")], 1)
        self.assertTrue(any(x.startswith("N1: interval") for x in r))
        self.assertTrue(any("abort" in x for x in r))
        self.assertTrue(any(x.startswith("N2") for x in r))
        self.assertTrue(any(x.startswith("N3") for x in r))
        self.assertTrue(any(x.startswith("N5") for x in r))
        self.assertEqual(A.non_compliance("e", p, None, {}, [], [], 1), ["N1: truth journal missing or without interval"])


if __name__ == "__main__":
    unittest.main()
