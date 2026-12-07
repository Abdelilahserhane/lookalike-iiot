"""Tests of the source check extended to campaigns."""
import csv, hashlib, json, struct, sys, tempfile, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import pcap_coverage as CS

T0 = datetime(2026, 10, 14, 10, 0, 0, tzinfo=timezone.utc)
ZONES = ["field", "supervision", "iiot"]


def z(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def journal(d: Path, eid, scen, start, min_duration=12):
    d.mkdir(parents=True, exist_ok=True)
    pre_f = start + timedelta(minutes=4)
    act_f = pre_f + timedelta(minutes=1)
    end = start + timedelta(minutes=min_duration)
    t = [{"type": "event", "ts": z(start), "event": "execution_start", "scenario": scen},
         {"type": "interval", "phase": "pre", "t_start": z(start), "t_end": z(pre_f)},
         {"type": "interval", "phase": "active", "t_start": z(pre_f), "t_end": z(act_f)},
         {"type": "interval", "phase": "post", "t_start": z(act_f), "t_end": z(end)}]
    (d / f"{eid}.truth.jsonl").write_text("\n".join(json.dumps(x) for x in t), encoding="utf-8")


def pcap(d: Path, zone, t, header=None):
    """Fake pcap: valid global pcap header + padding bytes (no real packets)."""
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"{zone}_{t.strftime('%Y%m%dT%H%M%S')}Z.pcap"
    if header is None:
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    f.write_bytes(header + b"\x00" * 40)
    return f


def manifest(f: Path, files, corrupt=()):
    with f.open("w", newline="", encoding="utf-8") as h:
        w = csv.writer(h)
        w.writerow(["date_copie_utc", "file", "category", "size_bytes", "sha256"])
        for p in files:
            data = p.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            size = len(data)
            if p.name in corrupt:
                sha = "0" * 64
            w.writerow(["2026-10-15T00:00:00Z", p.name, "captures", size, sha])


def plan(f: Path, ids):
    f.write_text("# plan factice\n# total\nordre,execution_id,scenario\n"
                 + "".join(f"{i},{e},{e.split('-')[0]}\n" for i, e in enumerate(ids, 1)),
                 encoding="utf-8")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def slices(self, start, n, offset_s=0, except_=None):
        """n pcap of 5 min per zone from start; skipped = {(zone, index)} not created."""
        files = []
        for zi, zone in enumerate(ZONES):
            for i in range(n):
                if except_ and (zone, i) in except_:
                    continue
                t = start + timedelta(minutes=5 * i, seconds=offset_s + 7 * zi)
                files.append(pcap(self.r / "nas/captures/2026-10-14", zone, t))
        return files

    def check(self, ids, with_sha=False, corrupt=()):
        files = sorted((self.r / "nas/captures").rglob("*.pcap"))
        manifest(self.r / "manifest.csv", files, corrupt)
        ex = CS.executions(self.r / "orch/_p3.5")
        paths = CS.lister([self.r / "nas/captures"], CS.PCAP_NAME)
        pc = {zz: set() for zz in ZONES}
        for n in paths:
            m = CS.PCAP_NAME.match(n); pc[m["zone"]].add(m["ts"])
        TP = {zz: CS.Slices(pc[zz]) for zz in ZONES}
        man = CS.read_manifest([self.r / "manifest.csv"])
        return CS.check_campaign(ids, ex, TP, paths, ZONES, man, with_sha)


class Campaign(Base):
    def test_complete(self):
        journal(self.r / "orch/_p3.5", "B1-001", "B1", T0 + timedelta(minutes=1))
        self.slices(T0 - timedelta(seconds=30), 4)
        lines, pcaps, missing = self.check(["B1-001"], with_sha=True)
        self.assertEqual(missing, {})
        self.assertEqual(lines[0]["pcap_field"], "1.000")
        self.assertTrue(all(p["compliant"] and p["sha256"] == "ok" for p in pcaps))

    def test_slice_gap(self):
        journal(self.r / "orch/_p3.5", "D2-003", "D2", T0 + timedelta(minutes=1))
        self.slices(T0 - timedelta(seconds=30), 4, except_={("supervision", 1)})
        _, _, missing = self.check(["D2-003"])
        self.assertIn("D2-003", missing)
        self.assertTrue(any(m.startswith("supervision:trou_") for m in missing["D2-003"]))
        self.assertFalse(any(m.startswith("terrain:") for m in missing["D2-003"]))

    def test_journal_absent(self):
        journal(self.r / "orch/_p3.5", "B1-001", "B1", T0 + timedelta(minutes=1))
        self.slices(T0 - timedelta(seconds=30), 4)
        _, _, missing = self.check(["B1-001", "C3-002"])
        self.assertEqual(missing, {"C3-002": ["journal_absent"]})

    def test_corrupted_signature(self):
        journal(self.r / "orch/_p3.5", "B1-001", "B1", T0 + timedelta(minutes=1))
        self.slices(T0 - timedelta(seconds=30), 4)
        f = sorted((self.r / "nas/captures").rglob("iiot_*.pcap"))[1]
        f.write_bytes(b"PK\x03\x04" + b"\x00" * 60)
        _, pcaps, missing = self.check(["B1-001"])
        self.assertTrue(any(f.name in m and "inconnue" in m for m in missing["B1-001"]))
        self.assertEqual(sum(not p["compliant"] for p in pcaps), 1)

    def test_missing_manifest_and_wrong_digest(self):
        journal(self.r / "orch/_p3.5", "B1-001", "B1", T0 + timedelta(minutes=1))
        files = self.slices(T0 - timedelta(seconds=30), 4)
        fake = files[0].name
        _, pcaps, missing = self.check(["B1-001"], with_sha=True, corrupt={fake})
        state = {p["file"]: p for p in pcaps}
        self.assertEqual(state[fake]["sha256"], "different")
        self.assertFalse(state[fake]["compliant"])
        _, pcaps2, _ = self.check(["B1-001"], with_sha=False, corrupt={fake})
        self.assertTrue({p["file"]: p for p in pcaps2}[fake]["compliant"])
        man = CS.read_manifest([self.r / "manifest.csv"])
        man.pop(files[1].name)
        self.assertEqual(CS.state_pcap(files[1], man)["manifest"], "absent")

    def test_signatures(self):
        d = self.r / "s"; d.mkdir()
        samples = {"a": (b"\x0a\x0d\x0d\x0a" + b"\x00" * 30, "pcapng"),
               "b": (struct.pack(">I", 0xA1B23C4D) + b"\x00" * 30, "pcap-ns"),
               "c": (b"", "empty"), "d": (b"\xd4\xc3\xb2\xa1\x02", "tronque")}
        for k, (data, expected) in samples.items():
            (d / k).write_bytes(data)
            self.assertEqual(CS.signature_pcap(d / k), expected, k)

    def test_ids_plan(self):
        plan(self.r / "plan.csv", ["B1-001", "D6-005"])
        self.assertEqual(CS.ids_plan(self.r / "plan.csv"), ["B1-001", "D6-005"])


class Homonyms(Base):
    """B1-003 exists in two collections: the selected journal must be the one of the batch flows."""

    def setUp(self):
        super().setUp()
        self.p35 = T0
        self.p4 = T0 + timedelta(days=5)
        journal(self.r / "orch/_p3.5", "B1-003", "B1", self.p35)
        journal(self.r / "orch/p4", "B1-003", "B1", self.p4)

    def test_resolved_by_flows(self):
        for start in (self.p35, self.p4):
            t = (start + timedelta(minutes=6)).timestamp()
            ex = CS.executions(self.r / "orch", {"B1-003": (t, t + 60)})
            self.assertEqual(ex["B1-003"]["t0"], start)
            self.assertEqual(CS.executions.homonyms_non_resolved, [])

    def test_unresolved_without_period(self):
        ex = CS.executions(self.r / "orch")
        self.assertNotIn("B1-003", ex)
        self.assertEqual(CS.executions.homonyms_non_resolved, ["B1-003"])

    def test_isolated_campaign(self):
        ex = CS.executions(self.r / "orch/_p3.5")
        self.assertEqual(ex["B1-003"]["t0"], self.p35)


if __name__ == "__main__":
    unittest.main()
