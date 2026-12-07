"""Tests of the v3 flows on merged pcap built here. NFStream tests are skipped if the module is missing."""
import csv, hashlib, json, random, struct, sys, tarfile, io, tempfile, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import flows as F
import label_flows as E

T0 = datetime(2026, 10, 22, 10, 0, 0, tzinfo=timezone.utc)
MAC = b"\x02\x42\xac\x1e\x14\x15" + b"\x02\x42\xac\x1e\x0a\x0b" + b"\x08\x00"

try:
    import nfstream
    NFS = True
except ImportError:
    NFS = False


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return (~(s + (s >> 16))) & 0xFFFF


def tcp(src, dst, sport, dport, seq, ack, flags, charge=b""):
    ip_s, ip_d = bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))
    th = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    ph = ip_s + ip_d + struct.pack("!BBH", 0, 6, len(th) + len(charge))
    th = th[:16] + struct.pack("!H", csum(ph + th + charge)) + th[18:]
    ih = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(th) + len(charge), 1, 0, 64, 6, 0, ip_s, ip_d)
    ih = ih[:10] + struct.pack("!H", csum(ih)) + ih[12:]
    return MAC + ih + th + charge


def write_pcap(f: Path, packets, magic=0xA1B2C3D4, snap=65535, link=1, queue=b""):
    with f.open("wb") as w:
        w.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, snap, link))
        for t, data in packets:
            s = int(t)
            w.write(struct.pack("<IIII", s, int(round((t - s) * 1e6)), len(data), len(data)))
            w.write(data)
        w.write(queue)
    return f


def modbus_connection(t_start, duration_s, step_s=1.0, sport=40001):
    """Persistent HMI -> PLC:502 TCP connection: handshake then one request/response per step."""
    c, s = "172.30.20.21", "172.30.10.11"
    p = [(t_start, tcp(c, s, sport, 502, 100, 0, 0x02)),
         (t_start + 0.001, tcp(s, c, 502, sport, 500, 101, 0x12)),
         (t_start + 0.002, tcp(c, s, sport, 502, 101, 501, 0x10))]
    sq, sa, t = 101, 501, t_start + step_s
    while t < t_start + duration_s:
        req = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x02"
        rep = b"\x00\x01\x00\x00\x00\x07\x01\x03\x04\x00\x01\x00\x02"
        p.append((t, tcp(c, s, sport, 502, sq, sa, 0x18, req))); sq += len(req)
        p.append((t + 0.002, tcp(s, c, 502, sport, sa, sq, 0x18, rep))); sa += len(rep)
        t += step_s
    return p


def split(packets, start, step_s, zone, dossier: Path):
    """Splits the packets into files of pas_s seconds (rotation), named with timestamps as on the testbed."""
    dossier.mkdir(parents=True, exist_ok=True)
    files, groups = [], {}
    for t, d in sorted(packets, key=lambda x: x[0]):
        k = int((t - start) // step_s)
        groups.setdefault(k, []).append((t, d))
    for k in sorted(groups):
        ts = datetime.fromtimestamp(start + k * step_s, timezone.utc).strftime("%Y%m%dT%H%M%S")
        files.append(write_pcap(dossier / f"{zone}_{ts}Z.pcap", groups[k]))
    return files


def manifest_of(files, corrupt=()):
    m = {}
    for f in files:
        b = f.read_bytes()
        m[f.name] = (len(b), "0" * 64 if f.name in corrupt else hashlib.sha256(b).hexdigest())
    return m


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = Path(self.tmp.name)
        self.t = T0.timestamp()

    def tearDown(self):
        self.tmp.cleanup()


class Merge(Base):
    def sources(self, n=3):
        return split(modbus_connection(self.t + 5, 170), self.t, 60, "supervision", self.r / "src")

    def test_faithful_concatenation(self):
        src = self.sources()
        out = self.r / "out" / src[0].name; out.parent.mkdir()
        r = F.merge(src, out, manifest_of(src))
        self.assertEqual(r["digests_ok"], len(src))
        self.assertEqual((r["disorder_junction"], r["disorder_internal"], r["queue_truncated"]), (0, 0, 0))
        expected = src[0].read_bytes()[:24] + b"".join(f.read_bytes()[24:] for f in src)
        self.assertEqual(out.read_bytes(), expected)
        j = json.loads(out.with_name(out.name[:-5] + ".merge.json").read_text())
        self.assertEqual([s["file"] for s in j["sources"]], [f.name for f in src])
        self.assertFalse(out.with_name(out.name + ".part").exists())

    def test_wrong_digest(self):
        src = self.sources()
        with self.assertRaises(F.MergeError):
            F.merge(src, self.r / "x.pcap", manifest_of(src, corrupt={src[1].name}))
        self.assertFalse((self.r / "x.pcap").exists())

    def test_outside_manifest(self):
        src = self.sources()
        m = manifest_of(src); m.pop(src[2].name)
        with self.assertRaises(F.MergeError):
            F.merge(src, self.r / "x.pcap", m)
        r = F.merge(src, self.r / "x.pcap", m, require_manifest=False)
        self.assertEqual(r["outside_manifest"], 1)

    def test_different_header(self):
        src = self.sources()
        write_pcap(src[1], [(self.t + 61, tcp("172.30.20.21", "172.30.10.11", 1, 502, 1, 1, 0x10))], link=101)
        with self.assertRaises(F.MergeError):
            F.merge(src, self.r / "x.pcap", manifest_of(src))

    def test_truncated_tail_and_disorder(self):
        src = self.sources()
        p = tcp("172.30.20.21", "172.30.10.11", 9, 502, 1, 1, 0x10)
        write_pcap(src[1], [(self.t + 30, p), (self.t + 70, p)], queue=struct.pack("<IIII", 1, 0, 99, 99) + b"ab")
        out = self.r / "x.pcap"
        r = F.merge(src, out, manifest_of(src))
        self.assertEqual(r["disorder_junction"], 1)
        self.assertEqual(r["queue_truncated"], 1)
        self.assertNotIn(b"ab", out.read_bytes()[-2:])

    def test_gap(self):
        p1 = modbus_connection(self.t + 1, 50)
        p2 = modbus_connection(self.t + 400, 50, sport=40002)
        src = split(p1 + p2, self.t, 60, "field", self.r / "src")
        r = F.merge(src, self.r / "x.pcap", manifest_of(src))
        self.assertEqual(len(r["gaps"]), 1)


class Selection(Base):
    def test_zone_files_and_segments(self):
        src = []
        for z in ("field", "supervision"):
            src += split(modbus_connection(self.t, 1190, step_s=10), self.t, 300, z, self.r / "nas" / z)
        paths = {f.name: f for f in src}
        names = F.files_zone(paths, "field", (self.t + 400) * 1e3, (self.t + 700) * 1e3)
        self.assertEqual(len(names), 2)
        self.assertTrue(all(n.startswith("field_") for n in names))
        all_ = F.files_zone(paths, "field", self.t * 1e3, (self.t + 1200) * 1e3)
        sizes = {n: 100 for n in all_}
        self.assertEqual([len(s) for s in F.segment(all_, sizes, 250)], [2, 2])
        self.assertEqual(sum(F.segment(all_, sizes, 10 ** 9), []), all_)

    def test_segment_cut_outside_execution(self):
        names = [f"field_{(T0 + timedelta(minutes=5 * i)).strftime('%Y%m%dT%H%M%S')}Z.pcap" for i in range(8)]
        sizes = {n: 1 for n in names}
        spans = [(self.t * 1e3, (self.t + 29 * 60) * 1e3), ((self.t + 31 * 60) * 1e3, (self.t + 99 * 60) * 1e3)]
        segs = F.segment(names, sizes, 7, spans)
        self.assertEqual(len(segs[0]), 6)


class Rotation(Base):
    def test_artefact_detected_and_chance_accepted(self):
        rnd = random.Random(3)
        R = [i * 300_000.0 for i in range(1, 300)]
        cut_list = [(r - 299_000.0, r - 10.0) for r in R]
        m = F.measure_rotation(cut_list, R)
        self.assertFalse(m["compliant"])
        self.assertGreater(m["share"], 0.9)
        free_flows = []
        for _ in range(20000):
            a = rnd.uniform(0, 90_000_000.0)
            free_flows.append((a, a + rnd.uniform(1, 300_000.0)))
        m2 = F.measure_rotation(free_flows, R)
        self.assertTrue(m2["compliant"], m2)
        self.assertAlmostEqual(m2["random"], 2 * 2000 / 300_000, delta=0.002)

    def test_excluded(self):
        m = F.measure_rotation([(0.0, 1000.0), (5000.0, 9000.0)], [999.0], excluded=[0.0])
        self.assertEqual((m["flows"], m["excluded"]), (1, 1))


@unittest.skipUnless(NFS, "nfstream missing: run in the iiot/flows image")
class NFStream(Base):
    def test_persistent_connection_continues(self):
        """A 200 s connection across 4 files of 60 s: 4 flows per file, 1 flow on merged pcap (active timeout 300 s)."""
        src = split(modbus_connection(self.t + 7, 200), self.t, 60, "supervision", self.r / "src")
        self.assertEqual(len(src), 4)
        v2 = 0
        for f in src:
            out = self.r / "v2" / (f.name[:-5] + ".flows.csv"); out.parent.mkdir(exist_ok=True)
            F.nfstream(f, out)
            v2 += sum(1 for _ in F.read_flows_csv(out))
        self.assertEqual(v2, 4)
        merged = self.r / "v3" / src[0].name; merged.parent.mkdir()
        F.merge(src, merged, manifest_of(src))
        out = self.r / "v3" / (src[0].name[:-5] + ".flows.csv")
        self.assertEqual(F.nfstream(merged, out), 1)
        with out.open() as h:
            r = next(csv.DictReader(h))
        self.assertEqual(r["capture_file"], src[0].name)
        self.assertAlmostEqual(float(r["bidirectional_duration_ms"]), 199_000, delta=1500)
        short = self.r / "v3" / "court.flows.csv"
        self.assertGreaterEqual(F.nfstream(merged, short, active_s=60), 3)


class ZeekLabelling(Base):
    def archive(self, name, lines):
        b = "\n".join(json.dumps(x) for x in lines).encode()
        with tarfile.open(self.r / f"{name}.zeek.tar.gz", "w:gz") as t:
            ti = tarfile.TarInfo("x/modbus.log"); ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))

    def test_index_over_all_slices_and_gaps(self):
        src = [{"file": f"supervision_2026102210{m:02d}00Z.pcap", "premier": self.t + 60 * m,
                "dernier": self.t + 60 * m + 59} for m in range(3)]
        (self.r / "supervision_20261022T100000Z.merge.json").write_text(json.dumps({"sources": [
            dict(s, file=s["file"].replace("20261022", "20261022T")) for s in src]}))
        write = lambda ts: {"ts": ts, "func": "WRITE_SINGLE_REGISTER", "pdu_type": "REQ",
                          "id.orig_h": "172.30.20.21", "id.orig_p": 40001,
                          "id.resp_h": "172.30.10.11", "id.resp_p": 502}
        self.archive("supervision_20261022T100000Z", [write(self.t + 10)])
        self.archive("supervision_20261022T100200Z", [write(self.t + 130), {"ts": 1, "func": "READ"}])
        idx = E.writes_zeek(self.r / "supervision_20261022T100000Z.flows.csv")
        dkey = (("172.30.20.21", "40001"), ("172.30.10.11", "502"))
        self.assertEqual(sorted(t / 1e3 for t in idx[dkey]), [self.t + 10, self.t + 130])
        self.assertEqual(len(idx.gaps), 1)
        cache, iv = {}, {"class": "legit_change", "_actor": "hmi", "_ip": "172.30.20.21"}
        src_csv = self.r / "supervision_20261022T100000Z.flows.csv"
        row = {"src_ip": "172.30.20.21", "dst_ip": "172.30.10.11", "src_port": "40001", "dst_port": "502",
               "bidirectional_first_seen_ms": str((self.t + 5) * 1e3),
               "bidirectional_last_seen_ms": str((self.t + 20) * 1e3)}
        self.assertEqual(E.involved(row, iv, cache, src_csv), "1")
        row2 = dict(row, bidirectional_first_seen_ms=str((self.t + 70) * 1e3),
                    bidirectional_last_seen_ms=str((self.t + 80) * 1e3))
        self.assertEqual(E.involved(row2, iv, cache, src_csv), "")


class Logs(Base):
    """Plan journals: flat, recursive with exclusions, homonyms refused."""

    def journal(self, d: Path, eid: str, minute: int):
        d.mkdir(parents=True, exist_ok=True)
        t = T0 + timedelta(minutes=minute)
        z = lambda x: x.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        (d / f"{eid}.truth.jsonl").write_text(json.dumps(
            {"type": "interval", "phase": "pre", "t_start": z(t), "t_end": z(t + timedelta(minutes=10))}))

    def test_recursive_exclusions_and_homonyms(self):
        o = self.r / "orch"
        self.journal(o / "p4", "B1-001", 0)
        self.journal(o / "p4", "B1-002", 20)
        self.journal(o / "_p3.5", "B1-001", 900)
        ids = {"B1-001", "B1-002"}
        self.assertEqual(F.logs_plan(o, ids), [])
        self.assertEqual(len(F.spans_truth(o, ids, True, ("_p3.5",))), 2)
        with self.assertRaises(SystemExit):
            F.logs_plan(o, ids, True)
        self.assertIn("p4 : 2", F.repartition_logs(o, ids))
        with self.assertRaises(SystemExit):
            F.batch_since_config("P4", {"plan": "p.csv", "truth": "orch"}, self.r, self.r) \
                if (self.r / "p.csv").write_text("ordre,execution_id\n1,B1-001\n2,B1-002\n") else None
        L = F.batch_since_config("P4", {"plan": "p.csv", "truth": "orch", "recursive": True,
                                       "exclude": ["_p3.5"]}, self.r, self.r)
        self.assertEqual(len(L.spans), 2)


class Offset(Base):
    """Grid shift test: non-aligned bursts accepted, rotation artefact refused."""
    R = [i * 300_000.0 for i in range(1, 301)]

    def bursts(self, rnd, n_bursts, on_rotation=0):
        flow_rows = []
        centres = [rnd.uniform(400_000.0, 89_000_000.0) for _ in range(n_bursts)]
        centres += [self.R[50 + 37 * i] + 300.0 for i in range(on_rotation)]
        for c in centres:
            for _ in range(30):
                t = c + rnd.uniform(0, 200.0)
                flow_rows.append((t, t))
        for _ in range(3000):
            a = rnd.uniform(400_000.0, 89_000_000.0)
            flow_rows.append((a, a + rnd.uniform(1, 250_000.0)))
        return flow_rows

    def test_two_bursts_on_rotation_accepted(self):
        m = F.tests_rotation(self.bursts(random.Random(5), 200, on_rotation=2), self.R)
        self.assertFalse(m["binomial"]["compliant"])
        self.assertTrue(m["offset"]["compliant"], m["offset"])
        self.assertEqual(m["compliant"], m["offset"]["compliant"])

    def test_artefact_refuse(self):
        rnd = random.Random(7)
        flow_rows = [(r - 299_000.0, r - 5.0) for r in self.R[1:-1]] + self.bursts(rnd, 50)
        m = F.tests_rotation(flow_rows, self.R)
        self.assertFalse(m["compliant"])
        self.assertLess(m["offset"]["p"], 0.001)

    def test_exact_observed_consistent_with_binomial(self):
        flow_rows = self.bursts(random.Random(9), 100)
        m = F.tests_rotation(flow_rows, self.R)
        self.assertEqual(m["offset"]["observe"], m["near_rotation"])
        self.assertEqual(m["near_rotation"], F.measure_rotation(
            [f for f in flow_rows if F._psi(self.R, f[0]) is not None and F._psi(self.R, f[1]) is not None],
            self.R)["near_rotation"])

    def test_off_grid_and_excluded(self):
        m = F.tests_rotation([(10.0, 20.0), (600_000.0, 600_500.0), (900_000.0, 900_100.0)],
                             self.R, excluded=[900_050.0])
        self.assertEqual((m["outside_grille"], m["excluded"], m["flows"]), (1, 1, 1))


if __name__ == "__main__":
    unittest.main()
