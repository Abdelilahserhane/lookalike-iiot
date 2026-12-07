"""Tests of the Modbus pairing per connection on fake pcap built here."""
import csv, gzip, hashlib, json, struct, sys, tempfile, unittest
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent)); sys.path.insert(0, str(HERE))
import modbus_parser as M
from test_flows import tcp, write_pcap, T0

PLC, HMI, HMI2 = "172.30.10.11", "172.30.20.21", "172.30.20.22"
FIN, SYN, RST, PSH_ACK, ACK = 0x01, 0x02, 0x04, 0x18, 0x10


def mbap(tid, pdu, uid=1):
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, uid) + pdu


class Conv:
    """A TCP connection client -> PLC:502 whose sequence numbers are tracked."""

    def __init__(self, client, port, t):
        self.c, self.p, self.t = client, port, t
        self.sc, self.ss = 1000, 5000
        self.pk = []

    def handshake(self):
        self.pk += [(self.t, tcp(self.c, PLC, self.p, 502, self.sc, 0, SYN)),
                    (self.t + .001, tcp(PLC, self.c, 502, self.p, self.ss, self.sc + 1, 0x12)),
                    (self.t + .002, tcp(self.c, PLC, self.p, 502, self.sc + 1, self.ss + 1, ACK))]
        self.sc += 1; self.ss += 1; self.t += .01
        return self

    def cli(self, charge, dt=.001, send=True):
        seg = (self.t, tcp(self.c, PLC, self.p, 502, self.sc, self.ss, PSH_ACK, charge))
        self.sc += len(charge); self.t += dt
        if send:
            self.pk.append(seg)
        return seg

    def srv(self, charge, dt=.001):
        self.pk.append((self.t, tcp(PLC, self.c, 502, self.p, self.ss, self.sc, PSH_ACK, charge)))
        self.ss += len(charge); self.t += dt

    def end(self):
        self.pk += [(self.t, tcp(self.c, PLC, self.p, 502, self.sc, self.ss, FIN | ACK)),
                    (self.t + .001, tcp(PLC, self.c, 502, self.p, self.ss, self.sc + 1, FIN | ACK))]
        self.t += .01


def read(f):
    with gzip.open(f, "rt", newline="") as h:
        return list(csv.DictReader(h))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = Path(self.tmp.name)
        self.t = T0.timestamp()

    def tearDown(self):
        self.tmp.cleanup()

    def analyse(self, pk, n_files=1, zone="field"):
        pk = sorted(pk, key=lambda x: x[0])
        d = self.r / "src"; d.mkdir(exist_ok=True)
        slices = [pk[i::n_files] for i in range(n_files)] if n_files == 1 else \
            [pk[i * len(pk) // n_files:(i + 1) * len(pk) // n_files] for i in range(n_files)]
        files = [write_pcap(d / f"{zone}_2026102210{k:02d}00Z.pcap", tr) for k, tr in enumerate(slices)]
        man = {f.name: (f.stat().st_size, hashlib.sha256(f.read_bytes()).hexdigest()) for f in files}
        self.tally = M.analyse(files, zone, self.r / "out", man)
        return read(self.r / "out" / f"{zone}.transactions.csv.gz"), read(self.r / "out" / f"{zone}.connections.csv.gz")


class Pairing(Base):
    def test_same_tid_on_two_connections(self):
        """The ICSNPP case: two connections, same tid, responses crossed in time."""
        a, b = Conv(HMI, 40001, self.t).handshake(), Conv(HMI2, 40002, self.t).handshake()
        a.cli(mbap(7, b"\x03\x00\x0a\x00\x02"))
        b.t = a.t; b.cli(mbap(7, b"\x06\x00\x14\x04\xd2"))
        b.srv(mbap(7, b"\x06\x00\x14\x04\xd2"))
        a.t = b.t + .002; a.srv(mbap(7, b"\x03\x04\x00\x01\x00\x02"))
        tr, _ = self.analyse(a.pk + b.pk)
        per = {r["orig_h"]: r for r in tr}
        self.assertEqual({r["status"] for r in tr}, {"apparie"})
        self.assertEqual((per[HMI]["fc"], per[HMI2]["fc"]), ("3", "6"))
        self.assertEqual(per[HMI2]["echo"], "ok")
        self.assertEqual(per[HMI2]["values"], "1234")
        self.assertNotEqual(per[HMI]["cx"], per[HMI2]["cx"])
        self.assertTrue(all(r["rep_cx"] == r["cx"] for r in tr))
        self.assertTrue(all(v["compliant"] for v in M.check(self.r / "out", ["field"]).values()))

    def test_retransmission_and_split(self):
        a = Conv(HMI, 40001, self.t).handshake()
        seg = a.cli(mbap(1, b"\x03\x00\x00\x00\x01"))
        a.pk.append((seg[0] + .2, seg[1]))
        a.srv(mbap(1, b"\x03\x02\x00\x05"))
        a.cli(mbap(2, b"\x03\x00\x01\x00\x01") + mbap(3, b"\x03\x00\x02\x00\x01"))
        r = mbap(2, b"\x03\x02\x00\x06") + mbap(3, b"\x03\x02\x00\x07")
        a.srv(r[:5]); a.srv(r[5:])
        tr, _ = self.analyse(a.pk)
        self.assertEqual(len(tr), 3)
        self.assertEqual(Counter(r["status"] for r in tr), {"apparie": 3})
        self.assertEqual(self.tally["retransmissions"], 1)
        self.assertEqual(self.tally["requests"], 3)

    def test_out_of_order(self):
        a = Conv(HMI, 40001, self.t).handshake()
        s1 = a.cli(mbap(1, b"\x03\x00\x00\x00\x01"), send=False)
        s2 = a.cli(mbap(2, b"\x03\x00\x01\x00\x01"), send=False)
        a.pk += [(s1[0] + .001, s2[1]), (s1[0] + .002, s1[1])]
        a.t += .01
        a.srv(mbap(1, b"\x03\x02\x00\x01")); a.srv(mbap(2, b"\x03\x02\x00\x02"))
        tr, _ = self.analyse(a.pk)
        self.assertEqual(sorted(r["tid"] for r in tr if r["status"] == "apparie"), ["1", "2"])
        self.assertEqual(self.tally["outside_order"], 1)

    def test_echo_ko_exception_without_orphan_response(self):
        a = Conv(HMI, 40001, self.t).handshake()
        a.cli(mbap(1, b"\x06\x00\x14\x00\x01")); a.srv(mbap(1, b"\x06\x00\x14\x00\x02"))
        a.cli(mbap(2, b"\x03\x00\x63\x00\x01")); a.srv(mbap(2, b"\x83\x02"))
        a.cli(mbap(3, b"\x03\x00\x00\x00\x01"))
        a.srv(mbap(9, b"\x03\x02\x00\x01"))
        a.t += 10
        a.cli(mbap(4, b"\x03\x00\x00\x00\x01")); a.srv(mbap(4, b"\x03\x02\x00\x01"))
        tr, _ = self.analyse(a.pk)
        t = {r["tid"]: r for r in tr}
        self.assertEqual(t["1"]["echo"], "ko")
        self.assertEqual((t["2"]["status"], t["2"]["exception"]), ("apparie", "2"))
        self.assertEqual(t["3"]["status"], "without_response")
        self.assertEqual((t["9"]["status"], t["9"]["ts_req"]), ("orpheline", ""))

    def test_connection_across_rotations(self):
        a = Conv(HMI, 40001, self.t).handshake()
        for i in range(30):
            a.cli(mbap(i, b"\x03\x00\x00\x00\x01")); a.srv(mbap(i, b"\x03\x02\x00\x01"), dt=1.0)
        a.end()
        tr, cx = self.analyse(a.pk, n_files=3)
        self.assertEqual(self.tally["pcap_read"], 3)
        self.assertEqual(len({r["cx"] for r in tr}), 1)
        self.assertEqual(Counter(r["status"] for r in tr), {"apparie": 30})
        self.assertEqual([c["state"] for c in cx], ["SF"])


class States(Base):
    def test_s0_rej_rsto(self):
        pk = [(self.t, tcp(HMI, PLC, 40010, 502, 1, 0, SYN)),
              (self.t + 1, tcp(HMI, PLC, 40011, 502, 1, 0, SYN)),
              (self.t + 1.001, tcp(PLC, HMI, 502, 40011, 0, 2, RST | ACK))]
        c = Conv(HMI, 40012, self.t + 2).handshake()
        pk += c.pk + [(c.t, tcp(HMI, PLC, 40012, 502, c.sc, c.ss, RST | ACK))]
        _, cx = self.analyse(pk)
        self.assertEqual(sorted(r["state"] for r in cx), ["REJ", "RSTO", "S0"])

    def test_new_syn_after_end_new_instance(self):
        a = Conv(HMI, 40001, self.t).handshake(); a.cli(mbap(1, b"\x03\x00\x00\x00\x01"))
        a.srv(mbap(1, b"\x03\x02\x00\x01")); a.end()
        b = Conv(HMI, 40001, a.t + 1).handshake(); b.cli(mbap(1, b"\x03\x00\x00\x00\x01"))
        b.srv(mbap(1, b"\x03\x02\x00\x01")); b.end()
        tr, cx = self.analyse(a.pk + b.pk)
        self.assertEqual(len(cx), 2)
        self.assertEqual(len({r["cx"] for r in tr}), 2)


class Check(Base):
    def test_duplicate_and_outside_connection_detected(self):
        a = Conv(HMI, 40001, self.t).handshake(); a.cli(mbap(1, b"\x03\x00\x00\x00\x01"))
        a.srv(mbap(1, b"\x03\x02\x00\x01"))
        self.analyse(a.pk)
        f = self.r / "out" / "field.transactions.csv.gz"
        lines = read(f)
        fake = dict(lines[0], rep_cx="t999")
        with gzip.open(f, "wt", newline="") as h:
            w = csv.DictWriter(h, M.COL_TR); w.writeheader(); w.writerows(lines + [lines[0], fake])
        r = M.check(self.r / "out", ["field"])["field"]
        self.assertEqual((r["duplicates"], r["outside_connection"], r["compliant"]), (2, 1, False))

    def test_wrong_digest_refused(self):
        a = Conv(HMI, 40001, self.t).handshake()
        f = write_pcap(self.r / "field_20261022T100000Z.pcap", a.pk)
        with self.assertRaises(M.MergeError):
            M.analyse([f], "field", self.r / "out", {f.name: (f.stat().st_size, "0" * 64)})


class Windows(Base):
    def test_windows_counts_and_states(self):
        a = Conv(HMI, 40001, self.t + 1).handshake()
        a.cli(mbap(1, b"\x06\x00\x14\x00\x2a")); a.srv(mbap(1, b"\x06\x00\x14\x00\x2a"))
        a.cli(mbap(2, b"\x03\x00\x00\x00\x04")); a.srv(mbap(2, b"\x03\x08" + b"\x00" * 8))
        a.cli(mbap(3, b"\x03\x00\x63\x00\x01")); a.srv(mbap(3, b"\x83\x02"))
        pk = a.pk + [(self.t + 12, tcp(HMI, PLC, 40050, 502, 1, 0, SYN))]
        self.analyse(pk, zone="supervision")
        (self.r / "truth").mkdir()
        output = self.r / "f.csv.gz"
        M.windows(self.r / "out", ["supervision"], self.r / "truth", self.t * 1000, (self.t + 30) * 1000, output)
        rows = read(output)
        w0 = next(r for r in rows if int(r["start_ms"]) <= (self.t + 1) * 1000 < int(r["end_ms"]))
        self.assertEqual((w0["mb_requests"], w0["mb_writes"], w0["mb_exceptions"]), ("3", "1", "1"))
        self.assertEqual((w0["mb_written_value_min"], w0["mb_quantity_max"], w0["cx_connections"]), ("42.0", "4", "1"))
        w1 = next(r for r in rows if int(r["start_ms"]) <= (self.t + 12) * 1000 < int(r["end_ms"]))
        self.assertEqual((w1["cx_s0"], w1["mb_requests"], w1["has_modbus"]), ("1", "0", "0"))
        self.assertEqual(len(rows), len({(r["orig_h"], r["resp_h"], r["start_ms"]) for r in rows}))


class Comparison(Base):
    def test_zeek_duplicates_and_mapping(self):
        import io, tarfile
        a = Conv(PLC.replace(".11", ".10"), 40001, self.t + 1).handshake()
        a.cli(mbap(5, b"\x03\x00\x00\x00\x01")); ts_req = a.pk[-1][0]
        a.srv(mbap(5, b"\x03\x02\x00\x01"))
        self.analyse(a.pk)
        batch = self.r / "root" / "P4"; batch.mkdir(parents=True)
        for f in (self.r / "out").iterdir():
            f.rename(batch / f.name)
        line = {"ts": ts_req, "id.orig_h": a.c, "id.orig_p": 40001, "id.resp_h": PLC, "id.resp_p": 502,
                 "tid": 5, "func": "READ_HOLDING_REGISTERS", "matched": True}
        b = ("\n".join(json.dumps(line) for _ in range(3)) + "\n").encode()
        zd = self.r / "zeek"; zd.mkdir()
        with tarfile.open(zd / "field_20261022T100000Z.zeek.tar.gz", "w:gz") as t:
            ti = tarfile.TarInfo("x/modbus_detailed.log"); ti.size = len(b); t.addfile(ti, io.BytesIO(b))
        ex = [{"execution_id": "B1-001", "batch": "P4", "t0_ms": self.t * 1000, "t1_ms": (self.t + 60) * 1000}]
        r = M.compare(self.r / "root", ["field"], ex, [zd])[0]
        self.assertEqual((r["zeek"]["rows_raw"], r["zeek"]["duplicates"], r["zeek"]["requests"]), (3, 2, 1))
        self.assertEqual((r["v3"]["requests"], r["zeek_found_v3"], r["same_fc"]), (1, 1, 1))


class WritesV3(Base):
    """Labelling with v3 writes: involves_actor of the HMI taken from v3 transactions."""

    def test_involved_from_transactions_v3(self):
        import label_flows as E
        a = Conv(HMI, 40001, self.t + 1).handshake()
        a.cli(mbap(1, b"\x03\x00\x00\x00\x01")); a.srv(mbap(1, b"\x03\x02\x00\x01"))
        a.t = self.t + 30
        a.cli(mbap(2, b"\x06\x00\x14\x00\x2a")); a.srv(mbap(2, b"\x06\x00\x14\x00\x2a"))
        self.analyse(a.pk, zone="supervision")
        E.WRITES_V3.update(dossier=self.r / "out", clients={HMI}, cache={})
        try:
            iv = {"class": "legit_change", "_actor": "hmi", "_ip": HMI}
            src = self.r / "supervision_20261022T100000Z.flows.csv"
            line = {"src_ip": HMI, "dst_ip": PLC, "src_port": "40001", "dst_port": "502",
                     "bidirectional_first_seen_ms": str((self.t + 25) * 1000),
                     "bidirectional_last_seen_ms": str((self.t + 35) * 1000)}
            self.assertEqual(E.involved(line, iv, {}, src), "1")
            before = dict(line, bidirectional_last_seen_ms=str((self.t + 10) * 1000))
            self.assertEqual(E.involved(before, iv, {}, src), "0")
            E.WRITES_V3.update(clients={"172.30.20.99"}, cache={})
            self.assertEqual(E.involved(line, iv, {}, src), "0")
        finally:
            E.WRITES_V3.update(dossier=None, clients=set(), cache={})


if __name__ == "__main__":
    unittest.main()


class ReadValues(Base):
    """Read values option (values of fc 1-4 responses); without it, identical bytes."""

    def _conv(self):
        a = Conv(HMI, 40100, self.t).handshake()
        a.cli(mbap(1, struct.pack("!BHH", 4, 0, 3)))
        a.srv(mbap(1, struct.pack("!BB3H", 4, 6, 1067, 1200, 65535)))
        a.cli(mbap(2, struct.pack("!BHH", 2, 0, 11)))
        a.srv(mbap(2, struct.pack("!BB2B", 2, 2, 0b10000101, 0b00000110)))
        a.cli(mbap(3, struct.pack("!BHH", 3, 9, 2)))
        a.srv(mbap(3, struct.pack("!BB", 0x83, 2)))
        a.cli(mbap(4, struct.pack("!BHH", 6, 1, 700)))
        a.srv(mbap(4, struct.pack("!BHH", 6, 1, 700)))
        a.end()
        return a.pk

    def test_read_values(self):
        pk = sorted(self._conv(), key=lambda x: x[0])
        d = self.r / "src"; d.mkdir()
        f = write_pcap(d / "field_20261022100000Z.pcap", pk)
        man = {f.name: (f.stat().st_size, hashlib.sha256(f.read_bytes()).hexdigest())}
        M.analyse([f], "field", self.r / "without", man)
        M.analyse([f], "field", self.r / "with", man, read_vals=True)
        without, with_values = read(self.r / "without" / "field.transactions.csv.gz"), read(self.r / "with" / "field.transactions.csv.gz")
        self.assertEqual([r["values_lues"] for r in with_values], ["1067;1200;65535", "1;0;1;0;0;0;0;1;0;1;1", "", ""])
        self.assertEqual([{k: v for k, v in r.items() if k != "values_lues"} for r in with_values], without)
        self.assertNotIn("values_lues", without[0])

    def test_default_output_unchanged(self):
        """Same decompressed bytes as before the read values option: same header, no extra column."""
        tr, _ = self.analyse(self._conv())
        self.assertEqual(list(tr[0].keys()), M.COL_TR)
