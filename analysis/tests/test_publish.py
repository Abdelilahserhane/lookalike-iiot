"""Tests of the publication (standard library): homonym audit, instrumentation windows and connections, private table, columns, folds."""
import csv, gzip, json, sys, tempfile, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent)); sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / "orchestrator"))
import ground_truth as V
import instrumentation as INS
try:
    import identifiers as ID
    import publish as PUB
except ImportError:
    raise unittest.SkipTest("needs orchestrator/ of the repository: run from a clone")

T0 = datetime(2026, 10, 22, 10, 0, tzinfo=timezone.utc)
EWS, PLC = "172.30.20.22", "172.30.20.11"


def iso(dt_s: float) -> str:
    return (T0 + timedelta(seconds=dt_s)).isoformat().replace("+00:00", "Z")


def journal(d: Path, eid: str, t: float, scenario="B1", signatures=True) -> Path:
    """Execution at t (s from T0): restore, pre, active (with signatures and change_applied), post, final restore."""
    d.mkdir(parents=True, exist_ok=True)
    rec = [dict(type="event", ts=iso(t), event="execution_start", actor="ews"),
           dict(type="interval", phase="restore", t_start=iso(t), t_end=iso(t + 10), execution_id=eid,
                scenario=scenario, **{"class": "restore"}),
           dict(type="interval", phase="pre", t_start=iso(t + 10), t_end=iso(t + 70), execution_id=eid,
                scenario=scenario, **{"class": "normal"})]
    if signatures:
        rec += [dict(type="event", ts=iso(t + 72), event="signature_before"),
                dict(type="event", ts=iso(t + 90), event="change_applied"),
                dict(type="event", ts=iso(t + 93), event="signature_after")]
    rec += [dict(type="interval", phase="active", t_start=iso(t + 70), t_end=iso(t + 100), execution_id=eid,
                 scenario=scenario, **{"class": "legit_change"}),
            dict(type="interval", phase="post", t_start=iso(t + 100), t_end=iso(t + 160), execution_id=eid,
                 scenario=scenario, **{"class": "normal"}),
            dict(type="interval", phase="restore", t_start=iso(t + 160), t_end=iso(t + 170), execution_id=eid,
                 scenario=scenario, **{"class": "restore"})]
    f = d / f"{eid}.truth.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in rec) + "\n", encoding="utf-8")
    return f


def write_gz(f: Path, cols, lines):
    with gzip.open(f, "wt", newline="", encoding="utf-8") as h:
        w = csv.DictWriter(h, fieldnames=cols); w.writeheader(); w.writerows(lines)


def write_plan(f: Path, eids):
    with f.open("w", encoding="utf-8", newline="") as h:
        h.write("# plan factice\n")
        w = csv.writer(h); w.writerow(["order", "execution_id", "scenario", "class", "level"])
        for k, (e, s) in enumerate(eids, 1):
            w.writerow([k, e, s, "", "n3" if s.startswith("D") else ""])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = Path(self.tmp.name)
        self.t = T0.timestamp()

    def tearDown(self):
        self.tmp.cleanup()


class Homonyms(Base):
    def prepare(self, offset_s):
        orch = self.r / "orch"
        journal(orch / "_p3.5", "B1-003", 0)
        journal(orch / "_p4", "B1-003", offset_s)
        journal(orch / "_p4", "C1-001", offset_s + 1000)
        (orch / "_p4" / "C1-001.transition.truth.jsonl").write_text("{}\n")
        write_plan(self.r / "plan-P4.csv", [("B1-003", "B1"), ("C1-001", "C1")])
        write_plan(self.r / "plan-P3.5.csv", [("B1-003", "B1")])
        batches = {"P4": {"plan": str(self.r / "plan-P4.csv"), "truth": "orch/_p4"},
                "P3.5": {"plan": str(self.r / "plan-P3.5.csv"), "truth": "orch/_p3.5"}}
        return V.audit(orch, batches, self.r)

    def test_disjoint_homonyms_compliant(self):
        a = self.prepare(10 * 86400)
        self.assertEqual((a["homonyms"], a["repartition"]), (1, {"_p3.5+_p4": 1}))
        self.assertTrue(a["compliant"], a)
        self.assertEqual(a["batches"]["P4"]["found"], 2)

    def test_overlapping_homonyms_refused(self):
        a = self.prepare(1800)
        self.assertFalse(a["compliant"])
        self.assertEqual(a["overlaps"][0]["execution"], "B1-003")

    def test_flat_batch_logs(self):
        journal(self.r / "o", "B1-001", 0)
        journal(self.r / "o" / "_old", "B1-001", 0)
        self.assertEqual(V.logs_of_batch(self.r / "o", {"B1-001"}), {"B1-001": self.r / "o" / "B1-001.truth.jsonl"})


class Instrumentation(Base):
    def test_windows_of_a_log(self):
        w, n = INS.windows_journal(journal(self.r, "B6-001", 0))
        nat = {x[2]: (x[0] - self.t * 1000, x[1] - self.t * 1000) for x in w if x[2] != "restoration"}
        self.assertEqual(nat, {"signature_before": (70_000, 72_000), "signature_after": (90_000, 93_000)})
        self.assertEqual(sum(1 for x in w if x[2] == "restoration"), 2)
        _, n2 = INS.windows_journal(journal(self.r, "C1-001", 0, signatures=False))
        self.assertEqual((n2["without_signature_before"], n2["without_signature_after"]), (1, 1))

    def prepare(self):
        orch = self.r / "orch"
        journal(orch / "_p4", "B6-001", 0, scenario="B6")
        win, _ = INS.windows_orchestrateur(orch)
        idx = INS.Windows(win)
        cols = ["cx", "zone", "orig_h", "orig_p", "resp_h", "resp_p", "start", "end", "state", "packets", "bytes_502"]
        c = lambda cx, src, p, t: dict(cx=cx, zone="supervision", orig_h=src, orig_p=p, resp_h=PLC, resp_p=502,
                                       start=self.t + t, end=self.t + t + .2, state="SF", packets=10, bytes_502=100)
        cxs = [c(1, EWS, 41001, 71.0),
               c(2, EWS, 41002, 80.0),
               c(3, EWS, 41003, 91.5),
               c(4, "172.30.20.21", 41004, 71.0),
               c(5, EWS, 41005, 165.0),
               c(6, EWS, 41006, 72.5)]
        write_gz(self.r / "supervision.connections.csv.gz", cols, cxs)
        return idx, list(INS.connections_instrumentation(self.r / "supervision.connections.csv.gz", idx))

    def test_identified_connections(self):
        _, ins = self.prepare()
        self.assertEqual({(x["cx"], x["nature"]) for x in ins},
                         {("1", "signature_before"), ("3", "signature_after"), ("5", "restoration")})

    def test_flow_mapping(self):
        idx, ins = self.prepare()
        corr = INS.Mapping(ins, idx)
        f = lambda src, sp, t, dp=502: {"src_ip": src, "src_port": str(sp), "dst_ip": PLC, "dst_port": str(dp),
                                         "bidirectional_first_seen_ms": str((self.t + t) * 1000)}
        self.assertEqual(corr.nature(f(EWS, 41001, 71.4)), "connection")
        self.assertIsNone(corr.nature(f(EWS, 41002, 80.0)))
        self.assertEqual(corr.nature(f(EWS, 49999, 92.0, 8080)), "temps")
        self.assertIsNone(corr.nature(f("172.30.20.21", 41004, 71.0)))


class WindowExclusion(Base):
    def test_connection_excluded_from_recomputation(self):
        import modbus_parser as M
        from test_modbus_parser import Conv, mbap, read, HMI
        from test_flows import write_pcap
        import hashlib
        a = Conv(HMI, 40001, self.t + 1).handshake()
        a.cli(mbap(1, b"\x03\x00\x00\x00\x04")); a.srv(mbap(1, b"\x03\x08" + b"\x00" * 8)); a.end()
        b = Conv(EWS, 40002, self.t + 2).handshake()
        b.cli(mbap(1, b"\x03\x00\x00\x00\x04")); b.srv(mbap(1, b"\x03\x08" + b"\x00" * 8)); b.end()
        pk = sorted(a.pk + b.pk, key=lambda x: x[0])
        (self.r / "src").mkdir()
        f = write_pcap(self.r / "src" / "supervision_20261022100000Z.pcap", pk)
        M.analyse([f], "supervision", self.r / "out", {f.name: (f.stat().st_size, hashlib.sha256(f.read_bytes()).hexdigest())})
        cx = read(self.r / "out" / "supervision.connections.csv.gz")
        ews = [c for c in cx if c["orig_h"] == EWS]
        write_gz(self.r / "ex.csv.gz", ["zone", "cx"], [{"zone": "supervision", "cx": ews[0]["cx"]}])
        (self.r / "truth").mkdir()
        s0, s1 = self.r / "f0.csv.gz", self.r / "f1.csv.gz"
        M.windows(self.r / "out", ["supervision"], self.r / "truth", self.t * 1000, (self.t + 30) * 1000, s0)
        b1 = M.windows(self.r / "out", ["supervision"], self.r / "truth", self.t * 1000, (self.t + 30) * 1000, s1,
                        exclude=M.read_exclusions(self.r / "ex.csv.gz"))
        self.assertEqual((b1["cx_excluded"], b1["tr_excluded"]), (1, 1))
        self.assertIn(EWS, {r["orig_h"] for r in read(s0)})
        self.assertNotIn(EWS, {r["orig_h"] for r in read(s1)})
        self.assertIn(HMI, {r["orig_h"] for r in read(s1)})


class Publication(Base):
    COLS = ["capture_file", "id", "expiration_id", "src_ip", "src_port", "dst_ip", "dst_port",
            "bidirectional_first_seen_ms", "bidirectional_packets", "class", "scenario", "execution_id",
            "phase", "baseline_id", "difficulty", "ticket_id", "zone", "transit", "involves_actor"]

    def prepare(self):
        plans = self.r / "plans"; plans.mkdir()
        write_plan(plans / "plan-P4.csv", [("B6-001", "B6"), ("D1-002", "D1")])
        write_plan(plans / "plan-P6.0.csv", [("B6-001-R", "B6"), ("D1-002-R", "D1")])
        write_plan(plans / "plan-P3.5.csv", [("B6-001", "B6")])
        ds3 = self.r / "ds3"; (ds3 / "quality").mkdir(parents=True)
        t = self.t * 1000
        row = lambda k, eid, sc, cl, src=PLC, sp=5000, tt=t: dict(
            capture_file="supervision_x.pcap", id=k, expiration_id=0, src_ip=src, src_port=sp, dst_ip=PLC,
            dst_port=502, bidirectional_first_seen_ms=tt, bidirectional_packets=4, **{"class": cl},
            scenario=sc, execution_id=eid, phase="active" if eid else "", baseline_id=3,
            difficulty="n3" if sc.startswith("D") else "", ticket_id=f"CHG-{eid}" if eid else "",
            zone="supervision", transit=0, involves_actor=1 if eid else "")
        rows = [row(0, "", "", "normal"), row(1, "B6-001", "B6", "legit_change"),
                row(2, "D1-002", "D1", "disguised_attack", src=EWS, sp=41001, tt=t + 71_400),
                row(3, "D1-002", "D1", "disguised_attack")]
        with (ds3 / "flows-P4.csv").open("w", newline="", encoding="utf-8") as h:
            w = csv.DictWriter(h, fieldnames=self.COLS); w.writeheader(); w.writerows(rows)
        with (ds3 / "quality" / "folds-P4.csv").open("w", newline="", encoding="utf-8") as h:
            w = csv.writer(h); w.writerow(["row", "capture_file", "id", "group", "fold"])
            for k, (g, p) in enumerate([("pool-P4-2026-10-22T10:00:00", 0), ("B6-001", 1), ("D1-002", 2), ("D1-002", 2)]):
                w.writerow([k, "supervision_x.pcap", k, g, p])
        instr = self.r / "instr"; instr.mkdir()
        journal(self.r / "orch", "D1-002", 0, scenario="D1")
        win, _ = INS.windows_orchestrateur(self.r / "orch")
        with (instr / "windows-instrumentation.csv").open("w", newline="", encoding="utf-8") as h:
            w = csv.DictWriter(h, fieldnames=INS.COL_WIN); w.writeheader(); w.writerows(win)
        write_gz(instr / "P4.connections.csv.gz", INS.COL_CX,
                  [dict(zone="supervision", cx=7, orig_h=EWS, orig_p=41001, resp_h=PLC, resp_p=502,
                        start=self.t + 71.0, execution_id="D1-002", nature="signature_before")])
        winp = self.r / "fenp"; winp.mkdir()
        write_gz(winp / "windows-P4.csv.gz", ["start_ms", "execution_id", "ticket_id", "baseline_id", "class", "scenario"],
                  [dict(start_ms=t, execution_id="B6-001", ticket_id="CHG-B6-001", baseline_id=2,
                        scenario="B6", **{"class": "legit_change"}),
                   dict(start_ms=t, execution_id="", ticket_id="", baseline_id=2, scenario="", **{"class": "normal"})])
        return plans, ds3, instr, winp

    def publish_batch(self, plans, ds3, instr, winp):
        sys_argv = sys.argv
        sys.argv = ["publish_v3", "--ds3", str(ds3), "--windows", str(winp), "--instrumentation", str(instr),
                    "--table", str(self.r / "private" / "table.csv"), "--plans", str(plans),
                    "--batches", "batch-P4", "--output", str(self.r / "pub")]
        try:
            PUB.main()
        finally:
            sys.argv = sys_argv

    def test_publication(self):
        args = self.prepare()
        self.publish_batch(*args)
        pub = self.r / "pub"
        with (pub / "flows-P4.csv").open(encoding="utf-8") as h:
            r = csv.DictReader(h); rows = list(r); cols = r.fieldnames
        public_id = "execution_id"
        for c in PUB.REMOVED:
            if c != public_id:
                self.assertNotIn(c, cols)
        self.assertEqual(cols.index("execution_id"), self.COLS.index("execution_id") - 2)
        self.assertEqual(len(rows), 3)
        ids = {x["execution_id"] for x in rows if x["execution_id"]}
        self.assertEqual(len(ids), 2)
        self.assertTrue(all(ID.is_opaque(i) and i.startswith("p4-") for i in ids))
        with (pub / "folds" / "folds-P4.csv").open(encoding="utf-8") as h:
            sp = list(csv.DictReader(h))
        self.assertEqual([s["row"] for s in sp], ["0", "1", "2"])
        self.assertEqual([s["group"] for s in sp], ["pool-P4-2026-10-22T10:00:00", rows[1]["execution_id"], rows[2]["execution_id"]])
        self.assertEqual([s["fold"] for s in sp], ["0", "1", "2"])
        with gzip.open(pub / "windows" / "windows-P4.csv.gz", "rt", encoding="utf-8") as h:
            fw = list(csv.DictReader(h))
        self.assertEqual(set(fw[0]), {"start_ms", "execution_id", "class", "scenario"})
        self.assertEqual(fw[0]["execution_id"], rows[1]["execution_id"])
        table = list(csv.DictReader((self.r / "private" / "table.csv").open(encoding="utf-8")))
        self.assertEqual(len(table), 5)
        self.assertEqual(tuple(table[0]), ID.COLUMNS)
        self.assertEqual({t["regime"] for t in table if t[ID.COLUMNS[1]] == "P6.0"}, {"R"})
        report = json.loads((pub / "publication.json").read_text(encoding="utf-8"))
        self.assertEqual(report["batches"]["batch-P4"]["flows"]["instrumentation_connection"], 1)
        self.publish_batch(*args)
        with (pub / "flows-P4.csv").open(encoding="utf-8") as h:
            self.assertEqual({x["execution_id"] for x in csv.DictReader(h) if x["execution_id"]}, ids)

    def test_split_desaligne_refuse(self):
        plans, ds3, instr, winp = self.prepare()
        f = ds3 / "quality" / "folds-P4.csv"
        f.write_text(f.read_text().replace("supervision_x.pcap,1,", "supervision_x.pcap,9,"))
        with self.assertRaises(PUB.PublicationError):
            self.publish_batch(plans, ds3, instr, winp)


if __name__ == "__main__":
    unittest.main()
