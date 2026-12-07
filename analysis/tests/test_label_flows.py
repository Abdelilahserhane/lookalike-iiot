"""Tests of the flow labelling on fake data: equivalence with the previous version and involves_actor column."""
from __future__ import annotations

import csv
import io
import json
import os
import random
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "label_flows.py"
T0 = 1_790_000_000_000.0
COLS = ["capture_file", "id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
        "bidirectional_first_seen_ms", "bidirectional_last_seen_ms", "bidirectional_packets"]


def iso(t_ms: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t_ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds") \
        .replace("+00:00", "Z")


def write_truth_record(dossier: Path, eid: str, scen: str, cls: str, actor: str, t: float,
           ip_atk: str | None = None) -> None:
    """pre 60 s normal, active 60 s class, post 60 s, restore 20 s."""
    recs = [{"type": "event", "event": "execution_start", "scenario": scen, "actor": actor}]
    if ip_atk:
        recs.append({"type": "event", "event": "atk_started", "ip": ip_atk})
    base = {"scenario": scen, "execution_id": eid, "difficulty": None, "ticket_id": None,
            "baseline_id": 3}
    for ph, d, f, cl in (("pre", 0, 60, "normal"), ("active", 60, 120, cls),
                         ("post", 120, 180, cls if cls != "legit_change" else "normal"),
                         ("restore", 180, 200, "restore")):
        recs.append({"type": "interval", "phase": ph, "t_start": iso(t + d * 1000),
                     "t_end": iso(t + f * 1000), "class": cl, **base})
    dossier.mkdir(parents=True, exist_ok=True)
    (dossier / f"{eid}.truth.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n")


def flow_rows(file: Path, lines: list[dict]) -> None:
    with file.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLS)
        w.writeheader()
        for i, l in enumerate(lines):
            w.writerow({"capture_file": file.name.replace(".flows.csv", ".pcap"), "id": i,
                        "protocol": 6, "bidirectional_packets": 10, **l})


def zeek(flows_file: Path, writes: list[tuple]) -> None:
    lines = "".join(json.dumps({"ts": t / 1000, "id.orig_h": a, "id.orig_p": pa, "id.resp_h": b,
                                 "id.resp_p": 502, "func": f}) + "\n"
                     for t, a, pa, b, f in writes)
    tgz = flows_file.with_name(flows_file.name.replace(".flows.csv", ".zeek.tar.gz"))
    with tarfile.open(tgz, "w:gz") as t:
        data = lines.encode()
        info = tarfile.TarInfo(f"{tgz.name[:-len('.zeek.tar.gz')]}/modbus.log")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))


def read(p: Path) -> list[dict]:
    with p.open(newline="") as fh:
        return list(csv.DictReader(fh))


def launch(script: Path, truth: Path, fl: Path) -> str:
    r = subprocess.run([sys.executable, str(script), "--truth", str(truth), "--flow-rows", str(fl)],
                       capture_output=True, text=True, check=True)
    return r.stdout


class TestLabel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.truth, self.fl = d / "orch", d / "ready"
        self.fl.mkdir()
        t = T0
        write_truth_record(self.truth, "D2-001-R", "D2", "disguised_attack", "hmi", t)
        write_truth_record(self.truth, "C3-001-R", "C3", "attack", "atk", t + 300_000, "172.30.20.150")
        write_truth_record(self.truth, "B1-001-R", "B1", "legit_change", "ews", t + 600_000)
        write_truth_record(self.truth / "_p4", "B4-001", "B4", "legit_change", "iiot", t + 900_000)
        sup = []
        for j, port in enumerate((40001, 40002, 40003)):
            s = t + 70_000 + j * 500
            sup.append({"src_ip": "172.30.20.21", "src_port": port, "dst_ip": "172.30.20.12",
                        "dst_port": 502, "bidirectional_first_seen_ms": s,
                        "bidirectional_last_seen_ms": s + 40})
        sup.append({"src_ip": "172.30.20.33", "src_port": 41000, "dst_ip": "172.30.20.12",
                    "dst_port": 502, "bidirectional_first_seen_ms": t + 71_000,
                    "bidirectional_last_seen_ms": t + 71_030})
        sup.append({"src_ip": "172.30.20.150", "src_port": 5555, "dst_ip": "172.30.20.11",
                    "dst_port": 502, "bidirectional_first_seen_ms": t + 370_000,
                    "bidirectional_last_seen_ms": t + 371_000})
        sup.append({"src_ip": "172.30.20.21", "src_port": 40100, "dst_ip": "172.30.20.11",
                    "dst_port": 502, "bidirectional_first_seen_ms": t + 372_000,
                    "bidirectional_last_seen_ms": t + 372_050})
        sup.append({"src_ip": "172.30.20.22", "src_port": 6000, "dst_ip": "172.30.20.11",
                    "dst_port": 8080, "bidirectional_first_seen_ms": t + 665_000,
                    "bidirectional_last_seen_ms": t + 680_000})
        sup.append({"src_ip": "172.30.20.22", "src_port": 6001, "dst_ip": "172.30.20.11",
                    "dst_port": 502, "bidirectional_first_seen_ms": "",
                    "bidirectional_last_seen_ms": ""})
        tr = {"src_ip": "172.30.20.32", "src_port": 50000, "dst_ip": "172.30.30.10", "dst_port": 1883,
              "bidirectional_first_seen_ms": t + 65_000, "bidirectional_last_seen_ms": t + 65_500}
        sup.append(dict(tr))
        f_sup = self.fl / "supervision_20261028T100000Z.flows.csv"
        flow_rows(f_sup, sup)
        tr2 = dict(tr, bidirectional_first_seen_ms=t + 65_800)
        iiot = [tr2, {"src_ip": "172.30.30.26", "src_port": 51000, "dst_ip": "172.30.30.10",
                      "dst_port": 1883, "bidirectional_first_seen_ms": t + 970_000,
                      "bidirectional_last_seen_ms": t + 975_000},
                {"src_ip": "172.30.30.21", "src_port": 51001, "dst_ip": "172.30.30.10",
                 "dst_port": 1883, "bidirectional_first_seen_ms": t + 970_100,
                 "bidirectional_last_seen_ms": t + 975_000}]
        flow_rows(self.fl / "iiot_20261028T100030Z.flows.csv", iiot)
        rnd = random.Random(7)
        background = [{"src_ip": f"172.30.10.{rnd.choice([11, 12, 13])}", "src_port": rnd.randint(1024, 65000),
                 "dst_ip": "172.30.10.10", "dst_port": 502,
                 "bidirectional_first_seen_ms": t + rnd.uniform(-100_000, 1_300_000),
                 "bidirectional_last_seen_ms": t + 1_400_000} for _ in range(400)]
        flow_rows(self.fl / "field_20261028T100010Z.flows.csv", background)
        zeek(f_sup, [(t + 70_520, "172.30.20.21", 40002, "172.30.20.12", "WRITE_SINGLE_REGISTER"),
                     (t + 70_010, "172.30.20.21", 40001, "172.30.20.12", "READ_HOLDING_REGISTERS")])
        self.output = launch(SCRIPT, self.truth, self.fl)

    def tearDown(self):
        self.tmp.cleanup()

    def lines(self, zone: str) -> list[dict]:
        return read(next(self.fl.glob(f"{zone}_*.labeled.csv")))

    def test_classes_and_involved(self):
        s = self.lines("supervision")
        self.assertEqual(len(s), 8)
        hmi = [r for r in s if r["src_ip"] == "172.30.20.21" and r["dst_ip"] == "172.30.20.12"]
        self.assertEqual([r["class"] for r in hmi], ["disguised_attack"] * 3)
        self.assertEqual([r["involves_actor"] for r in hmi], ["0", "1", "0"])
        opc = next(r for r in s if r["src_ip"] == "172.30.20.33")
        self.assertEqual((opc["class"], opc["involves_actor"]), ("disguised_attack", "0"))
        atk = next(r for r in s if r["src_ip"] == "172.30.20.150")
        self.assertEqual((atk["class"], atk["involves_actor"]), ("attack", "1"))
        hmi_c3 = next(r for r in s if r["src_port"] == "40100")
        self.assertEqual((hmi_c3["class"], hmi_c3["involves_actor"]), ("attack", "0"))
        ews = next(r for r in s if r["src_ip"] == "172.30.20.22")
        self.assertEqual((ews["class"], ews["involves_actor"]), ("legit_change", "1"))
        tr = next(r for r in s if r["dst_port"] == "1883")
        self.assertEqual((tr["class"], tr["transit"], tr["involves_actor"]), ("disguised_attack", "0", "0"))

    def test_transit_and_subfolder(self):
        i = self.lines("iiot")
        self.assertEqual(i[0]["transit"], "1")
        self.assertEqual((i[1]["class"], i[1]["involves_actor"]), ("legit_change", "1"))
        self.assertEqual((i[2]["class"], i[2]["involves_actor"]), ("legit_change", "0"))

    def test_zeek_missing_empty(self):
        next(self.fl.glob("*.zeek.tar.gz")).unlink()
        launch(SCRIPT, self.truth, self.fl)
        hmi = [r for r in self.lines("supervision") if r["src_ip"] == "172.30.20.21"
               and r["dst_ip"] == "172.30.20.12"]
        self.assertEqual({r["involves_actor"] for r in hmi}, {""})

    @unittest.skipUnless(os.environ.get("Label_V1"), "ETIQUETER_V1 not provided")
    def test_equivalence_v1(self):
        expected = {}
        for p in self.fl.glob("*.labeled.csv"):
            expected[p.name] = [{k: v for k, v in r.items() if k != "involves_actor"} for r in read(p)]
        launch(Path(os.environ["Label_V1"]), self.truth, self.fl)
        for name, lines in expected.items():
            self.assertEqual(read(self.fl / name), lines, name)


if __name__ == "__main__":
    unittest.main()
