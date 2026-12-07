#!/usr/bin/env python3
"""Modbus/TCP paired per connection and v3 J4/J6 windows, read directly from the pcap.

Requests and responses are paired within each TCP connection, which avoids the cross-connection
pairing errors of a transaction-id based parser.
"""
from __future__ import annotations

from collection_names import english, english_columns, english_keys, to_collection  # noqa: E402
import argparse
import csv
import gzip
import hashlib
import json
import math
import socket
import struct
import sys
import tarfile
from collections import Counter, deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import label_flows as E
import zeek_windows as FZ
from flows import DIV, MAGICS, NAS, MergeError
from pcap_coverage import read_manifest

PORT = 502
TIMEOUT_S = 5.0
IDLE_S = 300.0
OOO_MAX = 64
VALUES_MAX = 125
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10

COL_TR = ["ts_req", "ts_rep", "zone", "cx", "orig_h", "orig_p", "resp_h", "resp_p", "tid", "uid",
          "fc", "address", "quantity", "values", "exception", "status", "echo", "rtt_ms",
          "rep_src", "rep_cx"]
COL_READ = "values_lues"
COL_CX = ["cx", "zone", "orig_h", "orig_p", "resp_h", "resp_p", "start", "end", "state",
          "packets", "bytes_502"]



def packets(sources, manifest: dict, tally: Counter, require_manifest: bool = True):
    """(ts, frame) of the classic pcap in order, each read once and checked against the manifest."""
    ref = None
    for src in sources:
        src = Path(src)
        data = src.read_bytes()
        m = manifest.get(src.name)
        if m is None:
            tally["outside_manifest"] += 1
            if require_manifest:
                raise MergeError(f"{src.name} missing from the manifest")
        elif m[0] != len(data) or m[1] != hashlib.sha256(data).hexdigest():
            raise MergeError(f"{src.name}: digest or size differs from the manifest")
        else:
            tally["digests_ok"] += 1
        if len(data) < 24 or data[:4] not in MAGICS:
            raise MergeError(f"{src.name}: not a classic pcap")
        endian, prev = MAGICS[data[:4]]
        link = struct.unpack_from(endian + "I", data, 20)[0]
        if ref is None:
            ref = link
        elif link != ref:
            raise MergeError(f"{src.name} : linktype {link} != {ref}")
        rec, div, off, n = struct.Struct(endian + "IIII"), DIV[prev], 24, len(data)
        while off + 16 <= n:
            s, fr, incl, _ = rec.unpack_from(data, off)
            if off + 16 + incl > n:
                tally["tails_tronquees"] += 1
                break
            yield s + fr / div, link, data[off + 16: off + 16 + incl]
            off += 16 + incl
        tally["pcap_read"] += 1


def decode(link: int, frame: bytes):
    """(src, dst, sport, dport, seq, flags, payload) of a TCP/IPv4 segment, otherwise None."""
    if link == 1:
        if len(frame) < 14:
            return None
        and_, o = struct.unpack_from("!H", frame, 12)[0], 14
        if and_ == 0x8100 and len(frame) >= 18:
            and_, o = struct.unpack_from("!H", frame, 16)[0], 18
    elif link == 113:
        if len(frame) < 16:
            return None
        and_, o = struct.unpack_from("!H", frame, 14)[0], 16
    else:
        return None
    if and_ != 0x0800 or len(frame) < o + 20:
        return None
    vihl, tot, proto = frame[o], struct.unpack_from("!H", frame, o + 2)[0], frame[o + 9]
    ihl = (vihl & 0x0F) * 4
    if proto != 6 or vihl >> 4 != 4 or len(frame) < o + ihl + 20:
        return None
    if struct.unpack_from("!H", frame, o + 6)[0] & 0x3FFF:
        return None
    src = socket.inet_ntoa(frame[o + 12:o + 16])
    dst = socket.inet_ntoa(frame[o + 16:o + 20])
    t = o + ihl
    sp, dp, seq = struct.unpack_from("!HHI", frame, t)
    doff, flags = (frame[t + 12] >> 4) * 4, frame[t + 13]
    end_ip = min(len(frame), o + tot) if tot else len(frame)
    return src, dst, sp, dp, seq, flags, frame[t + doff:end_ip]



def request(pdu: bytes) -> dict:
    fc = pdu[0]
    d = {"fc": fc, "address": "", "quantity": "", "values": []}
    try:
        if fc in (1, 2, 3, 4):
            d["address"], d["quantity"] = struct.unpack_from("!HH", pdu, 1)
        elif fc in (5, 6):
            d["address"], v = struct.unpack_from("!HH", pdu, 1)
            d["values"] = [1 if (fc == 5 and v == 0xFF00) else (0 if fc == 5 else v)]
            d["_brut"] = v
        elif fc in (15, 16):
            d["address"], d["quantity"], bc = struct.unpack_from("!HHB", pdu, 1)
            corps = pdu[6:6 + bc]
            if fc == 16:
                d["values"] = list(struct.unpack_from(f"!{len(corps) // 2}H", corps))
            else:
                d["values"] = [(corps[i // 8] >> (i % 8)) & 1 for i in range(min(d["quantity"], 8 * len(corps)))]
    except struct.error:
        d["malforme"] = True
    return d


def response(pdu: bytes) -> dict:
    fc = pdu[0]
    d = {"fc": fc & 0x7F, "exception": pdu[1] if fc & 0x80 and len(pdu) > 1 else ""}
    try:
        if not fc & 0x80 and fc in (1, 2, 3, 4) and len(pdu) >= 2:
            d["_read"] = pdu[2:2 + pdu[1]]
        elif not fc & 0x80 and fc in (5, 6):
            d["address"], d["_brut"] = struct.unpack_from("!HH", pdu, 1)
        elif not fc & 0x80 and fc in (15, 16):
            d["address"], d["quantity"] = struct.unpack_from("!HH", pdu, 1)
    except struct.error:
        d["malforme"] = True
    return d


def values_read(req: dict | None, rep: dict | None) -> list[int]:
    """Values of a read response: 16-bit registers (fc 3/4) or bits (fc 1/2), least significant bit first."""
    if not req or not rep or rep.get("exception") != "" or "_read" not in rep or rep["fc"] != req["fc"]:
        return []
    b = rep["_read"]
    if req["fc"] in (3, 4):
        return list(struct.unpack_from(f"!{len(b) // 2}H", b))
    q = req.get("quantity") or 0
    return [(b[i // 8] >> (i % 8)) & 1 for i in range(min(q, 8 * len(b)))]


def echo(req: dict, rep: dict) -> str:
    fc = req["fc"]
    if rep.get("exception") != "" or fc not in (5, 6, 15, 16):
        return "na"
    if fc in (5, 6):
        return "ok" if (rep.get("address"), rep.get("_brut")) == (req["address"], req.get("_brut")) else "ko"
    return "ok" if (rep.get("address"), rep.get("quantity")) == (req["address"], req["quantity"]) else "ko"


def gap(a: int, b: int) -> int:
    """a - b in TCP sequence arithmetic (signed, modulo 2^32)."""
    d = (a - b) & 0xFFFFFFFF
    return d - (1 << 32) if d & 0x80000000 else d


class Direction:
    """Reassembly of one direction of a connection to port 502, then MBAP framing."""
    __slots__ = ("next_", "tampon", "ooo", "sync")

    def __init__(self, next_=None):
        """Next expected byte: ISN + 1 if the SYN of this direction was seen, otherwise the first segment received."""
        self.next_, self.tampon, self.ooo, self.sync = next_, bytearray(), {}, False

    def segment(self, seq: int, charge: bytes, tally: Counter):
        """Returns the list of complete ADUs (tid, uid, pdu) made available."""
        if not charge:
            return []
        if self.next_ is None:
            self.next_ = seq
        d = gap(seq, self.next_)
        if d + len(charge) <= 0:
            tally["retransmissions"] += 1
            return []
        if d < 0:
            tally["recouvrements"] += 1
            charge, d = charge[-d:], 0
        if d > 0:
            tally["outside_order"] += 1
            self.ooo[seq] = charge
            if len(self.ooo) <= OOO_MAX:
                return []
            tally["gaps_skipped"] += 1
            self.next_ = min(self.ooo, key=lambda s: gap(s, self.next_))
            self.tampon.clear()
            self.sync = False
            return self._clear_ooo(tally)
        self.tampon += charge
        self.next_ = (self.next_ + len(charge)) & 0xFFFFFFFF
        return self._clear_ooo(tally)

    def _clear_ooo(self, tally):
        while self.ooo:
            k = next((s for s in self.ooo if gap(s, self.next_) <= 0), None)
            if k is None:
                break
            c = self.ooo.pop(k)
            d = gap(k, self.next_)
            if d + len(c) > 0:
                self.tampon += c[-d:] if d < 0 else c
                self.next_ = (k + len(c)) & 0xFFFFFFFF
        return self._adus(tally)

    def _adus(self, tally):
        out, b = [], self.tampon
        while len(b) >= 8:
            tid, pid, ln, uid = struct.unpack_from("!HHHB", b, 0)
            if pid != 0 or ln < 2 or ln > 254:
                tally["resynchronisations"] += 1
                b.clear()
                break
            if len(b) < 6 + ln:
                break
            out.append((tid, uid, bytes(b[7:6 + ln])))
            del b[:6 + ln]
        return out


class Connection:
    __slots__ = ("cx", "orig", "resp", "start", "last", "state", "syn", "synack", "fin_o", "fin_r",
                 "rst_o", "rst_r", "packets", "bytes_", "direction", "wait", "isn")

    def __init__(self, cx, orig, resp, ts, syn):
        self.cx, self.orig, self.resp, self.start, self.last = cx, orig, resp, ts, ts
        self.syn, self.synack = syn, False
        self.fin_o = self.fin_r = self.rst_o = self.rst_r = False
        self.packets = self.bytes_ = 0
        self.direction = {}
        self.wait: dict[int, deque] = {}
        self.isn = {}

    def state_zeek(self) -> str:
        if self.syn and not self.synack:
            if self.rst_r:
                return "REJ"
            return "RSTOS0" if self.rst_o else "S0"
        if not self.syn and not self.synack:
            return "RSTO" if self.rst_o else ("RSTR" if self.rst_r else "OTH")
        if self.rst_o:
            return "RSTO"
        if self.rst_r:
            return "RSTR"
        if self.fin_o and self.fin_r:
            return "SF"
        return "S1"

    def closed(self) -> bool:
        return self.rst_o or self.rst_r or (self.fin_o and self.fin_r)


class Parser:
    """Follows the TCP connections of a zone and produces transactions and connections (callbacks)."""

    def __init__(self, zone: str, output_tr, output_cx, tally: Counter, read_vals: bool = False):
        self.zone, self.tr, self.cxo, self.tally = zone, output_tr, output_cx, tally
        self.read_vals = read_vals
        self.active: dict[tuple, Connection] = {}
        self.n = 0
        self.last_scan = 0.0

    def _key(self, src, sp, dst, dp):
        return (src, sp, dst, dp) if (src, sp) <= (dst, dp) else (dst, dp, src, sp)

    def packet(self, ts, src, dst, sp, dp, seq, flags, charge):
        k = self._key(src, sp, dst, dp)
        c = self.active.get(k)
        new_syn = flags & SYN and not flags & ACK
        if c is not None and (ts - c.last > IDLE_S or (new_syn and c.closed())):
            self._close(k, c)
            c = None
        if c is None:
            self.n += 1
            orig, resp = ((src, sp), (dst, dp))
            if flags & SYN and flags & ACK:
                orig, resp = resp, orig
            c = self.active[k] = Connection(f"{self.zone[0]}{self.n}", orig, resp, ts,
                                            bool(new_syn))
        c.last, c.packets = ts, c.packets + 1
        of_orig = (src, sp) == c.orig
        if flags & SYN:
            c.isn[of_orig] = (seq + 1) & 0xFFFFFFFF
        if flags & SYN and flags & ACK and not of_orig:
            c.synack = True
        if flags & FIN:
            c.fin_o, c.fin_r = c.fin_o or of_orig, c.fin_r or not of_orig
        if flags & RST:
            c.rst_o, c.rst_r = c.rst_o or of_orig, c.rst_r or not of_orig
        if charge and PORT in (sp, dp) and sp != dp:
            c.bytes_ += len(charge)
            s = c.direction.get(of_orig)
            if s is None:
                s = c.direction[of_orig] = Direction(c.isn.get(of_orig))
            to_server = dp == PORT
            for tid, uid, pdu in s.segment(seq, charge, self.tally):
                if not pdu:
                    continue
                if to_server:
                    self._request(c, ts, src, sp, dst, dp, tid, uid, pdu)
                else:
                    self._response(c, ts, src, sp, dst, dp, tid, uid, pdu)
        if ts - self.last_scan > 1.0:
            self._scan(ts)

    def _request(self, c, ts, src, sp, dst, dp, tid, uid, pdu):
        r = request(pdu)
        r.update(ts=ts, tid=tid, uid=uid, orig=(src, sp), resp=(dst, dp))
        c.wait.setdefault(tid, deque()).append(r)
        self.tally["requests"] += 1

    def _response(self, c, ts, src, sp, dst, dp, tid, uid, pdu):
        self.tally["responses"] += 1
        rep = response(pdu)
        q = c.wait.get(tid)
        if not q:
            self.tally["orphelines"] += 1
            self._write_tr(None, rep, ts, c, (src, sp), uid, tid, "orpheline")
            return
        req = q.popleft()
        if not q:
            del c.wait[tid]
        status = "apparie" if rep["fc"] == req["fc"] else "fc_incoherent"
        if status == "fc_incoherent":
            self.tally["fc_incoherents"] += 1
        self._write_tr(req, rep, ts, c, (src, sp), uid, tid, status)

    def _write_tr(self, req, rep, ts_rep, c, rep_src, uid, tid, status):
        """req None: orphan response (empty request fields, connection quadruple)."""
        if req is not None:
            orig, resp, fc, ts_req = req["orig"], req["resp"], req["fc"], req["ts"]
            addr, qty, vals = req.get("address", ""), req.get("quantity", ""), req.get("values") or []
        else:
            orig, resp, fc, ts_req = c.orig, c.resp, rep["fc"], None
            addr = qty = ""
            vals = []
        line = (
            f"{ts_req:.6f}" if ts_req is not None else "",
            f"{ts_rep:.6f}" if ts_rep is not None else "",
            self.zone, c.cx, orig[0], orig[1], resp[0], resp[1], tid, uid, fc, addr, qty,
            ";".join(map(str, vals[:VALUES_MAX])),
            rep.get("exception", "") if rep else "",
            status, echo(req, rep) if (req and rep) else "na",
            f"{(ts_rep - ts_req) * 1000:.3f}" if (req and ts_rep is not None) else "",
            f"{rep_src[0]}:{rep_src[1]}" if rep_src else "", c.cx if rep else "")
        if self.read_vals:
            line += (";".join(map(str, values_read(req, rep)[:VALUES_MAX])),)
        self.tr.writerow(line)
        self.tally[f"status_{status}"] += 1

    def _without_response(self, c, limit=None):
        for tid in list(c.wait):
            q = c.wait[tid]
            while q and (limit is None or q[0]["ts"] < limit):
                req = q.popleft()
                self._write_tr(req, None, None, c, None, req["uid"], tid, "without_response")
            if not q:
                del c.wait[tid]

    def _scan(self, ts):
        self.last_scan = ts
        for k, c in list(self.active.items()):
            if c.wait:
                self._without_response(c, ts - TIMEOUT_S)
            if ts - c.last > IDLE_S:
                self._close(k, c)

    def _close(self, k, c):
        self._without_response(c)
        self.cxo.writerow((c.cx, self.zone, c.orig[0], c.orig[1], c.resp[0], c.resp[1],
                           f"{c.start:.6f}", f"{c.last:.6f}", c.state_zeek(), c.packets,
                           c.bytes_))
        self.tally[f"state_{c.state_zeek()}"] += 1
        self.active.pop(k, None)

    def finish(self):
        for k, c in list(self.active.items()):
            self._close(k, c)


def analyse(sources, zone: str, output: Path, manifest: dict, require_manifest=True,
             read_vals: bool = False) -> Counter:
    """Unit (batch, zone) -> transactions, connections and summary files."""
    output.mkdir(parents=True, exist_ok=True)
    tally: Counter = Counter()
    ftr, fcx = output / f"{zone}.transactions.csv.gz", output / f"{zone}.connections.csv.gz"
    with gzip.open(f"{ftr}.part", "wt", newline="", encoding="utf-8") as htr, \
         gzip.open(f"{fcx}.part", "wt", newline="", encoding="utf-8") as hcx:
        wtr, wcx = csv.writer(htr), csv.writer(hcx)
        wtr.writerow(COL_TR + ([COL_READ] if read_vals else [])); wcx.writerow(COL_CX)
        an = Parser(zone, wtr, wcx, tally, read_vals)
        for ts, link, frame in packets(sources, manifest, tally, require_manifest):
            tally["packets"] += 1
            d = decode(link, frame)
            if d is None:
                continue
            tally["tcp"] += 1
            src, dst, sp, dp, seq, flags, charge = d
            an.packet(ts, src, dst, sp, dp, seq, flags, charge)
        an.finish()
    Path(f"{ftr}.part").replace(ftr)
    Path(f"{fcx}.part").replace(fcx)
    (output / f"{zone}.summary.json").write_text(json.dumps(dict(tally), indent=1, ensure_ascii=False))
    return tally



class ExtracteurV3(FZ.Extractor):
    """Same windows, columns and labels as the Zeek window extractor, fed by v3 transactions and connections."""

    def transaction(self, zone: str, r: dict) -> None:
        ts = float(r["ts_req"] or r["ts_rep"]) * 1000.0
        f = self._f(zone, r["orig_h"], r["resp_h"], ts)
        if f is None:
            return
        fc = int(r["fc"]) if r["fc"] != "" else None
        if r["status"] != "orpheline":
            f.ts.append(ts)
            f.fc[fc if fc in FZ.FC_TRACKED else "autre"] += 1
            if r["address"] != "" and len(f.addr) < FZ.ADDRESSES_MAX:
                f.addr.add(int(r["address"]))
            if r["quantity"] != "":
                q = int(r["quantity"])
                f.q_n, f.q_s = f.q_n + 1, f.q_s + q
                f.q_max = q if f.q_max is None else max(f.q_max, q)
            if fc in (5, 6, 15, 16):
                f.write += 1
                vs = [float(v) for v in r["values"].split(";") if v != ""]
                if vs:
                    f.v_n += len(vs)
                    f.v_min = min(vs) if f.v_min is None else min(f.v_min, *vs)
                    f.v_max = max(vs) if f.v_max is None else max(f.v_max, *vs)
        if r["status"] in ("without_response", "orpheline"):
            f.non_app += 1
        if r["exception"] != "":
            f.exc += 1

    def connection(self, zone: str, r: dict) -> None:
        f = self._f(zone, r["orig_h"], r["resp_h"], float(r["start"]) * 1000.0)
        if f is None:
            return
        f.cx += 1
        f.states[r["state"]] += 1
        f.ports.add(r["resp_p"])


def _read(f: Path):
    with gzip.open(f, "rt", newline="", encoding="utf-8") as h:
        yield from csv.DictReader(h)


def read_exclusions(f: Path | None) -> dict[str, set[str]]:
    """Connections to discard (orchestrator instrumentation), zone -> {cx}."""
    out: dict[str, set[str]] = {}
    if f is None:
        return out
    for r in _read(Path(f)):
        out.setdefault(r["zone"], set()).add(r["cx"])
    return out


def windows(dossier: Path, zones, truth: Path, start: float, end: float, output: Path,
             w_ms: float = 10_000.0, exclude: dict[str, set[str]] | None = None) -> Counter:
    """Per zone: connections and transactions merged in time order into 10 s windows."""
    exclude = exclude or {}
    start, end = math.floor(start / w_ms) * w_ms, math.ceil(end / w_ms) * w_ms
    iv = E.load_intervals(truth)
    output.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(f"{output}.part", "wt", newline="", encoding="utf-8") as fo:
        w = csv.DictWriter(fo, fieldnames=FZ.COLUMNS)
        w.writeheader()
        ex = ExtracteurV3(w_ms, iv, start, end, w)
        for z in zones:
            ftr, fcx = dossier / f"{z}.transactions.csv.gz", dossier / f"{z}.connections.csv.gz"
            if not ftr.exists():
                continue
            ex_z = exclude.get(z, set())
            cx = []
            for r in _read(fcx):
                if r["cx"] in ex_z:
                    ex.tally["cx_excluded"] += 1
                    continue
                cx.append((float(r["start"]) * 1000.0, r["orig_h"], r["resp_h"], r["state"], r["resp_p"]))
            cx.sort(key=lambda x: x[0])
            j = 0
            for k, r in enumerate(_read(ftr)):
                if ex_z and (r["cx"] in ex_z or r.get("rep_cx") in ex_z):
                    ex.tally["tr_excluded"] += 1
                    continue
                ts = float(r["ts_req"] or r["ts_rep"]) * 1000.0
                while j < len(cx) and cx[j][0] <= ts:
                    t, a, b, state, port = cx[j]
                    ex.connection(z, {"orig_h": a, "resp_h": b, "start": t / 1000.0, "state": state, "resp_p": port})
                    j += 1
                ex.transaction(z, r)
                if k % 100_000 == 0:
                    ex.clear(ts - 60_000)
            for t, a, b, state, port in cx[j:]:
                ex.connection(z, {"orig_h": a, "resp_h": b, "start": t / 1000.0, "state": state, "resp_p": port})
            ex.clear(math.inf)
    Path(f"{output}.part").replace(output)
    return ex.tally



def _duplicates_external(keys, dossier: Path) -> int:
    """Number of repeated keys by external sort: bounded memory whatever the volume."""
    import subprocess
    import tempfile
    with tempfile.NamedTemporaryFile("w", dir=dossier, prefix=".keys-", suffix=".txt",
                                     delete=False, encoding="utf-8") as h:
        for k in keys:
            h.write(k)
            h.write("\n")
        name = h.name
    try:
        out = subprocess.run(f"LC_ALL=C sort -S 512M -T '{dossier}' '{name}' | uniq -d -c | "
                             "awk '{s += $1 - 1} END {print s + 0}'",
                             shell=True, check=True, capture_output=True, text=True).stdout
        return int(out.strip() or 0)
    finally:
        Path(name).unlink(missing_ok=True)


def check(dossier: Path, zones) -> dict:
    """No duplicate (cx, tid, ts_req); every paired response comes from the server of the request on the same connection."""
    res = {}
    for z in zones:
        f = dossier / f"{z}.transactions.csv.gz"
        if not f.exists():
            continue
        n_rep, outside_cx, statuses, echoes, anomalies = 0, 0, Counter(), Counter(), Counter()

        def keys():
            nonlocal n_rep, outside_cx
            for r in _read(f):
                statuses[r["status"]] += 1
                if r["status"] != "apparie":
                    anomalies[f"{r['orig_h']}->{r['resp_h']} {r['status']} fc{r['fc']}"] += 1
                if r["status"] in ("apparie", "fc_incoherent"):
                    n_rep += 1
                    outside_cx += r["rep_cx"] != r["cx"] or r["rep_src"] != f"{r['resp_h']}:{r['resp_p']}"
                    if r["fc"] in ("5", "6", "15", "16"):
                        echoes[r["echo"]] += 1
                if r["ts_req"]:
                    yield f"{r['cx']}\t{r['tid']}\t{r['ts_req']}"

        duplicates = _duplicates_external(keys(), dossier)
        res[z] = dict(transactions=sum(statuses.values()), statuses=dict(statuses), duplicates=duplicates,
                      responses_matched=n_rep, outside_connection=outside_cx,
                      part_in_connection=(n_rep - outside_cx) / n_rep if n_rep else 1.0,
                      echoes_write=dict(echoes), anomalies_par_pair=dict(anomalies.most_common(12)),
                      compliant=duplicates == 0 and outside_cx == 0)
    return res



def compare(dossier: Path, zones, executions: list[dict], zeek_dirs) -> list[dict]:
    """Per execution and zone: requests, writes, exceptions and unpaired transactions compared with ICSNPP."""
    import bisect
    archives = {}
    for d in zeek_dirs:
        for p in Path(d).rglob("*.zeek.tar.gz"):
            z = FZ.ts_name(p.name)
            if z and z[0] in zones:
                archives.setdefault(p.name, (z[1], z[0], p))
    archives = sorted(archives.values(), key=lambda x: x[0])
    res = {}
    for batch in sorted({e["batch"] for e in executions}):
        ex = sorted((e for e in executions if e["batch"] == batch), key=lambda e: e["t0_ms"])
        starts = [e["t0_ms"] for e in ex]
        for z in zones:
            ftr = dossier / batch / f"{z}.transactions.csv.gz"
            if not ftr.exists():
                continue
            c3 = {e["execution_id"]: Counter() for e in ex}
            idx = {e["execution_id"]: {} for e in ex}
            for r in _read(ftr):
                ts = float(r["ts_req"] or r["ts_rep"]) * 1000.0
                i = bisect.bisect_right(starts, ts) - 1
                if i < 0 or ts >= ex[i]["t1_ms"] or E.zone_ip(r["orig_h"]) not in (z, "autre"):
                    continue
                eid, c = ex[i]["execution_id"], c3[ex[i]["execution_id"]]
                if r["status"] != "orpheline":
                    c["requests"] += 1
                    c["writes"] += r["fc"] in ("5", "6", "15", "16")
                    idx[eid].setdefault((r["orig_h"], r["orig_p"], r["resp_h"], r["resp_p"], r["tid"]),
                                        []).append((ts, r["fc"]))
                c["non_matched"] += r["status"] in ("without_response", "orpheline")
                c["exceptions"] += r["exception"] != ""
            for e in ex:
                t0, t1, eid = e["t0_ms"], e["t1_ms"], e["execution_id"]
                cz, views, found, same = Counter(), set(), 0, 0
                for t, zone, p in archives:
                    if zone != z or not (t0 - 600_000 <= t <= t1):
                        continue
                    with tarfile.open(p) as tf:
                        for lz in FZ.rows_json(tf, "modbus_detailed.log"):
                            ts = float(lz.get("ts", 0)) * 1000.0
                            a = lz.get("id.orig_h", "")
                            if not t0 <= ts < t1 or E.zone_ip(a) not in (z, "autre"):
                                continue
                            cz["rows_raw"] += 1
                            dkey = json.dumps(lz, sort_keys=True)
                            if dkey in views:
                                cz["duplicates"] += 1
                                continue
                            views.add(dkey)
                            fc = FZ.code_function(lz.get("func"))
                            cz["requests"] += 1
                            cz["writes"] += fc in (5, 6, 15, 16)
                            cz["non_matched"] += lz.get("matched") is False
                            k = (a, str(lz.get("id.orig_p", "")), lz.get("id.resp_h", ""),
                                 str(lz.get("id.resp_p", "")), str(lz.get("tid", lz.get("trans_id", ""))))
                            cand = [x for x in idx[eid].get(k, ()) if abs(x[0] - ts) < 5]
                            found += bool(cand)
                            same += any(x[1] == str(fc) for x in cand)
                res[(eid, z)] = dict(execution=eid, batch=batch, scenario=e.get("scenario", ""), zone=z,
                                     v3=dict(c3[eid]), zeek=dict(cz), zeek_found_v3=found,
                                     same_fc=same)
    return [res[k] for k in sorted(res)]



def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("transactions")
    t.add_argument("--plan", required=True, help="plan de fusion d'A1 (pret-v3/plan-fusion.json)")
    t.add_argument("--unite", required=True, help="<batch>/<zone>")
    t.add_argument("--output", required=True, help="batch folder")
    t.add_argument("--manifest", action="append", default=None)
    f = sub.add_parser("windows")
    f.add_argument("--dossier", required=True)
    f.add_argument("--truth", required=True)
    f.add_argument("--period-of", required=True, help="CSV batch: period = [min first_seen, max last_seen]")
    f.add_argument("--output", required=True)
    f.add_argument("--zones", default="field,supervision,iiot")
    f.add_argument("--exclude-cx", help="RA.3: discarded connections (CSV gz, columns zone, cx)")
    f.add_argument("--tally", help="RA.3: JSON summary written here (counters, including exclusions)")
    c = sub.add_parser("check")
    c.add_argument("--dossier", required=True)
    c.add_argument("--zones", default="field,supervision,iiot")
    k = sub.add_parser("comparer")
    k.add_argument("--root", required=True, help="parent folder of the batches (modbus-v3)")
    k.add_argument("--executions", required=True, help="JSON: [{execution_id, batch, t0_ms, t1_ms}]")
    k.add_argument("--zeek", action="append", required=True)
    k.add_argument("--zones", default="field,supervision,iiot")
    o = ap.parse_args()
    if o.cmd == "transactions":
        plan = english(json.loads(Path(o.plan).read_text(encoding="utf-8")))[o.unite]
        man = read_manifest(o.manifest or [f"{NAS}/manifest.csv"])
        sources = [p for seg in plan["segments"] for p in seg]
        b = analyse(sources, plan["zone"], Path(o.output), man)
        print(f"{o.unite} : {b['pcap_read']} pcap ({b['digests_ok']} hashes OK), {b['packets']} packets; "
              f"requests {b['requests']}, responses {b['responses']}, paired {b['status_apparie']}, "
              f"without response {b['status_without_response']}, orphans {b['status_orpheline']}, "
              f"inconsistent fc {b['status_fc_incoherent']} ; retransmissions {b['retransmissions']}, "
              f"out of order {b['outside_order']}, gaps skipped {b['gaps_skipped']}, resynchronisations "
              f"{b['resynchronisations']}")
    elif o.cmd == "windows":
        d0, d1 = FZ.period_of_batch(Path(o.period_of))
        b = windows(Path(o.dossier), o.zones.split(","), Path(o.truth), d0, d1, Path(o.output),
                     exclude=read_exclusions(o.exclude_cx))
        if o.tally:
            Path(o.tally).write_text(json.dumps(dict(b), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"{Path(o.output).name} : {b['windows']} windows ({b['without_modbus']} without Modbus, "
              f"{b['spans_boundary']} straddling); transit discarded {b['duplicates_transit']} ; "
              f"instrumentation discarded: {b['cx_excluded']} connections, {b['tr_excluded']} transactions ; "
              + ", ".join(f"{x[4:]}={v}" for x, v in sorted(b.items()) if x.startswith("cls_")))
    elif o.cmd == "check":
        r = check(Path(o.dossier), o.zones.split(","))
        print(json.dumps(r, ensure_ascii=False, indent=1))
        sys.exit(0 if all(v["compliant"] for v in r.values()) else 1)
    elif o.cmd == "comparer":
        ex = english(json.loads(Path(o.executions).read_text(encoding="utf-8")))
        print(json.dumps(compare(Path(o.root), o.zones.split(","), ex, o.zeek), ensure_ascii=False))


if __name__ == "__main__":
    main()
