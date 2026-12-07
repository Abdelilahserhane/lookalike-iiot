"""Tests of the Modbus relay, against a local fake PLC (standard library only).

    python3 -m unittest discover -s testbed/modbus-relay/tests -v
"""
from __future__ import annotations

import asyncio
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import relay
from collections import Counter


class FakePLC:
    """Answers function 3 (read registers) and 6 (write); counts the connections."""

    def __init__(self, mute: bool = False) -> None:
        self.connexions = 0
        self.clean_closes = 0
        self.durations: list[float] = []
        self.writes = 0
        self.mute = mute

    async def serve(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.connexions += 1
        t0 = asyncio.get_running_loop().time()
        try:
            while True:
                req = await relay.read_frame(r, None)
                if self.mute:
                    continue
                tid, unite, fc = req[0:2], req[6], req[7]
                if fc == 3:
                    n = struct.unpack(">H", req[10:12])[0]
                    pdu = bytes([fc, 2 * n]) + b"".join(struct.pack(">H", i) for i in range(n))
                else:
                    self.writes += 1
                    pdu = req[7:12]
                w.write(tid + b"\x00\x00" + struct.pack(">HB", len(pdu) + 1, unite) + pdu)
                await w.drain()
        except asyncio.IncompleteReadError:
            self.clean_closes += 1
            self.durations.append(asyncio.get_running_loop().time() - t0)
        finally:
            w.close()


def lecture(tid: int, addr: int = 1024, n: int = 4) -> bytes:
    return struct.pack(">HHHBBHH", tid, 0, 6, 1, 3, addr, n)


def ecriture(tid: int, addr: int = 1025, v: int = 1250) -> bytes:
    return struct.pack(">HHHBBHH", tid, 0, 6, 1, 6, addr, v)


class RelayBench(unittest.IsolatedAsyncioTestCase):
    cw = None

    async def start_bench(self, mode: str, mute: bool = False, inactivity: float = 0.1,
                     session=(1.5, 4.85)):
        self.plc = FakePLC(mute)
        self.srv_plc = await asyncio.start_server(self.plc.serve, "127.0.0.1", 0)
        port_plc = self.srv_plc.sockets[0].getsockname()[1]
        self.stats = Counter()
        lien = relay.Link(0, "127.0.0.1", port_plc, mode)
        r = relay.Relais(lien, inactivity, 0.5, self.stats, session=session,
                          rng=__import__("random").Random(5))
        self.srv_rel = await asyncio.start_server(r.serve, "127.0.0.1", 0)
        port_rel = self.srv_rel.sockets[0].getsockname()[1]
        self.cr, self.cw = await asyncio.open_connection("127.0.0.1", port_rel)

    async def asyncTearDown(self) -> None:
        if self.cw is None:
            return
        self.cw.close()
        for s in (self.srv_rel, self.srv_plc):
            s.close()

    async def transaction(self, frame: bytes) -> bytes:
        self.cw.write(frame)
        await self.cw.drain()
        return await relay.read_frame(self.cr, 2)

    async def cycles(self, n: int, requests: int = 3, periode: float = 0.3) -> None:
        tid = 0
        for _ in range(n):
            for _ in range(requests):
                tid += 1
                rep = await self.transaction(lecture(tid))
                self.assertEqual(struct.unpack(">H", rep[:2])[0], tid)
                self.assertEqual(rep[7], 3)
            await asyncio.sleep(periode)


class TestRelay(RelayBench):
    async def test_per_cycle_one_session_per_cycle(self):
        await self.start_bench("par_cycle")
        await self.cycles(5)
        await asyncio.sleep(0.2)
        self.assertEqual(self.plc.connexions, 5)
        self.assertEqual(self.plc.clean_closes, 5)
        self.assertEqual(self.stats["0:transactions"], 15)

    async def test_persistent_single_session(self):
        await self.start_bench("persistante")
        await self.cycles(5)
        self.assertEqual(self.plc.connexions, 1)

    async def test_write_relayed_once(self):
        await self.start_bench("par_cycle")
        rep = await self.transaction(ecriture(7))
        self.assertEqual(rep[7], 6)
        self.assertEqual(self.plc.writes, 1)

    async def test_mute_plc_exception_0x0b(self):
        await self.start_bench("par_cycle", mute=True)
        rep = await self.transaction(lecture(42))
        self.assertEqual(struct.unpack(">H", rep[:2])[0], 42)
        self.assertEqual(rep[7], 0x83)
        self.assertEqual(rep[8], 0x0B)
        self.assertEqual(self.stats["0:echecs"], 1)
        self.assertEqual(self.plc.connexions, 1)

    async def test_plc_absent_exception(self):
        await self.start_bench("par_cycle")
        self.srv_plc.close()
        await self.srv_plc.wait_closed()
        rep = await self.transaction(lecture(5))
        self.assertEqual(rep[8], 0x0B)


class TestSession(RelayBench):
    """Session mode, shortened times: sessions of 0.3 to 0.8 s, cycles of 0.1 s
        (idle 0.04 s), i.e. the equivalent of 1.5-4.85 s with 0.5 s cycles.
    """
    MIN, MAX = 0.3, 0.8

    async def test_durations_within_bounds(self):
        await self.start_bench("session", inactivity=0.04, session=(self.MIN, self.MAX))
        await self.cycles(40, requests=2, periode=0.1)
        await asyncio.sleep(self.MAX + 0.1)
        d = self.plc.durations
        self.assertGreaterEqual(len(d), 6)
        self.assertEqual(self.plc.clean_closes, self.plc.connexions)
        self.assertTrue(all(self.MIN - 0.01 <= x <= self.MAX + 0.1 for x in d), d)
        self.assertGreater(max(d) - min(d), 0.05)
        self.assertEqual(self.stats["0:transactions"], 80)

    async def test_closed_at_target_without_next_cycle(self):
        await self.start_bench("session", inactivity=0.04, session=(self.MIN, self.MAX))
        await self.cycles(1, requests=2, periode=0)
        await asyncio.sleep(self.MAX + 0.15)
        self.assertEqual(self.plc.connexions, 1)
        self.assertEqual(len(self.plc.durations), 1)
        self.assertTrue(self.MIN - 0.01 <= self.plc.durations[0] <= self.MAX + 0.05, self.plc.durations)

    async def test_write_relayed_once(self):
        await self.start_bench("session", inactivity=0.04, session=(self.MIN, self.MAX))
        rep = await self.transaction(ecriture(9))
        self.assertEqual(rep[7], 6)
        self.assertEqual(self.plc.writes, 1)



class TestSessionRule(unittest.TestCase):
    def test_closing_rule(self):
        r = relay.Relais(relay.Link(0, "h", 1, "session"), 0.15, 2, Counter(), session=(1.5, 4.85))
        self.assertFalse(r._close_at_end_of_cycle(1.0, 2.0, 2.0))
        self.assertTrue(r._close_at_end_of_cycle(1.6, 2.0, 0.5))
        self.assertFalse(r._close_at_end_of_cycle(1.6, 3.0, 0.5))
        self.assertFalse(r._close_at_end_of_cycle(1.6, 3.0, None))
        self.assertTrue(r._close_at_end_of_cycle(3.0, 3.0, None))
        with self.assertRaises(ValueError):
            relay.Relais(relay.Link(0, "h", 1, "session"), 0.15, 2, Counter(), session=(5, 1))


class TestConfig(unittest.TestCase):
    def test_links(self):
        l = relay.read_links("15021=172.30.20.11:502, 15022=172.30.20.12:502/persistante", "par_cycle")
        self.assertEqual(l[0], relay.Link(15021, "172.30.20.11", 502, "par_cycle"))
        self.assertEqual(l[1].mode, "persistante")

    def test_invalid_links(self):
        self.assertEqual(relay.read_links("1=a:502/session", "par_cycle")[0].mode, "session")
        for spec in ("", "abc", "15021=172.30.20.11", "1=a:502/autre", "1=a:502,1=b:502"):
            with self.assertRaises(ValueError):
                relay.read_links(spec, "par_cycle")


if __name__ == "__main__":
    unittest.main()
