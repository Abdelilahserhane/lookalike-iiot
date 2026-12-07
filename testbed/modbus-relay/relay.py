#!/usr/bin/env python3
"""Side-car Modbus TCP relay: enforces the session model towards the PLC.

The FUXA HMI keeps its Modbus connections open permanently; the relay lets each client keep its own
connection model (persistent or one session per polling cycle).
"""
from __future__ import annotations

import asyncio
import logging
import os
import random
import signal
import struct
from collections import Counter
from dataclasses import dataclass

log = logging.getLogger("relais")
MODES = ("par_cycle", "session", "persistante")
EXC_TARGET_SILENT = 0x0B


@dataclass(frozen=True)
class Link:
    port_local: int
    host: str
    port: int
    mode: str


def read_links(spec: str, mode_default: str) -> list[Link]:
    liens = []
    for chunk in (m.strip() for m in spec.split(",")):
        if not chunk:
            continue
        local, _, cible = chunk.partition("=")
        cible, _, mode = cible.partition("/")
        host, _, port = cible.rpartition(":")
        mode = (mode or mode_default).strip().lower()
        if not (local.strip().isdigit() and host and port.isdigit()) or mode not in MODES:
            raise ValueError(f"lien invalide : {chunk!r} (attendu port=ip:port[/mode])")
        liens.append(Link(int(local), host, int(port), mode))
    if not liens:
        raise ValueError("RELAIS_LIENS vide")
    if len({l.port_local for l in liens}) != len(liens):
        raise ValueError("ports locaux en double dans RELAIS_LIENS")
    return liens


async def read_frame(reader: asyncio.StreamReader, delay: float | None) -> bytes:
    """One complete Modbus TCP frame. The header is read with a timeout (safe cancellation)."""
    header = await asyncio.wait_for(reader.readexactly(7), delay) if delay else \
        await reader.readexactly(7)
    length = struct.unpack(">H", header[4:6])[0]
    if not 2 <= length <= 254:
        raise ValueError(f"longueur MBAP invalide : {length}")
    return header + await asyncio.wait_for(reader.readexactly(length - 1), 10)


def exception_for(request: bytes, code: int = EXC_TARGET_SILENT) -> bytes:
    tid, pid = request[0:2], request[2:4]
    unite, fonction = request[6], request[7] if len(request) > 7 else 0
    return tid + pid + struct.pack(">HBBB", 3, unite, (fonction | 0x80) & 0xFF, code)


class Relais:
    def __init__(self, lien: Link, inactivity: float, delay: float, stats: Counter,
                 session: tuple[float, float] = (1.5, 4.85), rng: random.Random | None = None,
                 clock=None) -> None:
        self.lien, self.inactivity, self.delay, self.stats = lien, inactivity, delay, stats
        if not 0 < session[0] <= session[1]:
            raise ValueError(f"bornes de session invalides : {session}")
        self.session = session
        self.rng = rng or random.Random()
        self.clock = clock or (lambda: asyncio.get_running_loop().time())

    async def _close(self, amont) -> None:
        if amont is None:
            return
        _, w = amont
        w.close()
        try:
            await w.wait_closed()
        except (ConnectionError, OSError):
            pass

    async def _open(self):
        r, w = await asyncio.wait_for(asyncio.open_connection(self.lien.host, self.lien.port), self.delay)
        self.stats[f"{self.lien.port_local}:sessions"] += 1
        return r, w

    def _close_at_end_of_cycle(self, age: float, cible: float, periode: float | None) -> bool:
        """Session mode: close the upstream session at the end of the cycle that just finished?"""
        if age < self.session[0]:
            return False
        if age >= cible:
            return True
        return periode is not None and age + periode > cible

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        amont = None
        mode = self.lien.mode
        en_cycle = False
        start_session = cible = 0.0
        start_cycle = None
        periode = None
        try:
            while True:
                if amont is None or mode == "persistante":
                    delay = None
                elif en_cycle:
                    delay = self.inactivity
                elif mode == "session":
                    delay = max(0.01, cible - (self.clock() - start_session))
                else:
                    delay = None
                try:
                    request = await read_frame(reader, delay)
                except asyncio.TimeoutError:
                    if mode == "par_cycle" or not en_cycle:
                        await self._close(amont)
                        amont = None
                    elif self._close_at_end_of_cycle(self.clock() - start_session, cible, periode):
                        await self._close(amont)
                        amont = None
                    en_cycle = False
                    continue
                except (asyncio.IncompleteReadError, ConnectionError):
                    break
                if not en_cycle:
                    t = self.clock()
                    if start_cycle is not None:
                        periode = t - start_cycle
                    start_cycle = t
                    en_cycle = True
                reponse = None
                while True:
                    reused = amont is not None
                    try:
                        if amont is None:
                            amont = await self._open()
                            start_session = self.clock()
                            cible = self.rng.uniform(*self.session)
                        amont[1].write(request)
                        await amont[1].drain()
                        reponse = await read_frame(amont[0], self.delay)
                        break
                    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError,
                            OSError, ValueError):
                        await self._close(amont)
                        amont = None
                        if not reused:
                            break
                if reponse is None:
                    self.stats[f"{self.lien.port_local}:echecs"] += 1
                    reponse = exception_for(request)
                else:
                    self.stats[f"{self.lien.port_local}:transactions"] += 1
                writer.write(reponse)
                await writer.drain()
        except ValueError as e:
            log.warning("port %d : %s, connexion locale fermée", self.lien.port_local, e)
        finally:
            await self._close(amont)
            writer.close()


async def bilan(stats: Counter, periode: float, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), periode)
        except asyncio.TimeoutError:
            log.info("bilan : %s", dict(sorted(stats.items())) or "aucune requête")


async def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    mode = os.environ.get("MODBUS_CONNEXION", "par_cycle").strip().lower()
    if mode not in MODES:
        raise SystemExit(f"MODBUS_CONNEXION inconnue : {mode} ({' | '.join(MODES)})")
    try:
        liens = read_links(os.environ.get("RELAIS_LIENS", ""), mode)
    except ValueError as e:
        raise SystemExit(str(e))
    listen = os.environ.get("RELAIS_ECOUTE", "127.0.0.1")
    inactivity = float(os.environ.get("RELAIS_INACTIVITE_S", "0.15"))
    delay = float(os.environ.get("RELAIS_DELAI_S", "2"))
    period_summary = float(os.environ.get("RELAIS_BILAN_S", "300"))
    session = (float(os.environ.get("RELAIS_SESSION_MIN_S", "1.5")),
               float(os.environ.get("RELAIS_SESSION_MAX_S", "4.85")))
    graine = os.environ.get("RELAIS_GRAINE", "").strip()
    rng = random.Random(graine) if graine else random.Random()

    stats: Counter = Counter()
    servers = []
    for l in liens:
        try:
            r = Relais(l, inactivity, delay, stats, session=session, rng=rng)
        except ValueError as e:
            raise SystemExit(str(e))
        servers.append(await asyncio.start_server(r.serve, listen, l.port_local))
        log.info("%s:%d -> %s:%d (%s, inactivité %.2f s%s)", listen, l.port_local, l.host, l.port,
                 l.mode, inactivity,
                 f", session {session[0]:.2f}–{session[1]:.2f} s" if l.mode == "session" else "")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    tasks = [asyncio.create_task(bilan(stats, period_summary, stop))] if period_summary > 0 else []
    await stop.wait()
    for s in servers:
        s.close()
    for t in tasks:
        t.cancel()
    log.info("arrêt ; bilan final : %s", dict(sorted(stats.items())))


if __name__ == "__main__":
    asyncio.run(main())
