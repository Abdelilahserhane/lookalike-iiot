"""Validation probe: temporarily replaces the PLC.

On/off level control between two thresholds over Modbus TCP for a given duration; prints one line per
cycle.
"""
from __future__ import annotations

import argparse
import asyncio
import time

from pymodbus.client import AsyncModbusTcpClient

from . import regmap as R


async def run(host: str, port: int, duree: float, bas: float, haut: float) -> int:
    c = AsyncModbusTcpClient(host, port=port)
    if not await c.connect():
        print(f"ERREUR : connexion Modbus impossible vers {host}:{port}")
        return 1
    t0 = time.monotonic()
    pump = False
    cycles = 0
    lvl_min, lvl_max = 99.0, 0.0
    print("   t(s)  niveau(m)  q_in(L/min)  q_out(L/min)  pompe  LSH LSL")
    try:
        while (t := time.monotonic() - t0) < duree:
            ir = (await c.read_input_registers(0, count=5, device_id=1)).registers
            di = (await c.read_discrete_inputs(0, count=4, device_id=1)).bits
            lvl = ir[R.IR_LEVEL_MM] / 1000
            lvl_min, lvl_max = min(lvl_min, lvl), max(lvl_max, lvl)
            if lvl <= bas and not pump:
                pump, cycles = True, cycles + 1
            elif lvl >= haut and pump:
                pump = False
            await c.write_coil(R.CO_PUMP_RUN, pump, device_id=1)
            print(f"{t:7.1f}  {lvl:9.3f}  {ir[R.IR_Q_IN]/10:11.1f}  {ir[R.IR_Q_OUT]/10:12.1f}"
                  f"  {'ON ' if di[R.DI_PUMP_RUNNING] else 'off'}    {int(di[R.DI_LSH])}   {int(di[R.DI_LSL])}")
            await asyncio.sleep(1.0)
    finally:
        await c.write_coil(R.CO_PUMP_RUN, False, device_id=1)
        c.close()
    print(f"\nBilan : {cycles} démarrage(s) de pompe, niveau entre {lvl_min:.3f} et {lvl_max:.3f} m")
    ok = cycles >= 1 and bas - 0.1 <= lvl_min and lvl_max <= haut + 0.1
    print("Régulation : OK" if ok else "Régulation : À VÉRIFIER")
    return 0 if ok else 2


def main() -> None:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("--host", default="process")
    a.add_argument("--port", type=int, default=502)
    a.add_argument("--duree", type=float, default=300)
    a.add_argument("--bas", type=float, default=0.8)
    a.add_argument("--haut", type=float, default=1.2)
    o = a.parse_args()
    raise SystemExit(asyncio.run(run(o.host, o.port, o.duree, o.bas, o.haut)))


if __name__ == "__main__":
    main()
