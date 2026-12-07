"""Simulated process server: fixed-step physical loop + Modbus TCP I/O + physical truth journal.

Environment variables (defaults in brackets):
    SIM_DT_S          simulation step in seconds               [0.1]
    SIM_LEVEL0_M      initial level                            [1.0]
    SIM_SEED          sensor noise seed (empty = random)
    SIM_TEMP0_C       initial tank temperature                 [20]
    SIM_DEMAND_BASE_LMIN  base demand, L/min (0 = none)        [0]
    SIM_DEMAND_PEAK_LMIN  added peak demand, L/min             [0]
    SIM_DAY_ACCEL     simulated day acceleration (1 = real UTC time) [1]
    SIM_TOD_OFFSET_S  offset of the simulated time of day, s (reproducible slot) [0]
    SIS_WATCHDOG_S    loss of the PLC-3 heartbeat -> safe state [3]
    PLANT_STATE_FILE  physical state for the MQTT sensors (empty = not written)
    PLANT_EVERY       write the state 1 step out of N          [5]
    MODBUS_HOST       listening address                        [0.0.0.0]
    MODBUS_PORT       Modbus TCP port                          [502]
    TRUTH_DIR         truth journal folder                     [/data/truth]
    TRUTH_EVERY       write 1 step out of N (1 = 10 Hz)        [1]
    LOG_LEVEL         logging level                            [INFO]

Truth journal (JSONL, one file per UTC hour): NOISE-FREE physical state, commands received from the
PLC and events (overflow, empty tank, command change, safety, pump faults). It is the reference for
labelling and for comparing a declared change with its actual physical effect.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import time
from datetime import datetime, timezone
from pathlib import Path

from pymodbus.datastore import (ModbusDeviceContext, ModbusSequentialDataBlock,
                                ModbusServerContext)
from pymodbus.server import ModbusTcpServer

from . import regmap as R
from .model import Commands, Params, TankProcess

FC_CO, FC_DI, FC_HR, FC_IR = 1, 2, 3, 4
log = logging.getLogger("process")


def env(name: str, default: str) -> str:
    return os.environ.get(name, default)


class TruthLog:
    """Hourly JSONL, line by line, flushed every second."""

    def __init__(self, directory: str) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._hour: str | None = None
        self._fh = None
        self._last_flush = 0.0

    def write(self, rec: dict) -> None:
        hour = rec["ts"][:13].replace("-", "")
        if hour != self._hour:
            if self._fh:
                self._fh.close()
            self._hour = hour
            self._fh = open(self.dir / f"process_truth_{hour}.jsonl", "a", encoding="utf-8")
        self._fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
        now = time.monotonic()
        if now - self._last_flush >= 1.0:
            self._fh.flush()
            self._last_flush = now

    def close(self) -> None:
        if self._fh:
            self._fh.close()


def build_context() -> tuple[ModbusServerContext, ModbusDeviceContext]:
    dev = ModbusDeviceContext(
        co=ModbusSequentialDataBlock(0, [False] * R.N_CO),
        di=ModbusSequentialDataBlock(0, [False] * R.N_DI),
        hr=ModbusSequentialDataBlock(0, [0] * R.N_HR),
        ir=ModbusSequentialDataBlock(0, [0] * R.N_IR),
    )
    for addr, val in R.CO_DEFAULTS.items():
        dev.setValues(FC_CO, addr, [val])
    for addr, val in R.HR_DEFAULTS.items():
        dev.setValues(FC_HR, addr, [val])
    return ModbusServerContext(devices=dev, single=True), dev


def read_commands(dev: ModbusDeviceContext) -> Commands:
    co = dev.getValues(FC_CO, 0, 6)
    hr = dev.getValues(FC_HR, 0, 5)
    return Commands(
        pump_run=bool(co[R.CO_PUMP_RUN]),
        pump_speed_sp=hr[R.HR_PUMP_SPEED_SP] / 1000.0,
        valve_sp=hr[R.HR_VALVE_SP] / 1000.0,
        pump2_run=bool(co[R.CO_PUMP2_RUN]),
        pump2_speed_sp=hr[R.HR_PUMP2_SPEED_SP] / 1000.0,
        heater_run=bool(co[R.CO_HEATER_RUN]),
        heater_sp=hr[R.HR_HEATER_SP] / 1000.0,
        sis_pumps_permit=bool(co[R.CO_SIS_PUMPS_PERMIT]),
        sis_heater_permit=bool(co[R.CO_SIS_HEATER_PERMIT]),
        sis_drain_open=bool(co[R.CO_SIS_DRAIN_OPEN]),
        sis_heartbeat=hr[R.HR_SIS_HEARTBEAT],
    )


def publish(dev: ModbusDeviceContext, proc: TankProcess) -> None:
    m = proc.measure()
    dev.setValues(FC_IR, 0, [
        R.u16(m.level_m * 1000),
        R.u16(m.q_in_m3s * R.M3S_TO_DL_MIN),
        R.u16(m.q_out_m3s * R.M3S_TO_DL_MIN),
        R.u16(m.pump_speed * 1000),
        R.u16(m.valve_pos * 1000),
        R.u16(m.pump2_speed * 1000),
        R.u16(m.temp_c * 10),
        R.u16(m.level2_m * 1000),
        R.u16(m.temp2_c * 10),
        R.u16(m.q_request_m3s * R.M3S_TO_DL_MIN),
        R.u16(m.heater_w / 100),
        R.u16(m.t_in_c * 10),
    ])
    dev.setValues(FC_DI, 0, [m.pump_running, m.lsh, m.lsl, m.overflow,
                             m.pump2_running, m.pump1_fault, m.pump2_fault, m.lshh,
                             m.heater_on, m.sis_trip, m.sis_armed])


CMD_TRACED = ("pump_run", "pump_speed_sp", "valve_sp", "pump2_run", "pump2_speed_sp",
              "heater_run", "heater_sp", "sis_pumps_permit", "sis_heater_permit",
              "sis_drain_open")


def utc_tod_s(accel: float = 1.0) -> float:
    """Simulated time of day (s): real UTC time, optionally accelerated, then shifted by SIM_TOD_OFFSET_S."""
    offset = float(os.environ.get("SIM_TOD_OFFSET_S", "0"))
    return (time.time() * accel + offset) % 86_400.0


class PlantStateFile:
    """Physical state written atomically (shared tmpfs, read by the sensors)."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.tmp = self.path.with_suffix(".tmp")
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, ts: str, state: dict) -> None:
        self.tmp.write_text(json.dumps({"ts": ts, **state}, separators=(",", ":")))
        os.replace(self.tmp, self.path)


def truth_record(ts: str, proc: TankProcess, cmd: Commands, events: list[dict]) -> dict:
    s = proc.s
    return {
        "ts": ts,
        "t": round(s.t_s, 3),
        "level_m": round(s.level_m, 5),
        "q_in_lmin": round(s.q_in_m3s * 60_000, 3),
        "q_out_lmin": round(s.q_out_m3s * 60_000, 3),
        "pump_speed": round(s.pump_speed, 4),
        "valve_pos": round(s.valve_pos, 4),
        "cmd": {k: getattr(cmd, k) for k in CMD_TRACED},
        "overflow_m3": round(s.overflow_m3, 6),
        "pump2_speed": round(s.pump2_speed, 4),
        "q_dem_lmin": round(s.q_request_m3s * 60_000, 3),
        "temp_c": round(s.temp_c, 3),
        "heater_kw": round(s.heater_w / 1000, 3),
        "t_amb_c": round(s.t_amb_c, 2),
        "t_in_c": round(s.t_in_c, 2),
        "tod_s": round(proc.tod_s, 1),
        "pump_fault": list(s.pump_fault),
        "sis": {"armed": s.sis_armed, "watchdog_lost": s.sis_watchdog_lost, "trip": s.sis_trip},
        "energy_kwh": round(s.energy_kwh, 5),
        **({"events": events} if events else {}),
    }


async def control_loop(dev: ModbusDeviceContext, proc: TankProcess, dt: float,
                       truth: TruthLog, every: int, stop: asyncio.Event, *,
                       day_accel: float | None = None, plant: PlantStateFile | None = None,
                       plant_every: int = 5) -> None:
    """Fixed-step loop. `day_accel` None = free simulated day (tests)."""
    prev_cmd: Commands | None = None
    k = 0
    next_t = time.monotonic()
    late = 0
    while not stop.is_set():
        cmd = read_commands(dev)
        events: list[dict] = []
        if prev_cmd is not None:
            for name in CMD_TRACED:
                old, new = getattr(prev_cmd, name), getattr(cmd, name)
                if old != new:
                    events.append({"type": "cmd_change", "var": name, "old": old, "new": new})
        prev_cmd = cmd
        proc.cmd = cmd

        s = proc.step(dt, None if day_accel is None else utc_tod_s(day_accel))
        publish(dev, proc)
        events += [{"type": e} for e in s.events]

        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        if events or k % every == 0:
            truth.write(truth_record(ts, proc, cmd, events))
        if plant is not None and k % plant_every == 0:
            try:
                plant.write(ts, proc.plant_state())
            except OSError as exc:
                if k % 600 == 0:
                    log.warning("état physique non écrit : %s", exc)
        for e in events:
            log.info("événement %s", e)

        k += 1
        next_t += dt
        delay = next_t - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)
        else:
            late += 1
            if late % 100 == 1:
                log.warning("boucle en retard de %.1f ms (%d pas en retard)", -delay * 1000, late)
            if -delay > 10 * dt:
                next_t = time.monotonic()


def params_from_env() -> Params:
    lmin = 1 / 60_000
    return Params(
        demand_base_m3s=float(env("SIM_DEMAND_BASE_LMIN", "0")) * lmin,
        demand_peak_m3s=float(env("SIM_DEMAND_PEAK_LMIN", "0")) * lmin,
        sis_watchdog_s=float(env("SIS_WATCHDOG_S", "3")),
    )


async def main() -> None:
    logging.basicConfig(level=env("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    dt = float(env("SIM_DT_S", "0.1"))
    seed = env("SIM_SEED", "")
    accel = float(env("SIM_DAY_ACCEL", "1"))
    proc = TankProcess(params_from_env(),
                       level0_m=float(env("SIM_LEVEL0_M", "1.0")),
                       temp0_c=float(env("SIM_TEMP0_C", "20")),
                       tod0_s=utc_tod_s(accel),
                       seed=int(seed) if seed else None)
    ctx, dev = build_context()
    publish(dev, proc)

    truth = TruthLog(env("TRUTH_DIR", "/data/truth"))
    host, port = env("MODBUS_HOST", "0.0.0.0"), int(env("MODBUS_PORT", "502"))
    server = ModbusTcpServer(context=ctx, address=(host, port))

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    log.info("procédé démarré : dt=%.3f s, Modbus %s:%d, vérité -> %s, demande %.0f+%.0f L/min",
             dt, host, port, truth.dir, proc.p.demand_base_m3s * 60_000,
             proc.p.demand_peak_m3s * 60_000)
    srv_task = asyncio.create_task(server.serve_forever())
    try:
        plant_path = env("PLANT_STATE_FILE", "")
        await control_loop(dev, proc, dt, truth, int(env("TRUTH_EVERY", "1")), stop,
                           day_accel=accel,
                           plant=PlantStateFile(plant_path) if plant_path else None,
                           plant_every=int(env("PLANT_EVERY", "5")))
    finally:
        await server.shutdown()
        srv_task.cancel()
        truth.close()
        log.info("procédé arrêté")


if __name__ == "__main__":
    asyncio.run(main())
