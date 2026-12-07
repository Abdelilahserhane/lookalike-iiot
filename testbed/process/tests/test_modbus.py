"""Integration test: real server on the loopback, real Modbus client."""
import asyncio
import json
import time

from pymodbus.client import AsyncModbusTcpClient
from pymodbus.server import ModbusTcpServer

from sim import regmap as R
from sim.model import TankProcess
from sim.server import FC_HR, TruthLog, build_context, control_loop, publish

PORT = 15502


def test_modbus_loop_and_truth(tmp_path):
    async def scenario():
        ctx, dev = build_context()
        dev.setValues(FC_HR, 0, [1000, 0])
        proc = TankProcess(level0_m=1.0, seed=3)
        proc.s.valve_pos = 0.0
        publish(dev, proc)
        truth = TruthLog(str(tmp_path))
        stop = asyncio.Event()
        server = ModbusTcpServer(context=ctx, address=("127.0.0.1", PORT))
        srv = asyncio.create_task(server.serve_forever())
        loop = asyncio.create_task(control_loop(dev, proc, 0.1, truth, 1, stop))
        await asyncio.sleep(0.5)

        c = AsyncModbusTcpClient("127.0.0.1", port=PORT)
        assert await c.connect()
        lvl0 = (await c.read_input_registers(R.IR_LEVEL_MM, count=1, device_id=1)).registers[0]
        await c.write_coil(R.CO_PUMP_RUN, True, device_id=1)
        await asyncio.sleep(3.0)
        ir = (await c.read_input_registers(0, count=5, device_id=1)).registers
        di = (await c.read_discrete_inputs(0, count=4, device_id=1)).bits
        await c.write_register(R.HR_VALVE_SP, 400, device_id=1)
        await c.write_coil(R.CO_PUMP2_RUN, True, device_id=1)
        await c.write_register(R.HR_SIS_HEARTBEAT, 1, device_id=1)
        await asyncio.sleep(2.0)
        ir2 = (await c.read_input_registers(0, count=12, device_id=1)).registers
        di2 = (await c.read_discrete_inputs(0, count=11, device_id=1)).bits
        co2 = (await c.read_coils(0, count=6, device_id=1)).bits
        await asyncio.sleep(4.5)
        di3 = (await c.read_discrete_inputs(0, count=11, device_id=1)).bits
        c.close()

        stop.set()
        await loop
        await server.shutdown()
        srv.cancel()
        truth.close()
        return lvl0, ir, di, ir2, di2, co2, di3

    t0 = time.time()
    lvl0, ir, di, ir2, di2, co2, di3 = asyncio.run(scenario())
    assert time.time() - t0 < 20

    assert di[R.DI_PUMP_RUNNING]
    assert 1100 <= ir[R.IR_Q_IN] <= 1300
    assert 10 <= ir[R.IR_LEVEL_MM] - lvl0 <= 40

    lines = [json.loads(x) for f in tmp_path.glob("process_truth_*.jsonl")
             for x in f.read_text().splitlines()]
    assert len(lines) >= 30
    ev = [e for rec in lines for e in rec.get("events", [])]
    assert {"type": "cmd_change", "var": "pump_run", "old": False, "new": True} in ev
    assert any(e.get("var") == "valve_sp" and e["new"] == 0.4 for e in ev)
    assert all(rec["ts"].endswith("Z") for rec in lines)

    assert co2[R.CO_SIS_PUMPS_PERMIT] and co2[R.CO_SIS_HEATER_PERMIT]
    assert not co2[R.CO_SIS_DRAIN_OPEN]
    assert di2[R.DI_PUMP2_RUNNING] and di2[R.DI_SIS_ARMED] and not di2[R.DI_SIS_TRIP]
    assert 2000 <= ir2[R.IR_Q_IN] <= 2600
    assert 150 <= ir2[R.IR_TEMP] <= 250
    assert abs(ir2[R.IR_LEVEL2_MM] - ir2[R.IR_LEVEL_MM]) < 30
    assert di3[R.DI_SIS_TRIP] and not di3[R.DI_PUMP_RUNNING]
    types = [e["type"] for e in ev]
    assert "sis_armed" in types and "sis_watchdog_lost" in types
    assert {"pump2_speed", "temp_c", "sis", "q_dem_lmin"} <= lines[-1].keys()
