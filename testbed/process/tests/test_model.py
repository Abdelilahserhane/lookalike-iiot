import math

from sim.model import Commands, Params, TankProcess, demand_shape

DT = 0.1


def run(proc: TankProcess, seconds: float) -> None:
    for _ in range(int(round(seconds / DT))):
        proc.step(DT)


def test_volume_balance_single_pump():
    p = Params()
    proc = TankProcess(p, level0_m=0.5, seed=1)
    proc.cmd = Commands(pump_run=True, pump_speed_sp=1.0, valve_sp=0.0)
    proc.s.valve_pos = 0.0
    run(proc, 60)
    expected = 0.5 + p.q_pump_max_m3s * (60 - p.pump_tau_s) / p.area_m2
    assert math.isclose(proc.s.level_m, expected, rel_tol=0.01)


def test_gravity_drain_slows_down():
    proc = TankProcess(level0_m=1.5, seed=1)
    proc.cmd = Commands(pump_run=False, valve_sp=1.0)
    proc.s.valve_pos = 1.0
    run(proc, 10)
    d1 = 1.5 - proc.s.level_m
    h = proc.s.level_m
    run(proc, 10)
    d2 = h - proc.s.level_m
    assert d2 < d1


def test_theoretical_equilibrium():
    p = Params()
    proc = TankProcess(p, level0_m=0.2, seed=1)
    proc.cmd = Commands(pump_run=True, pump_speed_sp=0.6, valve_sp=0.5)
    run(proc, 3600)
    h_eq = (p.q_pump_max_m3s * 0.6 / (p.k_valve * 0.5)) ** 2
    assert abs(proc.s.level_m - h_eq) < 0.01


def test_overflow_events():
    proc = TankProcess(level0_m=1.95, seed=1)
    proc.cmd = Commands(pump_run=True, pump_speed_sp=1.0, valve_sp=0.0)
    proc.s.valve_pos = 0.0
    seen = []
    for _ in range(600):
        seen += proc.step(DT).events
    assert [e for e in seen if e.startswith("overflow")] == ["overflow_start"]
    assert "lshh_start" in seen
    assert proc.s.level_m == proc.p.h_max_m
    assert proc.s.overflow_m3 > 0
    assert proc.measure().overflow and proc.measure().lsh
    proc.cmd = Commands(pump_run=False, valve_sp=1.0)
    for _ in range(100):
        seen += proc.step(DT).events
    assert [e for e in seen if e.startswith("overflow")][-1] == "overflow_end"


def test_empty_tank():
    proc = TankProcess(level0_m=0.05, seed=1)
    proc.cmd = Commands(pump_run=False, valve_sp=1.0)
    proc.s.valve_pos = 1.0
    seen = []
    for _ in range(600):
        seen += proc.step(DT).events
    assert "tank_empty_start" in seen
    assert proc.s.level_m == 0.0 and proc.measure().lsl


def test_valve_stroke_limited():
    proc = TankProcess(seed=1)
    proc.s.valve_pos = 0.0
    proc.cmd = Commands(valve_sp=1.0)
    run(proc, 5)
    assert math.isclose(proc.s.valve_pos, 0.5, abs_tol=1e-6)


def test_noise_reproducible_with_seed():
    a, b = TankProcess(seed=42), TankProcess(seed=42)
    assert [a.measure().level_m for _ in range(5)] == [b.measure().level_m for _ in range(5)]




def test_two_pumps_add_their_flow():
    p = Params()
    proc = TankProcess(p, level0_m=0.5, seed=1)
    proc.cmd = Commands(pump_run=True, pump2_run=True, valve_sp=0.0)
    proc.s.valve_pos = 0.0
    run(proc, 30)
    assert math.isclose(proc.s.q_in_m3s, 2 * p.q_pump_max_m3s, rel_tol=0.01)
    assert proc.measure().pump2_running


def test_thermal_protection_after_repeated_starts():
    proc = TankProcess(level0_m=1.0, seed=1)
    seen = []
    for _ in range(6):
        proc.cmd = Commands(pump_run=True)
        for _ in range(50):
            seen += proc.step(DT).events
        proc.cmd = Commands(pump_run=False)
        for _ in range(50):
            seen += proc.step(DT).events
    assert "pump1_fault_start" in seen
    proc.cmd = Commands(pump_run=True)
    run(proc, 5)
    assert proc.s.pump_speed == 0.0 and proc.measure().pump1_fault
    run(proc, 900)
    assert not proc.s.pump_fault[0] and proc.s.pump_speed > 0.9


def test_heater_heat_balance():
    p = Params()
    proc = TankProcess(p, level0_m=1.0, temp0_c=20.0, tod0_s=9 * 3600, seed=1)
    proc.cmd = Commands(heater_run=True, heater_sp=1.0, valve_sp=0.0)
    proc.s.valve_pos = 0.0
    run(proc, 600)
    gain = proc.s.temp_c - 20.0
    expected = p.heater_max_w * (600 - p.heater_tau_s) / (0.25 * 1000 * 4186)
    assert math.isclose(gain, expected, rel_tol=0.05)


def test_heater_cut_without_water():
    proc = TankProcess(level0_m=0.12, seed=1)
    proc.cmd = Commands(heater_run=True, heater_sp=1.0, valve_sp=0.0)
    seen = []
    for _ in range(100):
        seen += proc.step(DT).events
    assert "heater_cutout_start" in seen and proc.s.heater_w == 0.0


def test_safety_permit_and_forced_opening():
    proc = TankProcess(level0_m=1.0, seed=1)
    proc.cmd = Commands(pump_run=True, heater_run=True, heater_sp=1.0, valve_sp=0.0,
                        sis_pumps_permit=False, sis_heater_permit=False, sis_drain_open=True)
    proc.s.valve_pos = 0.0
    seen = []
    for _ in range(100):
        seen += proc.step(DT).events
    assert seen.count("sis_trip_start") == 1
    assert proc.s.pump_speed == 0.0 and proc.s.heater_w == 0.0
    assert math.isclose(proc.s.valve_pos, 1.0)
    assert proc.measure().sis_trip


def test_heartbeat_watchdog():
    proc = TankProcess(level0_m=1.0, seed=1)
    seen = []
    proc.cmd = Commands(pump_run=True)
    for _ in range(100):
        seen += proc.step(DT).events
    assert proc.s.pump_speed > 0.9 and not proc.s.sis_armed
    for hb in range(1, 6):
        proc.cmd = Commands(pump_run=True, sis_heartbeat=hb)
        for _ in range(10):
            seen += proc.step(DT).events
    assert "sis_armed" in seen and proc.s.pump_speed > 0.9
    for _ in range(50):
        seen += proc.step(DT).events
    assert "sis_watchdog_lost" in seen and proc.s.pump_speed < 0.1
    for hb in range(10, 15):
        proc.cmd = Commands(pump_run=True, sis_heartbeat=hb)
        for _ in range(10):
            seen += proc.step(DT).events
    assert "sis_watchdog_ok" in seen and proc.s.pump_speed > 0.9


def test_independent_safety_sensor():
    proc = TankProcess(level0_m=1.2, seed=1)
    m = [proc.measure() for _ in range(200)]
    l1 = sum(x.level_m for x in m) / len(m)
    l2 = sum(x.level2_m for x in m) / len(m)
    assert abs(l1 - 1.2) < 0.002 and abs(l2 - 1.2 - proc.p.level2_offset_m) < 0.002


def test_daily_demand():
    assert demand_shape(3 * 3600) < 0.01
    assert demand_shape(7 * 3600) > 0.9
    assert 0.3 < demand_shape(13 * 3600) < 0.6
    p = Params(demand_base_m3s=10 / 60_000, demand_peak_m3s=30 / 60_000)
    proc = TankProcess(p, level0_m=1.5, tod0_s=7 * 3600, seed=1)
    proc.cmd = Commands(valve_sp=0.0)
    proc.s.valve_pos = 0.0
    run(proc, 60)
    assert 30 < proc.s.q_request_m3s * 60_000 < 45
    assert proc.s.level_m < 1.5


def test_without_demand_p1_behaviour():
    a, b = TankProcess(seed=5), TankProcess(Params(), seed=5)
    for proc in (a, b):
        proc.cmd = Commands(pump_run=True, valve_sp=0.5)
        run(proc, 120)
    assert a.s.q_request_m3s == 0.0 and a.s.level_m == b.s.level_m


def test_physical_state_for_sensors():
    proc = TankProcess(seed=1)
    proc.cmd = Commands(pump_run=True)
    run(proc, 10)
    st = proc.plant_state()
    assert st["pumps"][0]["current_a"] > 9 and st["pumps"][1]["current_a"] == 0.0
    assert st["energy_kwh"] > 0 and {"temp_c", "t_amb_c", "level_m"} <= st.keys()
