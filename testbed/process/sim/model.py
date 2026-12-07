"""Physical model of the process: tank, 2 pumps, valve, heater, demand.

Fixed time step (100 ms by default). No network dependency: this module can be tested alone.

Equipment
---------
    P-101, P-102  feed pumps (duty / standby), first order
    XV-101        drain valve, limited stroke
    H-101         immersed heater, first order
    Demand        uncontrolled customer draw, daily profile + noise
    LT-101        level (control)          LT-102  level (safety, independent)
    TT-101        temperature (control)    TT-102  temperature (safety)
    LSH, LSL      high / low level switches    LSHH  very high level (safety)

Equations
---------
    dh/dt = (q_in - q_out - q_dem) / A
    q_in  = Q_PUMP_MAX * (s1 + s2)               s = actual speed of each pump
    q_out = K_VALVE * v * sqrt(h)                v = actual valve opening
    q_dem = d(t) * min(1, sqrt(h / H_DEM_REF))   d(t) = daily demand
    m c dT/dt = P_heat + q_in rho c (T_in - T) - UA (T - T_amb)

Process-side safety function (what a SIS would wire): PLC-3 writes permissives (pumps, heater), a
forced valve opening order and a heartbeat. Once armed, losing the heartbeat for more than
`sis_watchdog_s` stops pumps and heater (safe state).

Motor thermal protection: each start heats the motor; beyond about 6 close starts the pump trips
until it cools down (10 min constant, reset at half heating).
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

DAY_S = 86_400.0
RHO_C = 1000.0 * 4186.0


@dataclass(frozen=True)
class Params:
    area_m2: float = 0.25
    h_max_m: float = 2.0
    q_pump_max_m3s: float = 0.002
    k_valve: float = 0.003
    pump_tau_s: float = 1.0
    pump2_tau_s: float = 1.3
    valve_rate_per_s: float = 0.10
    lsh_m: float = 1.80
    lshh_m: float = 1.90
    lsl_m: float = 0.10
    level_noise_m: float = 0.002
    level2_noise_m: float = 0.003
    level2_offset_m: float = 0.004
    flow_noise_rel: float = 0.01
    temp_noise_c: float = 0.05
    motor_heat_per_start: float = 0.2
    motor_cool_tau_s: float = 600.0
    motor_reset_level: float = 0.5
    heater_max_w: float = 50_000.0
    heater_tau_s: float = 20.0
    heater_min_level_m: float = 0.15
    ua_w_per_k: float = 20.0
    min_mass_m3: float = 0.02
    t_amb_mean_c: float = 20.0
    t_amb_ampl_c: float = 5.0
    t_in_mean_c: float = 15.0
    t_in_ampl_c: float = 2.0
    demand_base_m3s: float = 0.0
    demand_peak_m3s: float = 0.0
    demand_noise_rel: float = 0.05
    demand_noise_tau_s: float = 120.0
    h_request_ref_m: float = 0.3
    sis_watchdog_s: float = 3.0


@dataclass
class Commands:
    """What the controllers write (over Modbus)."""
    pump_run: bool = False
    pump_speed_sp: float = 1.0
    valve_sp: float = 0.5
    pump2_run: bool = False
    pump2_speed_sp: float = 1.0
    heater_run: bool = False
    heater_sp: float = 0.0
    sis_pumps_permit: bool = True
    sis_heater_permit: bool = True
    sis_drain_open: bool = False
    sis_heartbeat: int = 0


@dataclass
class State:
    """Physical truth (noise-free)."""
    t_s: float = 0.0
    level_m: float = 1.0
    pump_speed: float = 0.0
    valve_pos: float = 0.5
    q_in_m3s: float = 0.0
    q_out_m3s: float = 0.0
    overflow_m3: float = 0.0
    pump2_speed: float = 0.0
    q_request_m3s: float = 0.0
    temp_c: float = 20.0
    heater_w: float = 0.0
    t_amb_c: float = 20.0
    t_in_c: float = 15.0
    motor_heat: list[float] = field(default_factory=lambda: [0.0, 0.0])
    pump_fault: list[bool] = field(default_factory=lambda: [False, False])
    sis_armed: bool = False
    sis_watchdog_lost: bool = False
    sis_trip: bool = False
    energy_kwh: float = 0.0
    events: list[str] = field(default_factory=list)


@dataclass
class Measurements:
    """What the sensors see (noisy, quantized on the server side)."""
    level_m: float
    q_in_m3s: float
    q_out_m3s: float
    pump_speed: float
    valve_pos: float
    pump_running: bool
    lsh: bool
    lsl: bool
    overflow: bool
    pump2_speed: float = 0.0
    pump2_running: bool = False
    pump1_fault: bool = False
    pump2_fault: bool = False
    lshh: bool = False
    heater_on: bool = False
    sis_trip: bool = False
    sis_armed: bool = False
    temp_c: float = 20.0
    level2_m: float = 1.0
    temp2_c: float = 20.0
    q_request_m3s: float = 0.0
    heater_w: float = 0.0
    t_in_c: float = 15.0


def _clamp(x: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if x < lo else hi if x > hi else x


def _day_wave(tod_s: float) -> float:
    """-1 around 3 am, +1 around 3 pm (time of day in seconds)."""
    return math.sin(2 * math.pi * (tod_s - 9 * 3600) / DAY_S)


def demand_shape(tod_s: float) -> float:
    """Demand shape, 0..1: night trough, peaks around 7 am and 7 pm."""
    h = (tod_s % DAY_S) / 3600
    day = 0.35 if 6 <= h < 22 else 0.0
    peaks = sum(math.exp(-0.5 * ((h - c) / 1.2) ** 2) for c in (7.0, 19.0))
    return min(1.0, day + 0.65 * peaks)


def pump_electrics(speed: float) -> tuple[float, float]:
    """Current (A) and power (W) of a ~5.5 kW pump motor at a given speed."""
    if speed <= 0.0:
        return 0.0, 0.0
    current = 1.5 + 9.0 * speed ** 3
    power = math.sqrt(3) * 400.0 * current * 0.85
    return current, power


class TankProcess:
    def __init__(self, params: Params | None = None, *, level0_m: float = 1.0,
                 temp0_c: float = 20.0, tod0_s: float = 12 * 3600,
                 seed: int | None = None) -> None:
        self.p = params or Params()
        self.s = State(level_m=level0_m, temp_c=temp0_c)
        self.cmd = Commands()
        self.rng = random.Random(seed)
        self.tod_s = tod0_s % DAY_S
        self._overflowing = False
        self._dry = False
        self._prev_run = [False, False]
        self._hb_last: int | None = None
        self._hb_t = 0.0
        self._request_noise = 0.0
        self._heater_cutout = False
        self._lshh = False

    def step(self, dt: float, tod_s: float | None = None) -> State:
        """Advances one step. `tod_s` forces the time of day (wall clock)."""
        p, s, c = self.p, self.s, self.cmd
        s.events = []
        self.tod_s = (self.tod_s + dt) % DAY_S if tod_s is None else tod_s % DAY_S

        self._sis(dt)
        pumps_ok = c.sis_pumps_permit and not s.sis_watchdog_lost
        heater_ok = c.sis_heater_permit and not s.sis_watchdog_lost

        runs = [c.pump_run and pumps_ok, c.pump2_run and pumps_ok]
        sps = [c.pump_speed_sp, c.pump2_speed_sp]
        taus = [p.pump_tau_s, p.pump2_tau_s]
        speeds = [s.pump_speed, s.pump2_speed]
        decay = math.exp(-dt / p.motor_cool_tau_s)
        for i in range(2):
            s.motor_heat[i] *= decay
            if runs[i] and not self._prev_run[i] and not s.pump_fault[i]:
                s.motor_heat[i] += p.motor_heat_per_start
            self._prev_run[i] = runs[i]
            if not s.pump_fault[i] and s.motor_heat[i] >= 1.0 - 1e-9:
                s.pump_fault[i] = True
                s.events.append(f"pump{i + 1}_fault_start")
            elif s.pump_fault[i] and s.motor_heat[i] < p.motor_reset_level:
                s.pump_fault[i] = False
                s.events.append(f"pump{i + 1}_fault_end")
            target = _clamp(sps[i]) if runs[i] and not s.pump_fault[i] else 0.0
            speeds[i] += (target - speeds[i]) * (1.0 - math.exp(-dt / taus[i]))
            if speeds[i] < 1e-4:
                speeds[i] = 0.0
        s.pump_speed, s.pump2_speed = speeds

        valve_target = 1.0 if c.sis_drain_open else _clamp(c.valve_sp)
        dv = valve_target - s.valve_pos
        max_dv = p.valve_rate_per_s * dt
        s.valve_pos += max(-max_dv, min(max_dv, dv))

        wave = _day_wave(self.tod_s)
        s.t_amb_c = p.t_amb_mean_c + p.t_amb_ampl_c * wave
        s.t_in_c = p.t_in_mean_c + p.t_in_ampl_c * wave
        a = math.exp(-dt / p.demand_noise_tau_s)
        self._request_noise = a * self._request_noise + math.sqrt(1 - a * a) * self.rng.gauss(0.0, 1.0)
        d = (p.demand_base_m3s + p.demand_peak_m3s * demand_shape(self.tod_s)) \
            * max(0.0, 1.0 + p.demand_noise_rel * self._request_noise)
        h0 = max(s.level_m, 0.0)

        s.q_in_m3s = p.q_pump_max_m3s * (s.pump_speed + s.pump2_speed)
        s.q_out_m3s = p.k_valve * s.valve_pos * math.sqrt(h0)
        s.q_request_m3s = d * min(1.0, math.sqrt(h0 / p.h_request_ref_m)) if h0 > 0 else 0.0
        h = s.level_m + (s.q_in_m3s - s.q_out_m3s - s.q_request_m3s) * dt / p.area_m2

        if h >= p.h_max_m:
            s.overflow_m3 += (h - p.h_max_m) * p.area_m2
            h = p.h_max_m
            if not self._overflowing:
                s.events.append("overflow_start")
            self._overflowing = True
        elif self._overflowing:
            s.events.append("overflow_end")
            self._overflowing = False

        if h <= 0.0:
            h = 0.0
            s.q_out_m3s = 0.0
            s.q_request_m3s = 0.0
            if not self._dry:
                s.events.append("tank_empty_start")
            self._dry = True
        elif self._dry and h > 0.0:
            s.events.append("tank_empty_end")
            self._dry = False
        s.level_m = h

        lshh = h >= p.lshh_m
        if lshh != self._lshh:
            s.events.append("lshh_start" if lshh else "lshh_end")
            self._lshh = lshh

        cutout = h < p.heater_min_level_m
        if cutout != self._heater_cutout:
            s.events.append("heater_cutout_start" if cutout else "heater_cutout_end")
        self._heater_cutout = cutout
        h_target = p.heater_max_w * _clamp(c.heater_sp) \
            if c.heater_run and heater_ok and not cutout else 0.0
        s.heater_w += (h_target - s.heater_w) * (1.0 - math.exp(-dt / p.heater_tau_s))
        if s.heater_w < 1.0:
            s.heater_w = 0.0

        mass = max(h * p.area_m2, p.min_mass_m3) * RHO_C
        dq = (s.heater_w + s.q_in_m3s * RHO_C * (s.t_in_c - s.temp_c)
              - p.ua_w_per_k * (s.temp_c - s.t_amb_c))
        s.temp_c += dq * dt / mass

        pw = pump_electrics(s.pump_speed)[1] + pump_electrics(s.pump2_speed)[1] + s.heater_w
        s.energy_kwh += pw * dt / 3.6e6

        s.t_s += dt
        return s

    def _sis(self, dt: float) -> None:
        p, s, c = self.p, self.s, self.cmd
        hb = c.sis_heartbeat
        if self._hb_last is None:
            self._hb_last, self._hb_t = hb, s.t_s
        elif hb != self._hb_last:
            self._hb_last, self._hb_t = hb, s.t_s
            if not s.sis_armed:
                s.sis_armed = True
                s.events.append("sis_armed")
        lost = s.sis_armed and (s.t_s - self._hb_t) > p.sis_watchdog_s
        if lost != s.sis_watchdog_lost:
            s.events.append("sis_watchdog_lost" if lost else "sis_watchdog_ok")
            s.sis_watchdog_lost = lost
        trip = lost or not c.sis_pumps_permit or not c.sis_heater_permit or c.sis_drain_open
        if trip != s.sis_trip:
            s.events.append("sis_trip_start" if trip else "sis_trip_end")
            s.sis_trip = trip

    def measure(self) -> Measurements:
        p, s, g = self.p, self.s, self.rng.gauss
        return Measurements(
            level_m=max(0.0, s.level_m + g(0.0, p.level_noise_m)),
            q_in_m3s=max(0.0, s.q_in_m3s * (1.0 + g(0.0, p.flow_noise_rel))),
            q_out_m3s=max(0.0, s.q_out_m3s * (1.0 + g(0.0, p.flow_noise_rel))),
            pump_speed=s.pump_speed,
            valve_pos=s.valve_pos,
            pump_running=s.pump_speed > 0.05,
            lsh=s.level_m >= p.lsh_m,
            lsl=s.level_m <= p.lsl_m,
            overflow=self._overflowing,
            pump2_speed=s.pump2_speed,
            pump2_running=s.pump2_speed > 0.05,
            pump1_fault=s.pump_fault[0],
            pump2_fault=s.pump_fault[1],
            lshh=self._lshh,
            heater_on=s.heater_w > 0.05 * p.heater_max_w,
            sis_trip=s.sis_trip,
            sis_armed=s.sis_armed,
            temp_c=s.temp_c + g(0.0, p.temp_noise_c),
            level2_m=max(0.0, s.level_m + p.level2_offset_m + g(0.0, p.level2_noise_m)),
            temp2_c=s.temp_c + g(0.0, p.temp_noise_c),
            q_request_m3s=max(0.0, s.q_request_m3s * (1.0 + g(0.0, p.flow_noise_rel))),
            heater_w=s.heater_w,
            t_in_c=s.t_in_c + g(0.0, p.temp_noise_c),
        )

    def plant_state(self) -> dict:
        """NOISE-FREE physical quantities read by the MQTT sensors."""
        s = self.s
        i1, w1 = pump_electrics(s.pump_speed)
        i2, w2 = pump_electrics(s.pump2_speed)
        return {
            "t": round(s.t_s, 2),
            "tod_s": round(self.tod_s, 1),
            "level_m": round(s.level_m, 4),
            "temp_c": round(s.temp_c, 3),
            "t_amb_c": round(s.t_amb_c, 3),
            "pumps": [
                {"speed": round(s.pump_speed, 4), "current_a": round(i1, 3),
                 "power_w": round(w1, 1), "vib_mm_s": round(0.5 + 2.0 * s.pump_speed ** 2, 4),
                 "fault": s.pump_fault[0]},
                {"speed": round(s.pump2_speed, 4), "current_a": round(i2, 3),
                 "power_w": round(w2, 1), "vib_mm_s": round(0.6 + 2.3 * s.pump2_speed ** 2, 4),
                 "fault": s.pump_fault[1]},
            ],
            "heater_w": round(s.heater_w, 1),
            "power_w": round(w1 + w2 + s.heater_w, 1),
            "energy_kwh": round(s.energy_kwh, 5),
        }
