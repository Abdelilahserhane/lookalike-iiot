# testbed/process – Simulated process

A tank fed by **two pumps** (duty / standby), emptied by a **valve** and by an uncontrolled
**customer demand**, heated by an **immersion heater**. Fixed-step simulation at **100 ms**.
The container behaves as a **remote Modbus TCP I/O block** (server, unit id 1, port 502): the
PLCs read the sensors and write the commands. It has no control logic of its own: the PLCs
do the control.

## Model

| Equipment | Value |
|---|---|
| Tank | cross-section 0.25 m²; usable height 2.0 m (overflow above) |
| P-101, P-102 | 120 L/min each at 100 %, first order τ = 1.0 s / 1.3 s |
| Motor thermal protection | +0.2 heating per start, cooling τ = 10 min; fault at 1, reset below 0.5 (≈ 6 starts in quick succession) |
| XV-101 (valve) | q_out = 0.003 · opening · √h (m³/s), stroke 10 %/s |
| Customer demand | base + peaks around 07:00 and 19:00 UTC, night trough, 5 % noise; limited at low level |
| H-101 (heater) | 0 to 50 kW, first order τ = 20 s; built-in cut-out below 0.15 m of water |
| Thermal | mixed water, supply 15 ± 2 °C, ambient 20 ± 5 °C (daily cycle), losses 20 W/K |
| Switches | LSH 1.80 m, LSHH 1.90 m (safety), LSL 0.10 m |
| Sensors | LT-101 σ 2 mm; **independent LT-102** σ 3 mm, calibration offset +4 mm; flows 1 %; TT-101/TT-102 σ 0.05 °C |

The simulated day follows the real UTC time (`SIM_DAY_ACCEL=1`): a 7-day capture therefore
sees real day/night cycles. `SIM_DAY_ACCEL=24` runs one day per hour (tests).

**Orders of magnitude.** At full flow (2 kg/s), 50 kW only heat the water about 6 K above
the supply: the temperature set point of PLC-2 must stay reachable.

### Process-side safety (SIS wiring)

PLC-3 writes three commands and a heartbeat:

| Command | Effect when active |
|---|---|
| `sis_pumps_permit` = 0 | P-101 and P-102 stopped, whatever PLC-1 commands |
| `sis_heater_permit` = 0 | H-101 off |
| `sis_drain_open` = 1 | XV-101 forced 100 % open, whatever the PLC-2 set point |
| `sis_heartbeat` | must change at least every 3 s (`SIS_WATCHDOG_S`) |

The safety function **arms** at the first change of the heartbeat (before that: commissioning).
Once armed, a lost heartbeat stops the pumps and the heater (fail-safe state) until it comes
back. Stopping PLC-3, whether planned (B3) or malicious (D3), therefore has a visible physical
effect.

## Modbus map (zero-based addresses)

Source of truth: `sim/regmap.py`.

| Type | Addr. | Name | Unit / default |
|---|---|---|---|
| Coil | 0 | `pump_run` run P-101 | |
| Coil | 1 | `pump2_run` run P-102 | |
| Coil | 2 | `heater_run` run H-101 | |
| Coil | 3 | `sis_pumps_permit` pumps permit | default 1 |
| Coil | 4 | `sis_heater_permit` heater permit | default 1 |
| Coil | 5 | `sis_drain_open` forced valve opening | default 0 |
| Discrete input | 0 | `pump_running` P-101 | |
| Discrete input | 1 | `LSH` high level | |
| Discrete input | 2 | `LSL` low level | |
| Discrete input | 3 | `overflow` | |
| Discrete input | 4 | `pump2_running` P-102 | |
| Discrete input | 5 | `pump1_fault` thermal protection P-101 | |
| Discrete input | 6 | `pump2_fault` thermal protection P-102 | |
| Discrete input | 7 | `LSHH` very high level | |
| Discrete input | 8 | `heater_on` | |
| Discrete input | 9 | `sis_trip` safety fallback active | |
| Discrete input | 10 | `sis_armed` | |
| Input register | 0 | level LT-101 | mm |
| Input register | 1 | inflow (2 pumps) | 0.1 L/min |
| Input register | 2 | valve outflow | 0.1 L/min |
| Input register | 3 | actual speed P-101 | 0.1 % |
| Input register | 4 | actual valve opening | 0.1 % |
| Input register | 5 | actual speed P-102 | 0.1 % |
| Input register | 6 | temperature TT-101 | 0.1 °C |
| Input register | 7 | level LT-102 (safety) | mm |
| Input register | 8 | temperature TT-102 (safety) | 0.1 °C |
| Input register | 9 | demand flow | 0.1 L/min |
| Input register | 10 | heating power | 0.1 kW |
| Input register | 11 | supply water temperature | 0.1 °C |
| Holding register | 0 | speed set point P-101 | 0.1 %, default 1000 |
| Holding register | 1 | valve opening set point | 0.1 %, default 500 |
| Holding register | 2 | speed set point P-102 | 0.1 %, default 1000 |
| Holding register | 3 | heating set point | 0.1 % of 50 kW, default 1000 (PLC-2 commands run/stop) |
| Holding register | 4 | PLC-3 heartbeat | counter |

## Physical truth log

`/data/truth/process_truth_YYYYMMDDTHH.jsonl` (one file per UTC hour, ~10 lines/s):
**noise-free** state, received commands and events. Besides level, flows, speeds and valve
opening, each line holds `pump2_speed`, `q_dem_lmin`, `temp_c`, `heater_kw`, `t_amb_c`,
`t_in_c`, `tod_s`, `pump_fault`, `sis` and `energy_kwh`.

Events: `cmd_change` (every command except the heartbeat), `overflow_start/end`,
`tank_empty_start/end`, `lshh_start/end`, `pump1_fault_start/end`, `pump2_fault_start/end`,
`heater_cutout_start/end`, `sis_armed`, `sis_watchdog_lost/ok`, `sis_trip_start/end`.

Volume: ~650 bytes per line, i.e. **~23 MB/hour (~0.55 GB/day)**. To halve it, set
`TRUTH_EVERY=2` (5 Hz; events are still all written).

## Physical state for the IIoT sensors

With `PLANT_STATE_FILE`, the process writes at 2 Hz (atomic write) a JSON file with the
**noise-free** quantities measured by the MQTT sensors: current, power and vibration of each
pump, ambient temperature, cumulative energy, etc. The file lives on a shared **tmpfs** volume
(`plant_state`), outside any network: the sensors "measure" the physics without producing
traffic that would not exist in a real plant.

## Running on the host

```bash
cd /srv/iiot/lookalike-iiot && git pull
install -d /srv/iiot/runs/truth            # the container writes as uid 1000
docker compose -f testbed/compose.yaml up -d --build
docker compose -f testbed/compose.yaml ps  # process: healthy
docker compose -f testbed/compose.yaml exec process cat /run/plant/etat.json
tail -n 1 /srv/iiot/runs/truth/process_truth_*.jsonl
```

## Tests

```bash
cd testbed/process && pip install -r requirements.txt pytest && python -m pytest -q
```
