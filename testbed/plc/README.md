# testbed/plc – OpenPLC controllers

Three OpenPLC v3 controllers (pinned commit `b5d4135`, April 2026), built from source.
At build time, `configure_plc.py` registers the program, configures the Modbus slave devices,
enables start in RUN mode and **compiles**: the container starts ready, without any click in
the web interface.

**Concurrency fix (images `plc1/plc2:0.3`, `plc3:0.2`).** `openplc-concurrence.patch` (13 lines)
is applied to the sources before compilation. The OpenPLC Modbus server creates one thread per
client but (1) passes it the address of a local array that is reused at the next accept: two
threads end up on the same socket and one client is never served; (2) stores the response
length in a shared global variable (`MessageLength`): the response is missing or followed by
stray bytes ("request ask for id=1 but got id=0"). The defect is invisible with persistent
connections (~2.5 % of the short EWS sessions lost, hidden by retries) and massive with short
sessions (23 % measured on the testbed, 17–19 % in the test harness). Fix: one argument block
allocated per client, and `thread_local int MessageLength` (like OpenPLC's own
`Pccc_MessageLength`). Nothing else changes (frames, response times, I/O polling, 100 ms
accept). Reproducible test outside Docker: `bash testbed/plc/tests/test_concurrency.sh`
(original ~19 % failures, fixed 0 %).

| PLC | Addresses | Program | Role | Process I/O polled (100 ms) |
|---|---|---|---|---|
| PLC-1 | `172.30.10.11` / `172.30.20.11` | `plc1/plc1_niveau.st` (v3) | Level, 2 pumps: alternation, standby on fault, assist | reads DI 0–6, IR 0–9; writes coils 0–1, HR 0 |
| PLC-2 | `172.30.10.12` / `172.30.20.12` | `plc2/plc2_vanne_chauffe.st` (v1) | Valve + heating thermostat | reads DI 0–8, IR 0–6; writes coil 2, HR 1 |
| PLC-3 | `172.30.10.13` / `172.30.20.13` | `plc3/plc3_securite.st` (v1) | **Independent safety system (SIS)** | reads DI 0–10, IR 0–8; writes coils 3–5, HR 4 |

Each PLC only writes **its own** outputs (disjoint Modbus ranges): none can overwrite another
one's command by mistake. The PLCs do not talk to each other: the safety system acts directly
on the process.

The PLC programs (`.st`) are kept byte for byte, French comments included: the same files
are uploaded over the captured network during the scenarios, so their content is part of the
dataset.

## PLC-3: the safety system

PLC-3 reads its **own** sensors (LT-102, TT-102, LSHH) and drives three commands wired into the
process, plus a heartbeat:

| Condition | Action | Reset |
|---|---|---|
| LSHH or LT-102 ≥ `lvl_trip` (1750 mm) | pumps forbidden, valve 100 % open | LT-102 < `lvl_trip − lvl_hyst` (1600 mm) |
| TT-102 ≥ `temp_trip` (60.0 °C) | heating forbidden | TT-102 < `temp_trip − temp_hyst` (50.0 °C) |
| LT-102 ≤ `low_trip` (150 mm) | heating forbidden (dry running) | LT-102 > `low_trip + 50` |
| Heartbeat missing > 3 s (PLC-3 stopped, in STOP, during an upload) | **the process** stops pumps and heater | when the heartbeat returns |
| LT-101 / LT-102 discrepancy > `discrep_mm` for 5 s | alarm only | – |

`bypass = 1` inhibits the three functions (maintenance); the heartbeat continues.
Reset is **automatic** so that the testbed runs unattended during long normal collections;
realistic consequence: if the cause persists (forced manual run), the safety function cycles
and the repeated starts end up putting the pumps into thermal fault.

## Parameters exposed over Modbus TCP (port 502, holding registers)

| PLC | HR | Variable | Default | Written by |
|---|---|---|---|---|
| PLC-1 | 1024 | `sp_low` low threshold (mm) | 800 | HMI / EWS |
| PLC-1 | 1025 | `sp_high` high threshold (mm) | 1200 | HMI / EWS |
| PLC-1 | 1026 | `pump_speed_sp` speed P-101 (0.1 %) | 1000 | HMI / EWS |
| PLC-1 | 1027 | `mode` (0 auto, 1 manual) | 0 | HMI / EWS |
| PLC-1 | 1028 | `manual_cmd` (bit 0 P-101, bit 1 P-102) | 0 | HMI / EWS |
| PLC-1 | 1029 | reserved (ignored) | – | – |
| PLC-1 | 1030–1031 | `demand`, `pump_out` (bit 0 P-101, bit 1 P-102) | state | PLC-1 |
| PLC-1 | 1032 | `duty_sel` (0 alternation, 1 P-101, 2 P-102) | 0 | HMI / EWS |
| PLC-1 | 1033 | `assist_delta` (mm below `sp_low`) | 100 | HMI / EWS |
| PLC-1 | 1034–1036 | `duty_now`, `assist`, `starts_count` | state | PLC-1 |
| PLC-2 | 1024 | `valve_sp` (0.1 %) | 500 | HMI / EWS |
| PLC-2 | 1025–1027 | reserved (ignored) | – | – |
| PLC-2 | 1028 | `temp_sp` set point (0.1 °C) | 200 | HMI / EWS |
| PLC-2 | 1029 | `temp_hyst` (0.1 °C) | 5 | HMI / EWS |
| PLC-2 | 1030 | `heater_mode` (0 auto, 1 off, 2 forced on) | 0 | HMI / EWS |
| PLC-2 | 1031 | `heater_minlvl` minimum level for heating (mm) | 300 | HMI / EWS |
| PLC-2 | 1032–1033 | `heater_out`, `temp_alarm` (deviation > 5 °C for 2 min) | state | PLC-2 |
| PLC-3 | 1024 | `lvl_trip` (mm) | 1750 | EWS |
| PLC-3 | 1025 | `lvl_hyst` (mm) | 150 | EWS |
| PLC-3 | 1026 | `temp_trip` (0.1 °C) | 600 | EWS |
| PLC-3 | 1027 | `temp_hyst` (0.1 °C) | 100 | EWS |
| PLC-3 | 1028 | `low_trip` (mm) | 150 | EWS |
| PLC-3 | 1029 | `discrep_mm` (mm) | 100 | EWS |
| PLC-3 | 1030 | `bypass` (0/1) | 0 | EWS (maintenance) |
| PLC-3 | 1031–1036 | `lvl_state`, `temp_state`, `low_state`, `discrep_alarm`, `trip_count`, `heartbeat` | state | PLC-3 |

The process measurements are mirrored on each PLC as input registers **IR 100 onwards**, in
the order of the process map (`testbed/process/README.md`).

PLC-3 accepts Modbus writes like the others: this is intentional (OpenPLC has no write
protection), and it is the attack surface of the D scenarios against the safety system.

## Behaviours that matter for the scenarios
- **Upload = reset to defaults**: after compilation and restart, the `%MW` memory starts again
  from zero and the program reapplies its defaults (recorded in the ground truth).
- **During compilation (~10 s)** the runtime keeps running; it is only stopped for a few
  seconds at the end. The process then keeps the last commands received… except for
  **PLC-3**: its heartbeat stops, the process goes to the fail-safe state
  (`sis_watchdog_lost`) and then re-arms. Uploading to PLC-3 (B3/D3) therefore has a visible
  physical effect.
- **Start-up**: PLC-1 waits 2 s for the inputs to be read before controlling (otherwise a
  level read as 0 would trigger a false cycle). PLC-3 starts in a safe position (heating
  forbidden until LT-102 has been read): a short `sis_trip_start/end` is normal.

## Web interface (engineering access)
Port 8080, credentials `OPENPLC_USER` / `OPENPLC_PASSWORD` (file `testbed/.env`, not in Git).

## Validation
Complete chain tested outside Docker (OpenPLC `b5d4135` compiled locally, process and 3 PLCs
in network namespaces reproducing the two zones):
- full compilation of the 3 programs by `configure_plc.py`;
- PLC-1: alternation, assist after 10 s below `sp_low − 100`, thermal fault of P-101 after
  6 starts in quick succession, then service by P-102;
- PLC-2: thermostat around 20 °C;
- PLC-3: very high level (pumps off + drain at 1750 mm, reset at 1600 mm), temperature
  (threshold lowered to 15 °C → heating forbidden), `bypass` inhibition, PLC-3 stopped →
  process fail-safe within 3 s, upload from the EWS → fail-safe then re-arm;
- EWS: reading of the 3 PLCs, logged writes.
