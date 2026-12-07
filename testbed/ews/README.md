# testbed/ews – Engineering workstation

Container `ews` (172.30.20.22, supervision zone): the **legitimate** path for changes
(scenario pairs B1, B3, B6). It stays idle; actions are started with `docker compose exec`,
or by the orchestrator during a collection.

The `ews` tool keeps its French sub-commands and options (`lire` read, `ecrire` write,
`televerser` upload, `arreter` stop, `demarrer` start, `etat` status, `diagnostic`): the
orchestrator calls them and they appear in the ground truth of the dataset.

```bash
C="docker compose -f testbed/compose.yaml"
$C exec ews ews lire                                    # parameters + measurements of the 3 PLCs
$C exec ews ews ecrire plc1 sp_high 1300 --ticket CHG-0001
$C exec ews ews televerser plc1 programmes/v3/plc1_niveau_v4.st --nom "plc1_niveau v4" --ticket CHG-0002
$C exec ews ews arreter plc1 --ticket CHG-0003           # STOP
$C exec ews ews demarrer plc1 --ticket CHG-0003          # RUN
$C exec ews ews etat plc1
$C exec ews ews diagnostic --plc plc1,plc2 --fc 3,4      # diagnostic read
```

Each action writes a UTC-timestamped JSON line (action, target, old/new value, ticket, result,
duration): the workstation-side trace that feeds the ground truth and the change context log
(`change_context.jsonl`).

Writable parameters (details and registers: `testbed/plc/README.md`):
- PLC-1 `sp_low`, `sp_high`, `pump_speed_sp`, `mode`, `manual_cmd`, `duty_sel`, `assist_delta`;
- PLC-2 `valve_sp`, `temp_sp`, `temp_hyst`, `heater_mode`, `heater_minlvl`;
- PLC-3 `lvl_trip`, `lvl_hyst`, `temp_trip`, `temp_hyst`, `low_trip`, `discrep_mm`, `bypass`.

Uploading a program to **PLC-3** interrupts its heartbeat: the process goes to the fail-safe
state for a few seconds (pumps and heater off) and then re-arms. This is the expected effect
(B3/D3).

`programs/` (mounted as `/home/ingenieur/programmes` in the container) holds the PLC-1 program
versions used by the scenarios, in `v3/`: `plc1_niveau_v3.st` is the baseline (identical to
the program compiled into the image), `plc1_niveau_v4.st` the announced update, and the other
files the variants of the scenario pairs (`-d` suffix: malicious twin of a legitimate
version). The baselines of PLC-2 and PLC-3 are in `testbed/plc/`.
