# testbed/modbus-relay – Side-car Modbus relay for the HMI and the OPC UA gateway

The relay lets the **supervision** clients use short Modbus sessions, as observed in captures
of real equipment (4SICS, Coimbra), while the **field** network (PLC → `process`) stays
persistent. The service and image keep the name `relais` (relay) they have in the testbed.

| Modbus link | Persistent model | Per-cycle model | Session model (regime R') | Means |
|---|---|---|---|---|
| PLC-1/2/3 → `process` (100 ms) | persistent | persistent | persistent | — |
| FUXA HMI → PLC-1/2/3 (500 ms) | persistent | **1 session per cycle** | **sessions of 1.5–5 s** | side-car `relais-hmi` |
| OPC UA gateway → PLC-1/2/3 (1 s) | persistent | **1 session per cycle** | **sessions of 1.5–5 s** | `MODBUS_CONNEXION=par_cycle` (native) / side-car `relais-opcua` |
| EWS, atk, orchestrator | short sessions | unchanged | unchanged | — |

## Principle
FUXA cannot reconnect at every cycle. The relay runs in the network namespace of the HMI
(`network_mode: service:hmi`): FUXA reaches it locally on `127.0.0.1:15021/15022/15023`
(loopback traffic, never captured); the relay opens the connection to the PLC at the first
request of the cycle and closes it (FIN) after `RELAIS_INACTIVITE_S` (0.15 s) without a
request. **The source address on the captured bridge stays that of the HMI (172.30.20.21)**:
address and zone columns and `transit` labelling are unchanged. The HMI writes (B2, D2-n3) go
through the relay. Unreachable PLC: Modbus exception 0x0B, without resending a request on a new
session (no double write). Session statistics are logged every 5 min.

## Session mode (regime R' of the v3 collection)
`MODBUS_CONNEXION=session`: sessions of 1.5 to 5 s, as in the real-world references. For each
session, a target duration T is drawn in [`RELAIS_SESSION_MIN_S`, `RELAIS_SESSION_MAX_S`]
(1.5 and 4.85 s); at the end of a cycle, the session is closed (FIN) if it has lasted at least
1.5 s and if the next cycle (estimated period) would take it beyond T; otherwise it stays open,
and closes at T at the latest if no cycle comes. The polling period must be < 3.35 s.
The same code serves two side-cars: `relais-hmi` (FUXA, 127.0.0.1:1502n) and `relais-opcua`
(OPC UA gateway, 127.0.0.1:1503n, `OPCUA_MODBUS_VIA=relais`).

## Switching
v3 collection (regimes P' persistent and R' sessions, polling cadences), called by
`orchestrator/run_plan_v3.py` at the start of each segment and normal block:
```bash
bash scripts/regime.sh R          # or: P | cadence --hmi-ms N --opcua-s S | status
```
Per-cycle model (earlier collections):
```bash
bash scripts/variant.sh reconnect   # or: persistent | status
```
Both scripts write a tagged block into `testbed/.env` (`COMPOSE_PROFILES=reconnexion`,
`MODBUS_CONNEXION`, `HMI_MODBUS_VIA`, `OPCUA_MODBUS_VIA`), read by every `docker compose`
command of the project, then recreate `opcua` and the relays and restart `hmi-init`
(reconfiguration of FUXA). If the HMI is recreated by hand, check that `relais-hmi` was
recreated too (it shares its network).

## Tests
```bash
python3 -m unittest discover -s testbed/modbus-relay/tests -v
```
Local fake PLC: 1 session per cycle and clean close in `par_cycle`, a single one in
`persistante`, sessions within bounds in `session`, a relayed write sent once, exception 0x0B
when the PLC is silent or absent.
