# testbed/opcua – Supervisory OPC UA server

Modbus → OPC UA gateway (`asyncua` 1.1.5), like an industrial aggregation server: it polls the
3 PLCs over Modbus TCP every second (supervision zone) and publishes their measurements and
states. Clients subscribe over OPC UA and no longer speak Modbus.

| | |
|---|---|
| Endpoint | `opc.tcp://172.30.20.33:4840/iiot/` |
| Security | `None` by default (clear text, visible to Zeek and to the IDSs; documented in the dataset datasheet). `OPCUA_SECURITE=sign` or `signandencrypt` (Basic256Sha256) available |
| Access | anonymous, **read only** (a write returns `BadUserAccessDenied`) |
| Namespace | `urn:iiot-banc:usine` = `ns=2` |
| Tree | `Objects/Usine/Cuve1/PLC1, PLC2, PLC3` |
| NodeId | `ns=2;s=<PLC>.<variable>` (e.g. `ns=2;s=PLC1.niveau_mm`), values in physical units (Double) |
| Variables | 31 (`variables.py`) + `<PLC>.communication` (boolean) per PLC |

Node names are kept as they appear in the captured OPC UA traffic.

**PLC failure**: its variables keep their last value with the status `BadCommunicationError`,
and `<PLC>.communication` goes to False; back to `Good` automatically when the PLC answers.
A polling error never stops the server.

**Modbus sessions**: `MODBUS_CONNEXION` selects persistent connections (default), one session
per cycle (`par_cycle`) or sessions of 1.5 to 5 s (`session`, through the `relais-opcua`
side-car with `OPCUA_MODBUS_VIA=relais`); see `testbed/modbus-relay/`.

**Client**: the Telegraf historian (`inputs.opcua_listener`, 1 s subscription, source
timestamp) writes the InfluxDB measurement `opcua`, tag `plc`. Its node list is generated from
`variables.py`:

```bash
python3 testbed/opcua/variables.py          # groups (one per PLC) to copy into historian/telegraf.conf
cd testbed/opcua && python -m pytest -q     # checks that both are identical
```

Validated against the testbed (process + 3 OpenPLC): 31 variables published, read,
subscription (notification at each change, source timestamp), write refused, PLC-3 stopped
then back (Bad then Good statuses, server still running).

The polling traffic of the server (Modbus, 1 s, 3 PLCs) adds to that of the HMI (500 ms): two
regular legitimate clients in the supervision zone, as in a real plant.
