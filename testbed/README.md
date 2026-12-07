# testbed – Containerised IIoT testbed

A small water-tank plant run entirely in Docker containers: simulated process, three OpenPLC
controllers (one of them a safety system), HMI, engineering workstation, a network split into
three zones with a router, MQTT sensors and broker, OPC UA server, historian, packet capture
and Zeek, plus clock and network-condition control.

```
 zone_terrain 172.30.10.0/24     zone_supervision 172.30.20.0/24          zone_iiot 172.30.30.0/24
 (I/O bus, netem 1 ms)                                                    (wireless sensors, broker)
 ┌─────────┐  Modbus 100 ms ┌───────┐  Modbus 500 ms  ┌──────────┐
 │ process │◄──────────────►│ PLC-1 │◄───────────────►│ HMI .21  │
 │ .10     │◄──────────────►│ PLC-2 │◄───────────────►│ EWS .22  │       ┌──────────────┐
 │         │◄──────────────►│ PLC-3 │  (SIS)          └──────────┘       │ broker .10   │
 └─────────┘                └───────┘                                    │ sensors .21+ │
                             .11-.13                ┌──────────────┐     └──────────────┘
                                                    │ router .254  │◄──── .254
                                                    │ firewall     │  allow-list,
                                                    └──────────────┘  netem 15 ms ± 4
```

`zone_terrain` is the field zone, `zone_supervision` the supervisory zone. Zone, service and
host names are kept as they appear in the captured traffic and in the published dataset.

| Folder | Content |
|---|---|
| `process/` | Simulated process (tank, pumps, valve, heater), Modbus I/O, 10 Hz truth log |
| `plc/` | Pinned OpenPLC v3 image, programs of PLC-1, PLC-2 and PLC-3 (safety), configured at build time |
| `hmi/` | FUXA with its Modbus driver, initialisation of devices and tags |
| `ews/` | Engineering workstation: `ews` tool (read, write, program upload, STOP/RUN) |
| `network/` | Router / firewall between zones, control plane (host rules, routes, netem), netem profiles |
| `modbus-relay/` | Side-car Modbus relay giving the HMI and the OPC UA gateway short Modbus sessions |
| `iiot/` | Mosquitto MQTT broker (accounts + ACL) and the image of the 5 sensors |
| `opcua/` | Supervisory OPC UA server: Modbus → OPC UA gateway (asyncua) |
| `historian/` | Telegraf configuration (MQTT + OPC UA → InfluxDB); InfluxDB 2.7 |
| `../capture/` | PCAP capture of the three zones, NFStream flows, Zeek logs |
| `../orchestrator/` | Scenario engine, collection plans and labelled ground truth |
| `../analysis/` | Dataset assembly, labelling and evaluation |
| `../scripts/` | Host-side scripts (collection, archiving, assembly, evaluation) |
| `compose.yaml` | Deployment (internal networks without Internet access, memory limits) |

## Starting on the host

The scripts in `scripts/` expect the repository under `/srv/iiot/lookalike-iiot` and the
run data under `/srv/iiot`.

```bash
cd /srv/iiot/lookalike-iiot && git pull
cp -n testbed/.env.example testbed/.env && nano testbed/.env     # passwords and secrets
install -d /srv/iiot/runs/truth /srv/iiot/runs/routeur /srv/iiot/captures/encours /srv/iiot/captures/pret
docker compose -f testbed/compose.yaml up -d --build              # first PLC build: ~10-15 min
docker compose -f testbed/compose.yaml ps
docker compose -f testbed/compose.yaml logs hmi-init
docker compose -f testbed/compose.yaml exec ews ews lire
docker stats --no-stream
```

HMI: `ssh -L 1881:172.30.20.21:1881 <user>@<host>` from your workstation, then http://localhost:1881.
