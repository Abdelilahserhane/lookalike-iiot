# testbed/historian – InfluxDB + Telegraf historian

| Service | Address | Role |
|---|---|---|
| `influxdb` | 172.30.20.31:8086 | InfluxDB 2.7.10; organisation `usine`, bucket `procede`, 90-day retention |
| `telegraf` | 172.30.20.32 | Telegraf 1.32.3: subscribes to the MQTT broker (QoS 1) **through the router** and to the OPC UA server, writes to InfluxDB |

Two sources:

| InfluxDB measurement | Source | Tags | Fields |
|---|---|---|---|
| `capteurs` | MQTT (broker, through the router) | `capteur` | published quantities + `seq`; sensor timestamp |
| `opcua` | OPC UA server (same zone, 1 s subscription) | `plc`, `id` (NodeId) | 31 PLC variables; source timestamp |

Organisation, bucket, measurement and tag names are kept as they are in the captured traffic.

Secrets (file `testbed/.env`): `INFLUX_PASSWORD` (at least 8 characters), `INFLUX_TOKEN` (API
token used by Telegraf), `MQTT_SECRET`. **InfluxDB is only initialised at its first start**
(empty `influx_data` volume): changing the password or the token in `.env` afterwards does not
change the database (to start from scratch: `docker compose down`, then
`docker volume rm iiot-banc_influx_data iiot-banc_influx_config`).

Web interface: `ssh -L 8086:172.30.20.31:8086 <user>@<host>`, then http://localhost:8086
(user `admin`, password `INFLUX_PASSWORD`). Example query (Data Explorer, Flux):

```
from(bucket: "procede") |> range(start: -15m)
  |> filter(fn: (r) => r._measurement == "capteurs" and r._field == "vibration_mm_s")
```

From the command line:

```bash
C="docker compose -f testbed/compose.yaml"
$C exec influxdb influx query 'from(bucket:"procede") |> range(start:-2m)
  |> filter(fn:(r) => r._measurement == "capteurs") |> count() |> keep(columns:["capteur","_field","_value"])'
```
