# testbed/hmi – FUXA HMI

Image `frangoteam/fuxa:1.3.4` with the Modbus driver `modbus-serial` 8.0.19 preinstalled
(FUXA normally downloads its drivers from npm, which is impossible without Internet access).
Address 172.30.20.21, supervision zone. The `hmi-init` service declares the three PLCs
(Modbus TCP, **500 ms polling**) and their tags: process measurements (IR 100+) and
parameters (HR 1024+). It is idempotent: run again after an update, it replaces the device
definitions. The project is kept in the `hmi_appdata` volume.

When the side-car relay is enabled (`HMI_MODBUS_VIA=relais`), FUXA polls the PLCs through
`relais-hmi` (see `testbed/modbus-relay/`); the source address on the captured bridge stays
that of the HMI.

## Access from a workstation
No published port. SSH tunnel to the container address:

```bash
ssh -L 1881:172.30.20.21:1881 <user>@<host>
```
then http://localhost:1881 in a browser. The editor (pencil icon) is used to draw the
synoptic; the tags appear under the devices "PLC-1 niveau", "PLC-2 vanne chauffe" and
"PLC-3 securite".

## Scripted operator writes (pair B2)

FUXA exposes `POST /api/setTagValue`: the value is written by **the HMI's Modbus driver**, from
its own address (172.30.20.21) and over its already open polling connection (FC6), exactly
like an operator confirming a value on screen. Tag scaling is applied (writing 21.5 to
`plc2_consigne_temp` puts 215 into PLC-2).

```bash
docker compose -f testbed/compose.yaml exec ews \
  python3 /orchestrator/hmi_operator.py ecrire plc1_sp_haut_mm 1250 --ticket CHG-0042
```

Checked with FUXA 1.3.4: HTTP 200, PLC-1 register changed, FC6 frame sent by FUXA. A direct
write to the PLC (D2), by contrast, comes from another address and over a new TCP connection.

Updating the devices after a PLC change:
`docker compose -f testbed/compose.yaml up -d --build --force-recreate hmi-init`.
