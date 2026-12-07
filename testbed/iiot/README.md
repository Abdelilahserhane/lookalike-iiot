# testbed/iiot – IIoT zone: MQTT broker and sensors

| Service | Address | Role | Publication |
|---|---|---|---|
| `broker` | 172.30.30.10:1883 | Mosquitto 2.0.20, authentication + ACL | – |
| `capteur-1` | .21 | accelerometer P-101 (`vibration_mm_s`) | 1 s, QoS 0 |
| `capteur-2` | .22 | accelerometer P-102 (`vibration_mm_s`) | 1 s, QoS 0 |
| `capteur-3` | .23 | clamp ammeter P-101 (`courant_a`) | 2 s, QoS 0 |
| `capteur-4` | .24 | room ambient (`temperature_c`, `humidite_pct`) | 10 s, QoS 0 |
| `capteur-5` | .25 | energy meter (`puissance_kw`, `energie_kwh`) | 5 s, QoS 1 |

Service names, topics and payload fields keep the names they have in the captured MQTT
traffic (`capteur` = sensor, `courant` = current, `humidite` = humidity, `puissance` = power,
`energie` = energy, `usine/cuve1` = plant/tank1).

**Topics**: `usine/cuve1/<sensor>/mesure` (JSON `{"ts","capteur","seq",<quantities>}`) and
`usine/cuve1/<sensor>/etat` (`en-ligne` / `hors-ligne`, i.e. online / offline, retained;
`hors-ligne` is also the last-will message: the broker publishes it if the sensor disappears
without notice).

**Where the measurements come from.** The sensors do not read the PLCs: they "measure" the
physics in `/run/plant/etat.json`, written by the process on a shared tmpfs volume, outside any
network. They add their instrument noise and a small clock drift (± 3 %). The captured MQTT
traffic is therefore that of a real plant, without spurious traffic.

**MQTT security** (basis of pairs B4/D4: sensor addition / rogue device):
- no anonymous access; one account per sensor, password derived from `MQTT_SECRET`
  (`SHA-256("<secret>:<account>")`, 24 characters), same computation in the broker, the
  sensors and Telegraf;
- ACL: each sensor writes **only** under `usine/cuve1/<its account>/`; the historian reads
  everything.

Checked (Mosquitto 2.0.18, paho-mqtt 2.1.0, real process): the 5 sensors publish; a
publication by `capteur-1` under the topic of `capteur-2` is accepted by the protocol but
**never delivered**; unknown account and wrong password are refused at connection; a sensor
cannot read anything; a sensor killed abruptly goes `hors-ligne` after ~45 s (1.5 × the 30 s
keepalive).

**Network**: the sensors have no route to the supervision zone (they only talk to the broker).
Wireless link simulated by netem (`network/reseau.conf`): 30 ms ± 10 ms, 0.5 % loss
(40 ms ± 15 ms, 1 % for the ambient sensor).

The sensor image variants of pair B5/D5 (announced firmware update, unauthorised image) are
built by `scripts/build-images-sensor.sh`. Tests of the firmware settings (bias, frozen
readings): `python3 -m unittest discover -s testbed/iiot/capteur/tests -v`.

```bash
C="docker compose -f testbed/compose.yaml"
$C logs broker | tail                     # connections of the sensors and of the historian
$C exec broker sh -c 'mosquitto_sub -h 127.0.0.1 -u historian \
  -P "$(printf %s "$MQTT_SECRET:historian" | sha256sum | cut -c1-24)" -t "usine/#" -v -C 12'
```
