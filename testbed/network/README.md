# testbed/network – Three-zone network, router and netem

| Zone | Subnet | Bridge (capture) | Members |
|---|---|---|---|
| field (`terrain`) | 172.30.10.0/24 | `br-iiot-terrain` | process (I/O block) .10, I/O ports of the PLCs .11–.13 |
| supervision | 172.30.20.0/24 | `br-iiot-sup` | PLCs .11–.13, HMI .21, EWS .22, router .254; historian, OPC UA |
| IIoT | 172.30.30.0/24 | `br-iiot-iiot` | MQTT broker .10, sensors .21+, router .254 |

The three networks are **internal** (no Internet access). Each PLC has a field port and a
supervision port, like a PLC CPU with two ports (I/O and control network). Between
supervision and IIoT, **the router is the only path**: the zones and conduits model of
IEC 62443.

Service names (`routeur`, `reseau`) and configuration files (`regles.conf`, `reseau.conf`)
keep the names they have in the captured traffic and in the dataset.

## `routeur` – firewall between zones

Container with two ports (.254 on each side), IP forwarding enabled, `FORWARD` as an
**allow-list** (DROP policy) read from `regles.conf`:

```
accept  172.30.20.0/24  172.30.30.10  tcp  1883  supervision-vers-broker
```

Replies to allowed connections pass (connection tracking); nothing can be opened from the
IIoT zone towards supervision. Every 30 s, the counters of each rule and of the refusals are
appended to `/srv/iiot/runs/routeur/parefeu_YYYYMMDD.jsonl`: this is the "firewall" modality
of the dataset, and the proof that no unexpected flow crosses the router.
Edit `regles.conf`, then `docker compose -f testbed/compose.yaml restart routeur`.

## `reseau` – control plane

Privileged service on the **host** network and PID namespace, outside the captured zones.
It reads `reseau.conf` and:

1. **Host**: adds to `DOCKER-USER` one `-i <bridge> -o <bridge> -j ACCEPT` rule per bridge.
   Without it, Docker drops the packets of an internal network whose destination is outside
   the subnet, even when they go to the router on the same bridge (checked on Docker 29).
   Direct forwarding from one bridge to another through the host stays blocked by Docker:
   the router remains the only path.
2. **Routes**: only the containers that must cross the router get one (broker and
   historian). The sensors have none: they only talk to the broker.
3. **netem**: latency, jitter and loss on interface egress, applied from the host inside the
   network namespace of the container (no testbed container has network privileges).
   Default profiles: supervision ↔ IIoT conduit 15 ms ± 4 ms and 0.1 % loss in each
   direction; field bus 1 ms ± 0.3 ms on the process egress.

It reapplies everything whenever a testbed container starts (`docker events`) and checks
every minute. The host rules stay in place if the service stops (no effect on the rest of
the machine: they only target the testbed bridges).

Edit `reseau.conf`, then `docker compose -f testbed/compose.yaml restart reseau`. Other
network conditions: see `profiles/`.

### Kernel requirement

netem needs the `sch_netem` module. On the host:

```bash
sudo modprobe sch_netem && lsmod | grep sch_netem
# if missing: sudo apt install linux-modules-extra-$(uname -r) && sudo modprobe sch_netem
echo sch_netem | sudo tee /etc/modules-load.d/netem.conf      # loaded at every boot
```

Without the module, routing and filtering work; the service logs a single `netem` error per
container.

## Routing test

```bash
C="docker compose -f testbed/compose.yaml --profile test-reseau"
$C stop broker && $C up -d --build routeur reseau test-broker test-client && sleep 5
$C exec test-client sh -c 'echo x | nc -w 3 172.30.30.10 1883'     # allowed: pong-broker
$C exec test-client sh -c 'echo x | nc -w 3 172.30.30.10 22'       # refused (nothing)
$C exec test-broker sh -c 'echo x | nc -w 3 172.30.20.250 2222'    # refused (nothing)
$C exec test-client ping -c 5 172.30.20.254                         # ~15 ms ± 4 (router netem)
$C rm -sf test-broker test-client && $C start broker
```

`test-broker` takes the address of the real broker (.30.10): stop the broker before the test
and start it again afterwards, as above.

Expected result (checked with Docker 29.8): supervision → IIoT:1883 accepted, other ports and
the reverse direction refused, bypass through the host blocked, routes reapplied after the
containers are recreated, consistent firewall log (1 acceptance, 6 refusals).
