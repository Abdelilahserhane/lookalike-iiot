# capture – PCAP, flows, Zeek logs and archiving to a NAS

```
 host                                                                                       NAS (/mnt/nas)
 Docker bridges ── tcpdump ──► encours/ ──(5 min, SHA-256)──► pret/ ── scripts/archive-nas.sh ──► captures/YYYY-MM-DD
 br-iiot-terrain               *.pcap                          *.pcap + .sha256   verifies SHA-256   flux/YYYY-MM-DD
 br-iiot-sup, br-iiot-iiot                        flows ──►    *.flows.csv        then purges        zeek/YYYY-MM-DD
                                                  zeek  ──►    *.zeek.tar.gz      the host           verite/YYYY-MM-DD
 process (truth)  ───────────────────────────────────────────► runs/truth/*.jsonl (past hours)
```

| Component | Role |
|---|---|
| `pcap/` | `capture` service: one tcpdump per zone on its Docker bridge (promiscuous mode, required to see traffic between containers), 5-minute files named in UTC (`terrain_20261010T120000Z.pcap`), SHA-256 computed when the file is closed, then moved to `pret/` (ready). Files left open by a stop are closed at the next start. |
| `flows/` | `flows` service: for each ready PCAP, bidirectional NFStream 6.6 flows (77 columns: 5-tuple, durations, bytes, packets, size and inter-arrival statistics) in `<name>.flows.csv` + SHA-256. No network access. |
| `zeek/` | `zeek` service: for each ready PCAP, offline Zeek 7.0 LTS (policy `iiot.zeek`, JSON logs) → `<name>.zeek.tar.gz` + SHA-256: `conn`, `modbus`, `modbus_detailed` (ICSNPP: addresses and values read/written), `mqtt_connect/publish/subscribe`, `opcua_binary*` (ICSNPP, when the module builds; otherwise `conn.log` covers OPC UA). No network access; can be replayed on the same PCAPs. |
| `../scripts/list-ready.sh`, `purge.sh` | Ready files with their digests; purge of verified files only (paths checked, digest recomputed before deletion). |
| `../scripts/archive-nas.sh` | Copies ready files to the NAS, checks SHA-256, files them by category and UTC day, appends to `manifeste.csv`, then purges the host. A non-matching file stays on the host and goes to `_rejets` on the NAS. |

File names keep the zone names of the testbed (`terrain`, `supervision`, `iiot`); the
assembly step maps them to the names used in the published dataset.

## Setup on the host

```bash
install -d /srv/iiot/captures/encours /srv/iiot/captures/pret      # written as uid 1000
cd /srv/iiot/lookalike-iiot && git pull
docker compose -f testbed/compose.yaml down        # recreates the networks with fixed bridge names
docker compose -f testbed/compose.yaml up -d --build
docker compose -f testbed/compose.yaml logs -f capture flows
```

## Archiving to the NAS

The NAS is mounted on the host (for example over CIFS at `/mnt/nas`, mount option `soft` so
that a missing NAS never blocks the testbed). Live writes stay local; the NAS only receives
closed, verified files.

```bash
scripts/archive-nas.sh --dry-run                       # what would be copied
scripts/archive-nas.sh --nas-base /mnt/nas/iiot-banc   # copy + verification + purge
scripts/archive-nas.sh --no-purge                      # copy + verification only
```

The script refuses to run while a collection (`run_plan.py`) is in progress and takes a lock
against concurrent runs. `scripts/archive.sh` and `scripts/label-and-archive.sh` wrap it for a
daily cron job.

## Known limitations
- Flows are cut at the boundaries of the 5-minute files; per-run aggregation is done offline,
  from the PCAPs.
- Rotation is triggered by an incoming packet: without traffic, a file stays open (no effect on
  the testbed, whose Modbus traffic is continuous).
- Packet timestamps come from the host clock (UTC, chrony), shared with the truth log.
