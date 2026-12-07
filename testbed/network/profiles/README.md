# netem profiles

Network profiles selectable by the collection plan, so that the dataset covers several network
conditions and a model does not learn "degraded network = attack".

| Profile | Site conduit (router) | Wireless sensors | Use |
|---|---|---|---|
| `nominal` | 15 ms / 4 ms, 0.1 % loss | 30-40 ms, 0.5-1 % loss | reference (= `reseau.conf`) |
| `degrade` | 60 ms / 20 ms, 1 % loss | 80-100 ms, 2-3 % loss | disturbed site link |
| `perte_forte` | 40 ms / 15 ms, 3 % loss | 50-60 ms, 8-12 % loss | heavily disturbed radio |

Each `<profile>.netem` file only holds `netem` lines and covers exactly the same interfaces
(netem is set with `tc qdisc replace`, which is idempotent; an interface left out would keep
the previous profile until its container restarts). Profile names are recorded in the
collection plans and kept as they are.

## Applying a profile
```
testbed/network/profiles/appliquer.sh degrade
```
The script rebuilds `testbed/network/reseau.active.conf` (topology of `reseau.conf` + netem
block of the profile), points the `reseau` service to it through `RESEAU_CONF` and restarts
it. `reseau.active.conf` is **gitignored**: it stays local to the host and does not disturb
`git pull --ff-only`.

The collection runner `orchestrator/run_plan.py` calls this script between two runs, **never during** the measurement window (the profile does not change
within a run).

Back to the reference: `appliquer.sh nominal` (or stop setting `RESEAU_CONF`).
