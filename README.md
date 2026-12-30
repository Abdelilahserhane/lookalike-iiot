# LookAlike-IIoT: testbed and analysis code

Code DOI: 10.5281/zenodo.24933332 · Dataset: 10.5281/zenodo.24933135 · Version 1.0.0 · License: MIT

This repository holds the code that built the LookAlike-IIoT dataset and evaluated the companion
paper (A. Serhane, K. Ibrahimi and E. M. Amhoud, "Legitimate Changes versus Disguised Attacks in
IIoT: A Paired Dataset and IDS Evaluation", manuscript in preparation):

- a fully containerized Industrial IoT testbed (simulated water-tank process, three OpenPLC
  controllers, HMI, engineering workstation, MQTT sensors, OPC UA server, historian, three network
  zones behind a router);
- the orchestrator that plays legitimate changes, attacks and attacks disguised as legitimate
  changes, and writes the ground truth;
- packet capture, NFStream flows and Zeek logs;
- the analysis code: labeling, assembly of the batches, 10-second windows, supervised and anomaly
  detectors, process and write-allowlist baselines, and the confirmatory evaluation of the paper.

The data (flows, windows, raw captures, change tickets, frozen models and results) are in the
dataset record 10.5281/zenodo.24933135, under CC BY 4.0.

## Repository layout

| Folder | Content |
|---|---|
| `testbed/` | Docker Compose deployment of the plant and its network (see `testbed/README.md`) |
| `capture/` | PCAP capture of the three zones, NFStream flows, Zeek logs (see `capture/README.md`) |
| `orchestrator/` | scenario engine, collection plans, change tickets, ground truth |
| `analysis/` | labeling, assembly, windows, detectors, baselines, statistics, confirmatory evaluation |
| `analysis/v3/partition-pools.json` | partition of the normal pools into selection and measurement blocks |
| `plans/`, `protocol/` | collection periods, composition of the v3 collection, frozen evaluation protocol |
| `scripts/` | host-side scripts: install, collection, archiving, assembly, evaluation |
| `tools/` | freeze seed and manifest, daily collection report |

### Names kept from the testbed

Everything that travels on the network or whose digest is published is kept byte for byte, so that
the testbed reproduces the published captures. Service and host names (`routeur`, `relais-hmi`,
`capteur-3`, `plc1`…), MQTT topics (`usine/#`), process variables (`niveau_mm`,
`ouverture_vanne_pct`…), PLC programs and the InfluxDB measurement names are therefore in French,
as they appear in the captures. The same holds for the internal files written by the orchestrator
(plans, truth journals), which the analysis reads through `analysis/collection_names.py`. All code,
messages and analysis outputs are in English.

## Requirements

- Linux host with Docker Engine and the Compose plugin (`scripts/install-docker.sh` installs them on
  Ubuntu).
- Python is only needed inside the images. The analysis runs in the image `iiot/analyse-ml:public`
  built from `analysis/Dockerfile` (Python 3.12, pinned library versions).

The scripts expect the repository under `/srv/iiot/lookalike-iiot` and the run data under
`/srv/iiot` (`BASE`). Archiving scripts write to a NAS mounted under `NAS_BASE`
(default `/mnt/nas/iiot-banc`); set it to any local folder if you have no NAS.

```bash
sudo install -d /srv/iiot && cd /srv/iiot
git clone https://github.com/Abdelilahserhane/lookalike-iiot lookalike-iiot && cd lookalike-iiot
```

## Running the testbed

```bash
cp -n testbed/.env.example testbed/.env      # then replace every change-me value
install -d /srv/iiot/runs/truth /srv/iiot/runs/routeur /srv/iiot/captures/encours /srv/iiot/captures/pret
docker compose -f testbed/compose.yaml up -d --build
```

The attacked zones use internal Docker networks without Internet access. `testbed/README.md`
describes the components, the HMI access and the network conditions; `capture/README.md` the
capture and archiving.

## Analysis image and tests

```bash
bash scripts/build-image-analysis.sh                 # iiot/analyse-ml:public, labeled with the commit
docker run --rm iiot/analyse-ml:public               # analysis tests (default command)
```

The image carries the label `org.opencontainers.image.revision` (the commit it was built from).
`scripts/evaluate.sh` and `scripts/false-alarm-drift.sh` refuse an image built from another commit;
set `IMAGE` to use another image name.

Tests can also run in a virtual environment with the versions of the image:

```bash
python3 -m venv .venv && .venv/bin/pip install pandas==2.2.3 numpy==2.1.3 scipy==1.14.1 \
    scikit-learn==1.5.2 xgboost==2.1.3 lightgbm==4.5.0 imbalanced-learn==0.12.4 matplotlib==3.9.2 \
    pyyaml pymodbus==3.11.4 pytest
PY="$PWD/.venv/bin/python"
(cd analysis && "$PY" -m pytest -q tests)
"$PY" -m pytest -q orchestrator/tests
for d in testbed/process testbed/opcua testbed/modbus-relay testbed/iiot/capteur; do (cd "$d" && "$PY" -m pytest -q tests); done
```

A few end-to-end tests are skipped with the reason "script not part of the public release": they
exercise exploratory analyses of the thesis that are not needed by the paper.

## Collecting

`scripts/collect.sh` runs the v3 confirmation collection (about 14 days). Its safeguards check the
freeze before starting: the `methode-v1` tag, the seed record `protocol/graine-v1.json` and the freeze
manifest, verified with the frozen analysis image (`collect.sh check`). The frozen archive
`methode-v1` (code, protocol and models as frozen before the collection) is available from the
authors on request; the frozen models alone are in the dataset record. Without it, the testbed and
the orchestrator still run, and new plans can be generated with `orchestrator/plan_generator.py`.

The manifest check reads the frozen models under `$BASE/runs/gel/modeles`; `FREEZE_EXTERNALS` adds
another folder of frozen objects listed in the manifest (in the original freeze, the tolerance files).

## Reproducing the confirmatory evaluation

`scripts/reproduce.sh` reruns the confirmatory evaluation of the paper from the dataset record
alone and compares its outputs with the published results. Download the record (the `pcap/` folder
is not needed), build the analysis image, then:

```bash
export RECORD=/path/to/record WORK=/path/to/work      # WORK: room for the unpacked zips
bash scripts/reproduce.sh unpack      # digests of the record, of each zip and of the frozen models (about 5-10 min)
bash scripts/reproduce.sh check       # inputs and columns against the frozen models, no model applied (about 5 min)
bash scripts/reproduce.sh evaluate    # the evaluation itself (about 15 min with 5 CPUs)
bash scripts/reproduce.sh compare     # every file of results-rc1.zip, except journal.json (run times)
```

The evaluation reads, from the record:

| Input | Location in the record |
|---|---|
| flows and 10-second windows of the confirmation batch | `lookalike-iiot-cv3.zip`: `flows.csv.gz`, `windows.csv.gz` |
| executions and normal blocks (opaque identifiers, bounds) | `lookalike-iiot-cv3.zip`: `executions.csv` |
| inputs of the process and write-allowlist baselines | `lookalike-iiot-cv3.zip`: `evaluation-inputs/a7-windows.csv.gz`, `a8-writes.csv.gz` |
| timeline of the executions (H6, annex) | `lookalike-iiot-cv3.zip`: `evaluation-inputs/timeline.csv` |
| normal pools of the development batches (tails of H4) | `lookalike-iiot-v3-dev.zip`: `windows/`, `folds/` |
| frozen models, thresholds, allowlists and seed record | `models-methode-v1.zip` |

The frozen procedure is `protocol/RC1-procedure.json` of this repository. The bootstrap uses the seed
record of the freeze, so a rerun gives the same numbers: `compare` reports each published file as
identical or with identical values (the same numbers written in another text form), and lists any
difference. A rerun from the published archives alone, in this image, gave the 12 files of
`results-rc1.zip` identical byte for byte (`journal.json`, which holds run times, aside); the
evaluation took about 13 minutes with 5 CPUs.

The procedure, the code and the inputs were timestamped (OpenTimestamps) before the frozen models were
applied to the batch. `scripts/evaluate.sh` is the script that ran the evaluation on the collection host, on the private layout of the
batch (uncompressed flows, ground-truth journals of the orchestrator); it is kept as a record and
needs the collection data. `analysis/release_inputs.py` lets the same code read the layout of the
record: `flows.csv.gz` in place of `flows.csv`, and `timeline.csv`, which holds the four fields of the
ground-truth journals read by the H6 timeline (execution, phase, start, end), in place of the journals.

The frozen models (`models-methode-v1.zip`) are published byte for byte, with the names of the
original code. `analysis/frozen_state.py` translates their keys and file names at read time; the
models, thresholds and allowlists are applied unchanged, and every file is checked against the
digests of the freeze before use.

## Citation and license

Authors: Abdelilah Serhane, Khalil Ibrahimi and El Mehdi Amhoud.

Please cite the companion paper and the dataset record. Code under the MIT license (`LICENSE`).

## Contact

Abdelilah Serhane (ORCID 0009-0001-2478-9881), Laboratory of Research in Informatics (LaRI), Faculty
of Sciences, Ibn Tofail University, Kenitra, Morocco.
