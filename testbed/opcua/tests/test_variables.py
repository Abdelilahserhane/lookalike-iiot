"""Consistency of the OPC UA address space with Telegraf and with the PLCs."""
import re
import tomllib
from pathlib import Path

import pytest

from variables import PLCS, RELAY_PORTS, target_modbus, nodes_telegraf, plage

ROOT = Path(__file__).resolve().parents[2]


def test_telegraf_identical_to_variables():
    conf = (ROOT / "historian" / "telegraf.conf").read_text(encoding="utf-8")
    assert nodes_telegraf() in conf, "regénérer les groupes : python3 testbed/opcua/variables.py"
    input_path = tomllib.loads(conf)["inputs"]["opcua_listener"][0]
    assert "nodes" not in input_path
    seen = set()
    for g in input_path["group"]:
        plc = g["default_tags"]["plc"].upper()
        for x in g["nodes"]:
            assert set(x) == {"name", "identifier"}
            assert x["identifier"].startswith(plc + ".")
            seen.add(x["identifier"])
    expected = {f"{p}.{n}" for p, d in PLCS.items() for n, *_ in d["variables"]}
    assert seen == expected


def test_unique_valid_names():
    for plc, d in PLCS.items():
        names = [n for n, *_ in d["variables"]]
        assert len(names) == len(set(names)), plc
        assert all(re.fullmatch(r"[a-z0-9_]+", n) for n in names)
        assert all(t in ("ir", "hr") and div > 0 for _, t, _, div in d["variables"])


def test_ranges_within_plc_published_registers():
    n_ir = {"PLC1": 10, "PLC2": 7, "PLC3": 9}
    for plc in PLCS:
        start, n = plage(plc, "ir")
        assert start >= 100 and start + n <= 100 + n_ir[plc], plc
        start, n = plage(plc, "hr")
        assert start >= 1024 and start + n <= 1037, plc


def test_modbus_target_direct_and_relay():
    """Relay ports = RELAIS_LIENS of relais-opcua in the compose file."""
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    for plc, d in PLCS.items():
        assert target_modbus(plc) == (d["ip"], 502)
        assert target_modbus(plc, "relais") == ("127.0.0.1", RELAY_PORTS[plc])
        assert f"{RELAY_PORTS[plc]}={d['ip']}:502" in compose
    with pytest.raises(ValueError):
        target_modbus("PLC1", "autre")
