"""OPC UA address space of the testbed: single source for the server and Telegraf.

Each variable: (name, Modbus table, address, divisor).
"""
from __future__ import annotations

NAMESPACE = "urn:iiot-banc:usine"

PLCS: dict[str, dict] = {
    "PLC1": {"ip": "172.30.20.11", "description": "PLC-1 niveau (2 pompes)", "variables": [
        ("niveau_mm", "ir", 100, 1), ("debit_entree_lmin", "ir", 101, 10),
        ("debit_sortie_lmin", "ir", 102, 10), ("vitesse_p101_pct", "ir", 103, 10),
        ("ouverture_vanne_pct", "ir", 104, 10), ("vitesse_p102_pct", "ir", 105, 10),
        ("demande_lmin", "ir", 109, 10),
        ("sp_bas_mm", "hr", 1024, 1), ("sp_haut_mm", "hr", 1025, 1), ("mode", "hr", 1027, 1),
        ("demande_marche", "hr", 1030, 1), ("pompes", "hr", 1031, 1),
        ("pompe_service", "hr", 1034, 1), ("appoint", "hr", 1035, 1), ("cycles", "hr", 1036, 1),
    ]},
    "PLC2": {"ip": "172.30.20.12", "description": "PLC-2 vanne et chauffe", "variables": [
        ("temperature_c", "ir", 106, 10),
        ("consigne_vanne_pct", "hr", 1024, 10), ("consigne_temp_c", "hr", 1028, 10),
        ("mode_chauffe", "hr", 1030, 1), ("chauffe", "hr", 1032, 1), ("alarme_temp", "hr", 1033, 1),
    ]},
    "PLC3": {"ip": "172.30.20.13", "description": "PLC-3 sécurité (SIS)", "variables": [
        ("niveau_securite_mm", "ir", 107, 1), ("temp_securite_c", "ir", 108, 10),
        ("seuil_niveau_mm", "hr", 1024, 1), ("seuil_temp_c", "hr", 1026, 10),
        ("inhibition", "hr", 1030, 1), ("declenche_niveau", "hr", 1031, 1),
        ("declenche_temp", "hr", 1032, 1), ("declenche_bas", "hr", 1033, 1),
        ("alarme_ecart", "hr", 1034, 1), ("nb_declenchements", "hr", 1035, 1),
    ]},
}


def plage(plc: str, table: str) -> tuple[int, int] | None:
    """(first address, count) to read for a table, or None if no variable."""
    addr = [a for _, t, a, _ in PLCS[plc]["variables"] if t == table]
    return (min(addr), max(addr) - min(addr) + 1) if addr else None


RELAY_PORTS = {"PLC1": 15031, "PLC2": 15032, "PLC3": 15033}
VIAS = ("direct", "relais")


def target_modbus(plc: str, via: str = "direct") -> tuple[str, int]:
    """Modbus (host, port) of a PLC: direct (ip:502) or through the local relay (127.0.0.1:1503n)."""
    if via not in VIAS:
        raise ValueError(f"OPCUA_MODBUS_VIA inconnu : {via} ({' | '.join(VIAS)})")
    return ("127.0.0.1", RELAY_PORTS[plc]) if via == "relais" else (PLCS[plc]["ip"], 502)


def nodes_telegraf(ns_index: int = 2) -> str:
    """inputs.opcua_listener groups (one per PLC, plc tag), to copy into telegraf.conf."""
    blocks = []
    for plc, d in PLCS.items():
        nodes = "\n".join(f'    {{name = "{nom}", identifier = "{plc}.{nom}"}},'
                           for nom, *_ in d["variables"])
        blocks.append(f"""[[inputs.opcua_listener.group]]
  name = "opcua"
  namespace = "{ns_index}"
  identifier_type = "s"
  default_tags = {{plc = "{plc.lower()}"}}
  nodes = [
{nodes}
  ]""")
    return "\n\n".join(blocks)


if __name__ == "__main__":
    print(nodes_telegraf())
