#!/usr/bin/env python3
"""Supervision OPC UA server: Modbus -> OPC UA gateway.

Like an industrial gateway (aggregating server), it polls the 3 PLC over Modbus TCP and exposes their
variables as OPC UA nodes.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
from datetime import datetime, timezone

from asyncua import Server, ua
from pymodbus.client import AsyncModbusTcpClient

CONNECTION = os.environ.get("MODBUS_CONNEXION", "persistante").strip().lower()
VIA = os.environ.get("OPCUA_MODBUS_VIA", "direct").strip().lower()
if CONNECTION not in ("persistante", "par_cycle", "session"):
    raise SystemExit(f"MODBUS_CONNEXION inconnue : {CONNECTION} (persistante | par_cycle | session)")
if CONNECTION == "session" and VIA != "relais":
    raise SystemExit("MODBUS_CONNEXION=session exige OPCUA_MODBUS_VIA=relais")
if VIA == "relais":
    CONNECTION = "persistante"

from variables import NAMESPACE, PLCS, target_modbus, plage

try:
    TARGETS = {p: target_modbus(p, VIA) for p in PLCS}
except ValueError as e:
    raise SystemExit(str(e))

log = logging.getLogger("opcua")


class Gateway:
    def __init__(self, server: Server, idx: int) -> None:
        self.server, self.idx = server, idx
        self.nodes: dict[str, dict[str, object]] = {}
        self.etat: dict[str, object] = {}
        self.dernier: dict[str, dict[str, float]] = {}
        self.first_fault: dict[str, bool] = {}

    async def build(self) -> None:
        objects = self.server.nodes.objects
        usine = await objects.add_folder(ua.NodeId("Usine", self.idx), ua.QualifiedName("Usine", self.idx))
        cuve = await usine.add_folder(ua.NodeId("Usine.Cuve1", self.idx), ua.QualifiedName("Cuve1", self.idx))
        for plc, d in PLCS.items():
            obj = await cuve.add_object(ua.NodeId(plc, self.idx), ua.QualifiedName(plc, self.idx))
            await obj.write_attribute(ua.AttributeIds.Description,
                                      ua.DataValue(ua.Variant(ua.LocalizedText(d["description"]))))
            self.nodes[plc] = {}
            self.dernier[plc] = {}
            for nom, *_ in d["variables"]:
                v = await obj.add_variable(ua.NodeId(f"{plc}.{nom}", self.idx),
                                           ua.QualifiedName(nom, self.idx), 0.0, ua.VariantType.Double)
                self.nodes[plc][nom] = v
            self.etat[plc] = await obj.add_variable(ua.NodeId(f"{plc}.communication", self.idx),
                                                    ua.QualifiedName("communication", self.idx),
                                                    False, ua.VariantType.Boolean)

    async def ecrire(self, node, valeur, statut=ua.StatusCodes.Good, when=None) -> None:
        when = when or datetime.now(timezone.utc)
        typ = ua.VariantType.Boolean if isinstance(valeur, bool) else ua.VariantType.Double
        dv = ua.DataValue(ua.Variant(valeur, typ), StatusCode_=ua.StatusCode(statut),
                          SourceTimestamp=when, ServerTimestamp=when)
        await self.server.write_attribute_value(node.nodeid, dv)

    async def _cycle(self, plc: str, client: AsyncModbusTcpClient, ir, hr, when) -> bool:
        """One read of the PLC and update of its variables; False if the PLC does not answer."""
        d = PLCS[plc]
        try:
            if not client.connected:
                await client.connect()
            regs: dict[tuple[str, int], int] = {}
            for table, rng in (("ir", ir), ("hr", hr)):
                if rng is None:
                    continue
                lire = client.read_input_registers if table == "ir" else client.read_holding_registers
                r = await lire(rng[0], count=rng[1], device_id=1)
                if r.isError():
                    raise ConnectionError(f"{table} {rng}: {r}")
                regs.update({(table, rng[0] + i): x for i, x in enumerate(r.registers)})
        except Exception as exc:
            if self.first_fault.get(plc, True):
                log.warning("%s injoignable : %s", plc, exc)
            self.first_fault[plc] = False
            client.close()
            for nom, v in self.nodes[plc].items():
                await self.ecrire(v, self.dernier[plc].get(nom, 0.0),
                                  ua.StatusCodes.BadCommunicationError, when)
            await self.ecrire(self.etat[plc], False, when=when)
            return False
        self.first_fault[plc] = True
        if CONNECTION == "par_cycle":
            client.close()
        for nom, table, addr, div in d["variables"]:
            val = regs[(table, addr)] / div
            self.dernier[plc][nom] = val
            await self.ecrire(self.nodes[plc][nom], val, when=when)
        await self.ecrire(self.etat[plc], True, when=when)
        return True

    async def poll(self, plc: str, periode: float, stop: asyncio.Event) -> None:
        d = PLCS[plc]
        host, port = TARGETS[plc]
        client = AsyncModbusTcpClient(host, port=port, timeout=2, retries=1)
        ir, hr = plage(plc, "ir"), plage(plc, "hr")
        en_row = None
        while not stop.is_set():
            start = asyncio.get_running_loop().time()
            when = datetime.now(timezone.utc)
            try:
                ok = await self._cycle(plc, client, ir, hr, when)
            except Exception:
                log.exception("%s : erreur inattendue pendant la scrutation", plc)
                ok = False
            if ok != en_row:
                if ok:
                    log.info("%s en ligne (%s, via %s)", plc, d["ip"], VIA)
                en_row = ok
            reste = periode - (asyncio.get_running_loop().time() - start)
            try:
                await asyncio.wait_for(stop.wait(), timeout=max(0.05, reste))
            except asyncio.TimeoutError:
                pass
        client.close()


async def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("asyncua").setLevel(logging.WARNING)
    logging.getLogger("pymodbus").setLevel(logging.ERROR)
    port = int(os.environ.get("OPCUA_PORT", "4840"))
    securite = os.environ.get("OPCUA_SECURITE", "none").lower()
    periode = float(os.environ.get("SCRUTATION_S", "1"))

    server = Server()
    await server.init()
    server.set_endpoint(f"opc.tcp://0.0.0.0:{port}/iiot/")
    server.set_server_name("Banc IIoT - serveur de supervision")
    await server.set_application_uri("urn:iiot-banc:opcua-serveur")
    policies = {"none": [ua.SecurityPolicyType.NoSecurity],
                  "sign": [ua.SecurityPolicyType.Basic256Sha256_Sign],
                  "signandencrypt": [ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt]}
    if securite not in policies:
        raise SystemExit(f"OPCUA_SECURITE inconnue : {securite}")
    server.set_security_policy(policies[securite])
    server.set_security_IDs(["Anonymous"])
    idx = await server.register_namespace(NAMESPACE)

    gw = Gateway(server, idx)
    await gw.build()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    async with server:
        n = sum(len(d["variables"]) for d in PLCS.values())
        log.info("serveur OPC UA opc.tcp://0.0.0.0:%d/iiot/ (sécurité %s), espace %s = ns=%d, "
                 "%d variables, scrutation %.1f s, connexion Modbus %s (via %s)", port, securite,
                 NAMESPACE, idx, n, periode, CONNECTION, VIA)
        await asyncio.gather(*(gw.poll(p, periode, stop) for p in PLCS))
    log.info("arrêt")


if __name__ == "__main__":
    asyncio.run(main())
