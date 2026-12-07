#!/usr/bin/env python3
"""Configures an OpenPLC v3 installation when the image is built.

    python3 configure_plc.py <plc_folder> [--web /workdir/webserver]

Copies the program into st_files/, registers it and applies the settings of the PLC.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

WEB = Path("/workdir/webserver")


def mbconfig(polling: str, timeout: str, slaves: list[dict]) -> str:
    out = [f'Num_Devices = "{len(slaves)}"',
           f'Polling_Period = "{polling}"',
           f'Timeout = "{timeout}"']
    for i, s in enumerate(slaves):
        d = f"device{i}"
        if i > 0:
            out.append("")
        out += [
            f"# ------------\n#   DEVICE {i}\n# ------------",
            f'{d}.name = "{s["name"]}"',
            f'{d}.slave_id = "{s["slave_id"]}"',
            f'{d}.protocol = "TCP"',
            f'{d}.address = "{s["ip"]}"',
            f'{d}.IP_Port = "{s["port"]}"',
            f'{d}.RTU_Baud_Rate = "115200"',
            f'{d}.RTU_Parity = "None"',
            f'{d}.RTU_Data_Bits = "8"',
            f'{d}.RTU_Stop_Bits = "1"',
            f'{d}.RTU_TX_Pause = "0"',
            "",
            f'{d}.Discrete_Inputs_Start = "{s["di"][0]}"',
            f'{d}.Discrete_Inputs_Size = "{s["di"][1]}"',
            f'{d}.Coils_Start = "{s["coils"][0]}"',
            f'{d}.Coils_Size = "{s["coils"][1]}"',
            f'{d}.Input_Registers_Start = "{s["ir"][0]}"',
            f'{d}.Input_Registers_Size = "{s["ir"][1]}"',
            f'{d}.Holding_Registers_Read_Start = "{s["hr_read"][0]}"',
            f'{d}.Holding_Registers_Read_Size = "{s["hr_read"][1]}"',
            f'{d}.Holding_Registers_Start = "{s["hr_write"][0]}"',
            f'{d}.Holding_Registers_Size = "{s["hr_write"][1]}"',
        ]
    return "\n".join(out) + "\n"


def main(plc_dir: Path, web: Path = WEB, compile_: bool = True) -> None:
    cfg = json.loads((plc_dir / "plc.json").read_text(encoding="utf-8"))
    prog = cfg["program"]
    shutil.copy(plc_dir / prog, web / "st_files" / prog)

    db = sqlite3.connect(web / "openplc.db")
    with db:
        db.execute("DELETE FROM Programs WHERE File = ?", (prog,))
        db.execute("INSERT INTO Programs (Name, Description, File, Date_upload) VALUES (?,?,?,?)",
                   (cfg["name"], cfg["description"], prog, int(time.time())))
        for k, v in cfg["settings"].items():
            db.execute("INSERT INTO Settings (Key, Value) VALUES (?, ?) "
                       "ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value", (k, str(v)))
        db.execute("DELETE FROM Slave_dev")
        for s in cfg["slaves"]:
            db.execute(
                "INSERT INTO Slave_dev (dev_name, dev_type, slave_id, com_port, baud_rate, parity,"
                " data_bits, stop_bits, ip_address, ip_port, di_start, di_size, coil_start,"
                " coil_size, ir_start, ir_size, hr_read_start, hr_read_size, hr_write_start,"
                " hr_write_size, pause) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (s["name"], "TCP", s["slave_id"], "", 115200, "None", 8, 1, s["ip"], s["port"],
                 *s["di"], *s["coils"], *s["ir"], *s["hr_read"], *s["hr_write"], 0))
    db.close()

    st = cfg["settings"]
    (web / "mbconfig.cfg").write_text(
        mbconfig(st.get("Slave_polling", "100"), st.get("Slave_timeout", "1000"), cfg["slaves"]))
    (web / "active_program").write_text(prog + "\n")

    if compile_:
        r = subprocess.run(["./scripts/compile_program.sh", prog], cwd=web,
                           capture_output=True, text=True)
        print(r.stdout[-3000:], r.stderr[-3000:])
        if r.returncode != 0 or "Compilation finished successfully" not in r.stdout:
            sys.exit(f"ERREUR : compilation de {prog} échouée")
    print(f"OK : {cfg['name']} ({prog}), {len(cfg['slaves'])} esclave(s) Modbus")


if __name__ == "__main__":
    import argparse
    a = argparse.ArgumentParser(description="Configure OpenPLC au build")
    a.add_argument("plc_dir", type=Path)
    a.add_argument("--web", type=Path, default=WEB, help="dossier webserver d'OpenPLC")
    a.add_argument("--no-compile", action="store_true")
    o = a.parse_args()
    main(o.plc_dir, o.web, not o.no_compile)
