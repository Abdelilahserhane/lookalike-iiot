"""Concurrent short-session Modbus load (test of the OpenPLC concurrency fix).

    python3 short_session_load.py PORT DURATION_S
"""
import sys, threading, time, random, logging
from pymodbus.client import ModbusTcpClient
logging.disable(logging.CRITICAL)
port = int(sys.argv[1]); duration = float(sys.argv[2])
res = {}
def client(name, period, n_req):
    ok = ko = 0; kinds = {}
    end = time.time() + duration
    while time.time() < end:
        c = ModbusTcpClient("127.0.0.1", port=port, timeout=2, retries=0)
        try:
            if not c.connect(): raise IOError("connection")
            for _ in range(n_req):
                r = c.read_holding_registers(1024, count=8, device_id=1)
                if r.isError() or len(r.registers) != 8: raise ValueError("response")
            ok += 1
        except Exception as e:
            ko += 1; k = type(e).__name__; kinds[k] = kinds.get(k, 0) + 1
        finally:
            c.close()
        time.sleep(period * random.uniform(0.9, 1.1))
    res[name] = (ok, ko, kinds)
th = [threading.Thread(target=client, args=a) for a in
      (("hmi", 0.5, 2), ("opcua", 1.0, 2), ("ews", 0.2, 2), ("hmi2", 0.5, 2))]
[t.start() for t in th]; [t.join() for t in th]
tot_ok = sum(v[0] for v in res.values()); tot_ko = sum(v[1] for v in res.values())
for k, (ok, ko, t) in sorted(res.items()):
    print(f"  {k:6s} sessions {ok+ko:5d}  failures {ko:4d} ({100*ko/max(1,ok+ko):.1f} %) {t}")
print(f"  TOTAL failures {tot_ko}/{tot_ok+tot_ko} ({100*tot_ko/max(1,tot_ok+tot_ko):.2f} %)")
