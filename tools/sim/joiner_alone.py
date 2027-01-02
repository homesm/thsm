"""A joiner with thsm as the only router (thsm answers the discovery itself), in the simulator."""
import json
import os
import subprocess
import threading
import time
import urllib.request

API = "http://127.0.0.1:8091"


def http(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except Exception as e:  # noqa: BLE001
        return 0, str(e)


os.makedirs("/work", exist_ok=True)
open("/work/thsm.toml", "w").write('data_dir = "/work/data"\n[server]\nlisten = "127.0.0.1:8091"\notbr_listen = ""\nui = false\n'
                                   '[[networks]]\nid = "home"\nname = "x"\nradio = "spawn:///ot/ot-rcp?args=1"\n')
thsm = subprocess.Popen(["/t/debug/thsm", "run", "--config", "/work/thsm.toml"], stdout=open("/work/thsm.log", "w"),
                        stderr=subprocess.STDOUT, env={**os.environ, "THSM_LOG": "debug"})
time.sleep(3)
print(http("POST", "/api/v1/networks/home/form", {"name": "alone", "channel": 15})[0])
time.sleep(4)
print(http("POST", "/api/v1/networks/home/joiners", {"pskd": "J01NME", "timeout_s": 120}))
time.sleep(4)
s = http("GET", "/api/v1/networks")[1][0]
print("role", s["role"], "commissioner", s["commissioner"], "joiners", s["joiners"])
d = http("GET", "/api/v1/networks/home/details")[1]
print("commissioning data:", json.dumps(d["network_data"].get("commissioning"))[:300])
p = subprocess.Popen(["/ot/ot-cli-ftd", "3"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd="/work")
out = []
threading.Thread(target=lambda: [out.append(l.decode(errors="replace")) for l in iter(p.stdout.readline, b"")], daemon=True).start()
for c in ("ifconfig up", "joiner start J01NME"):
    p.stdin.write((c + "\n").encode())
    p.stdin.flush()
    time.sleep(0.5)
time.sleep(12)
print("".join(out)[-400:])
p.kill()
thsm.terminate()
time.sleep(1)
print("---- thsm log (discovery, joiner, frames)")
for l in open("/work/thsm.log"):
    if any(k in l for k in ("Discovery", "iscover", "joiner", "Joiner", "steering", "MGMT", "commissioner")):
        print(l.rstrip()[:220])
