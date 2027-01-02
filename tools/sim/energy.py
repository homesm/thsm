"""Does a second RCP (RCP_TCP) radiate at all? It floods thsm's channel with broadcast frames
while thsm's radio measures the energy on every channel; then the same measurement with it quiet."""

import json
import os
import subprocess
import sys
import threading
import time
import urllib.request

API = os.environ.get("THSM_API") or sys.exit("set THSM_API, such as http://192.168.1.20:8091")
NET = os.environ.get("THSM_NETWORK", "home")
RCP = os.environ.get("RCP_TCP") or sys.exit("set RCP_TCP, such as 192.168.1.20:6639")


def http(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def scan():
    http("POST", f"/api/v1/networks/{NET}/energy-scan", {"channels": [], "duration_ms": 300})
    time.sleep(8)
    d = http("GET", f"/api/v1/networks/{NET}/details")
    return {e.get("channel"): e.get("max_rssi", e.get("rssi")) for e in d.get("energy_scan", [])}


ch = next(n for n in http("GET", "/api/v1/networks") if n["id"] == NET)["channel"]
host, port = RCP.rsplit(":", 1)
bridge = subprocess.Popen(["socat", "pty,link=/tmp/ttyRCP,raw,echo=0", f"tcp:{host}:{port}"])
time.sleep(1)
cli = subprocess.Popen(["ot-cli", "spinel+hdlc+uart:///tmp/ttyRCP?uart-baudrate=460800"], stdin=subprocess.PIPE,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)


def send(c, wait=0.3):
    cli.stdin.write((c + "\n").encode())
    cli.stdin.flush()
    time.sleep(wait)


quiet = scan()
print(f"quiet:    {quiet}", flush=True)
send("dataset init new")
send(f"dataset channel {ch}")
send("dataset commit active")
send("txpower 10")
send("ifconfig up")
send("thread start", 8)
stop = False


def flood():
    while not stop:
        send("ping ff02::1 64 50 0.02", 1.2)


t = threading.Thread(target=flood, daemon=True)
t.start()
time.sleep(1)
loud = scan()
stop = True
print(f"flooding: {loud}", flush=True)
print(f"channel {ch}: quiet {quiet.get(ch)} dBm, while the other radio sends {loud.get(ch)} dBm", flush=True)
send("thread stop")
send("factoryreset", 1)
cli.kill()
bridge.kill()
