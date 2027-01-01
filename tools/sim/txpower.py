"""Does a second RCP (RCP_TCP) reach thsm at different transmit powers? For each power the node
sends Discovery Requests on thsm's channel; thsm's receive counter says whether they arrived."""

import json
import os
import subprocess
import sys
import time
import urllib.request

API = os.environ.get("THSM_API") or sys.exit("set THSM_API, such as http://192.168.1.20:8091")
NET = os.environ.get("THSM_NETWORK", "home")
RCP = os.environ.get("RCP_TCP") or sys.exit("set RCP_TCP, such as 192.168.1.20:6639")


def rx():
    with urllib.request.urlopen(f"{API}/api/v1/networks/{NET}/details", timeout=10) as r:
        return json.loads(r.read())["counters"]["mac"]["rx_total"]


def channel():
    with urllib.request.urlopen(f"{API}/api/v1/networks", timeout=10) as r:
        return next(n for n in json.loads(r.read()) if n["id"] == NET)["channel"]


host, port = RCP.rsplit(":", 1)
bridge = subprocess.Popen(["socat", "pty,link=/tmp/ttyRCP,raw,echo=0", f"tcp:{host}:{port}"])
time.sleep(1)
cli = subprocess.Popen(["ot-cli", "spinel+hdlc+uart:///tmp/ttyRCP?uart-baudrate=460800"], stdin=subprocess.PIPE,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def send(c, wait=1.0):
    cli.stdin.write((c + "\n").encode())
    cli.stdin.flush()
    time.sleep(wait)


ch = channel()
send("ifconfig up")
for p in (20, 10, 5, 0, -10):
    send(f"txpower {p}")
    before = rx()
    for _ in range(3):
        send(f"discover {ch}", 1.5)
    after = rx()
    print(f"txpower {p:>3} dBm: thsm received {after - before} frame(s) of 3 discovery requests", flush=True)
send("txpower", 0.5)
cli.kill()
bridge.kill()
print(cli.stdout.read().decode(errors="replace")[-600:])
