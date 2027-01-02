"""Two stock OpenThread posix nodes on two RCPs reached over TCP (RCP_A, RCP_B): does B attach to
A's network over the air, and do they ping? A radio check with no thsm involved."""

import os
import subprocess
import sys
import threading
import time

A = os.environ.get("RCP_A") or sys.exit("set RCP_A, such as 192.168.1.20:6639")
B = os.environ.get("RCP_B") or sys.exit("set RCP_B, such as 192.168.1.20:6640")


class Cli:
    def __init__(self, name, tcp):
        host, port = tcp.rsplit(":", 1)
        self.name = name
        self.bridge = subprocess.Popen(["socat", f"pty,link=/tmp/tty{name},raw,echo=0", f"tcp:{host}:{port}"])
        time.sleep(1)
        self.p = subprocess.Popen(["ot-cli", "-I", f"wpan{name}", f"spinel+hdlc+uart:///tmp/tty{name}?uart-baudrate=460800"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.buf = ""
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in iter(self.p.stdout.readline, b""):
            with self.lock:
                self.buf += line.decode(errors="replace")

    def cmd(self, c, wait=0.5):
        with self.lock:
            self.buf = ""
        self.p.stdin.write((c + "\n").encode())
        self.p.stdin.flush()
        time.sleep(wait)
        with self.lock:
            return self.buf.replace("\r", "").replace(">", "").strip()

    def stop(self):
        self.cmd("factoryreset", 1)
        self.p.kill()
        self.bridge.kill()


a = Cli("A", A)
b = Cli("B", B)
print("A:", a.cmd("rcp version").splitlines()[0], flush=True)
print("B:", b.cmd("rcp version").splitlines()[0], flush=True)
a.cmd("dataset init new")
a.cmd("dataset channel 25")
a.cmd("dataset commit active")
a.cmd("ifconfig up")
a.cmd("thread start", 6)
print("A state:", a.cmd("state"), flush=True)
tlvs = a.cmd("dataset active -x").splitlines()[0]
b.cmd(f"dataset set active {tlvs}")
b.cmd("ifconfig up")
b.cmd("thread start")
for _ in range(30):
    st = b.cmd("state", 1)
    if st.startswith(("child", "router")):
        break
print("B state:", st, flush=True)
aloc = [l for l in a.cmd("ipaddr").splitlines() if l.endswith("ff:fe00:fc00")]
if aloc:
    print("B ping A:", b.cmd(f"ping {aloc[0]} 32 3 1", 5).splitlines()[-2:], flush=True)
print("A counters:", " ".join(a.cmd("counters mac").split())[:400], flush=True)
print("B counters:", " ".join(b.cmd("counters mac").split())[:400], flush=True)
a.stop()
b.stop()
