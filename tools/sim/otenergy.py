"""Radio A floods a channel with broadcast frames while radio B (both stock OpenThread posix on
RCPs over TCP) measures the energy there, then again with A quiet: does A radiate where B hears?"""

import os
import subprocess
import sys
import threading
import time

A = os.environ.get("RCP_A") or sys.exit("set RCP_A, such as 192.168.1.20:6639")
B = os.environ.get("RCP_B") or sys.exit("set RCP_B, such as 192.168.1.20:6640")
CH = int(os.environ.get("CHANNEL", "25"))


class Cli:
    def __init__(self, name, tcp):
        host, port = tcp.rsplit(":", 1)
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

    def cmd(self, c, timeout=15):
        with self.lock:
            self.buf = ""
        self.p.stdin.write((c + "\n").encode())
        self.p.stdin.flush()
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                if "Done" in self.buf or "Error" in self.buf:
                    break
            time.sleep(0.05)
        with self.lock:
            return self.buf.replace("\r", "").replace(">", "").replace("Done", "").strip()

    def stop(self):
        self.cmd("factoryreset", 2)
        self.p.kill()
        self.bridge.kill()


def energy(cli):
    # `scan energy <ms> <channel>` prints a table row "| ch | rssi |".
    out = cli.cmd(f"scan energy 1000 {CH}", 10)
    rows = [l for l in out.splitlines() if l.strip().startswith("|") and l.split("|")[1].strip().isdigit()]
    return rows[-1].strip() if rows else out[-120:]


a = Cli("A", A)
b = Cli("B", B)
print("A:", a.cmd("rcp version").splitlines()[0])
print("B:", b.cmd("rcp version").splitlines()[0])
b.cmd("ifconfig up")
print("B measures, A quiet:      ", energy(b), flush=True)
a.cmd("dataset init new")
a.cmd(f"dataset channel {CH}")
a.cmd("dataset commit active")
a.cmd("txpower 10")
a.cmd("ifconfig up")
a.cmd("thread start")
time.sleep(8)
stop = False


def flood():
    while not stop:
        a.cmd("ping ff02::1 100 100 0.01", 3)


threading.Thread(target=flood, daemon=True).start()
time.sleep(1)
for _ in range(3):
    print("B measures, A transmitting:", energy(b), flush=True)
stop = True
time.sleep(2)
print("A tx counters:", " ".join(a.cmd("counters mac").split())[:120], flush=True)
a.stop()
b.stop()
