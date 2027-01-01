"""thsm against a stock OpenThread node over the air (tools/air-interop.sh).

thsm runs somewhere with its own radio (THSM_API, e.g. a hub). A second RCP is reached over TCP
(RCP_TCP, e.g. the same hub's other radio served by ser2net); OpenThread's posix CLI drives it
here through a socat pty. The node joins thsm's network with a joiner code, attaches, becomes a
router, pings both ways, registers a service with thsm's SRP server, and answers diagnostics.
"""

import ipaddress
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
BAUD = os.environ.get("RCP_BAUD", "460800")
PSKD = os.environ.get("PSKD", "J01NTHSM42")
# Names of this run: a name that another run registered with another key stays taken, on its
# network for the key lease and on every network sharing the home network's mDNS.
RUN = os.urandom(3).hex()
SRP_HOST = f"airnode-{RUN}"
results = []
# Set once thsm takes the joiner: the run closes it however it ends, or it stays open for its
# timeout and a later run's joiner can join this network instead of the one it tests.
joiner_open = False


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def check(name, ok, detail=""):
    results.append((name, ok))
    log(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""))


def http(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:  # noqa: BLE001 - a test driver reports every failure
        return 0, str(e)


def wait(what, fn, timeout):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        last = fn()
        if last:
            return last
        time.sleep(1)
    log(f"timed out waiting for {what} (last: {last!r})")
    return None


def snapshot():
    st, v = http("GET", "/api/v1/networks")
    if st == 200 and isinstance(v, list):
        return next((n for n in v if n.get("id") == NET), {})
    return {}


class Cli:
    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.buf = ""
        self.all = ""
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in iter(self.p.stdout.readline, b""):
            s = line.decode(errors="replace")
            with self.lock:
                self.buf += s
                self.all += s
            with open("/work/ot-cli.log", "a") as f:
                f.write(s)

    def cmd(self, c, timeout=10):
        with self.lock:
            self.buf = ""
        self.p.stdin.write((c + "\n").encode())
        self.p.stdin.flush()
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                b = self.buf
            if "Done" in b or "Error" in b:
                return b
            time.sleep(0.05)
        return self.buf

    def lines(self, c):
        out = self.cmd(c)
        ls = []
        for l in out.replace("\r", "").split("\n"):
            l = l.strip()
            # The posix CLI prints its answer on the prompt's line.
            while l.startswith(">"):
                l = l[1:].strip()
            if l and l != "Done":
                ls.append(l)
        return ls

    def state(self):
        ls = self.lines("state")
        return ls[-1] if ls else ""


def main():
    global joiner_open
    os.makedirs("/work", exist_ok=True)
    s = snapshot()
    check("thsm's network is up", s.get("role") in ("leader", "router"), f"role={s.get('role')} channel={s.get('channel')}")
    if not s:
        return
    host, port = RCP.rsplit(":", 1)
    bridge = subprocess.Popen(["socat", "pty,link=/work/ttyRCP,raw,echo=0", f"tcp:{host}:{port}"])
    time.sleep(1)
    url = f"spinel+hdlc+uart:///work/ttyRCP?uart-baudrate={BAUD}"
    cli = Cli(["ot-cli", url])
    ver = wait("ot-cli", lambda: (lambda l: l[-1] if l else None)(cli.lines("rcp version")), 20)
    check("OpenThread posix drives the second RCP", bool(ver), str(ver))
    if not ver:
        return

    if os.environ.get("ATTACH") == "dataset":
        # The radio link alone: the node gets the dataset, no joining.
        req = urllib.request.Request(f"{API}/networks/{NET}/node/dataset/active", headers={"Accept": "text/plain"})
        with urllib.request.urlopen(req, timeout=10) as r:
            tlvs = r.read().decode().strip()
        cli.cmd(f"dataset set active {tlvs}")
        cli.cmd("ifconfig up")
    else:
        st, j = http("POST", f"/api/v1/networks/{NET}/joiners", {"pskd": PSKD, "timeout_s": 180})
        joiner_open = st == 200
        check("thsm takes a joiner (any device)", st == 200, f"{st} {j}")
        cli.cmd("ifconfig up")
        cli.cmd(f"joiner start {PSKD}")
        joined = wait("Join result", lambda: ("ok" if "Join success" in cli.all else ("failed" if "Join failed" in cli.all else None)), 90)
        check("the OpenThread joiner joins thsm over the air", joined == "ok", cli.all[-300:].replace("\n", " | "))
        if joined != "ok":
            return
    cli.cmd("thread start")
    a = wait("attached", lambda: cli.state() in ("child", "router"), 60)
    xpan = next(iter(cli.lines("extpanid")), "")
    check("it attaches to this network", bool(a) and xpan == s.get("ext_pan_id"),
          f"{cli.state()}, extended PAN ID {xpan} (thsm's {s.get('ext_pan_id')})")
    r = wait("router", lambda: cli.state() == "router", 180)
    check("it becomes a router", bool(r), cli.state())

    s = snapshot()
    mlp = s.get("mesh_local_prefix") or ""
    aloc = str(ipaddress.ip_network(mlp, strict=False).network_address + 0xfffe00fc00) if mlp else ""
    out = cli.cmd(f"ping {aloc} 32 3 1", timeout=10)
    time.sleep(4)
    with cli.lock:
        out += cli.buf
    check("it pings thsm (leader ALOC)", "bytes from" in out, out.strip().replace("\n", " | ")[-160:])
    ml_eid = next(iter(cli.lines("ipaddr mleid")), "")
    http("POST", f"/api/v1/networks/{NET}/ping", {"address": ml_eid, "size": 32})
    time.sleep(4)
    st, det = http("GET", f"/api/v1/networks/{NET}/details")
    pings = det.get("pings", []) if isinstance(det, dict) else []
    check("thsm pings it (ML-EID)", any(p.get("from") == ml_eid for p in pings), f"{ml_eid} {pings[-2:]}")

    omr = [a for a in cli.lines("ipaddr") if not a.startswith("fe80") and not a.startswith(mlp.split("::")[0])]
    check("it has an address from thsm's OMR prefix", bool(omr), str(omr))

    cli.cmd(f"srp client host name {SRP_HOST}")
    cli.cmd("srp client host address auto")
    cli.cmd(f"srp client service add airsvc-{RUN} _thsmair._udp 5683")
    cli.cmd("srp client autostart enable")
    reg = wait("SRP", lambda: "Registered" in cli.cmd("srp client host"), 40)
    check("it registers a service with thsm's SRP server", bool(reg), cli.cmd("srp client host").strip()[:120])
    st, svc = http("GET", f"/api/v1/networks/{NET}/services")
    check("thsm lists the SRP host", st == 200 and SRP_HOST in json.dumps(svc), SRP_HOST)

    http("POST", f"/api/v1/networks/{NET}/topology")
    time.sleep(6)
    st, det = http("GET", f"/api/v1/networks/{NET}/details")
    diags = det.get("diagnostics", []) if isinstance(det, dict) else []
    # thsm keeps the last answer of every node, so only this run's node (its extended address
    # is new after every factory reset) shows that the query and its answer went over the air.
    ext = next(iter(cli.lines("extaddr")), "")
    check("it answers the network diagnostics query", any(d.get("extAddress") == ext for d in diags),
          f"{ext} among {len(diags)} kept answers")
    print("OMR=" + (omr[0] if omr else ""), flush=True)

    if os.environ.get("KEEP_NODE"):
        log("keeping the node running for KEEP_NODE seconds")
        time.sleep(int(os.environ["KEEP_NODE"]))
    # Removes the name and its key, so nothing of this run stays registered.
    cli.cmd("srp client host remove 1 1")
    time.sleep(2)
    cli.cmd("thread stop")
    cli.cmd("ifconfig down")
    cli.cmd("factoryreset")
    cli.p.kill()
    bridge.kill()


if __name__ == "__main__":
    try:
        main()
    finally:
        if joiner_open:
            http("DELETE", f"/api/v1/networks/{NET}/joiners/any")
        failed = [n for n, ok in results if not ok]
        log(f"{len(results) - len(failed)} passed, {len(failed)} failed")
        sys.exit(1 if failed or not results else 0)
