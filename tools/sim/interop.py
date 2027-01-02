"""thsm against stock OpenThread nodes, all simulated in one container (tools/sim-interop.sh).

thsm drives OpenThread's simulated RCP (node 1) and forms a network; OpenThread CLI nodes then
attach with the dataset (node 2, a router-eligible FTD), join with a joiner code (node 3), and
attach as a sleepy end device (node 4, an MTD). Checks: attach, router upgrade, ping both ways,
SRP registration on thsm's server, joining through thsm's commissioner and joiner router,
network diagnostics, and a thsm restart that keeps the network (router restore).
"""

import ipaddress
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request

API = "http://127.0.0.1:8091"
WORK = "/work"
THSM = os.environ.get("THSM_BIN", "/t/debug/thsm")
results = []
# Registered names appear on the container's network by mDNS: each run has its own, or runs side by
# side take each other's and thsm refuses the later one.
RUN = os.urandom(3).hex()


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def check(name, ok, detail=""):
    results.append((name, ok))
    log(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""))
    return ok


def http(method, path, body=None, accept="application/json"):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Accept", accept)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            if accept == "application/json" and raw:
                return r.status, json.loads(raw)
            return r.status, raw.decode()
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


class Node:
    """An OpenThread CLI node, driven over its standard input and output."""

    def __init__(self, binary, nid):
        self.nid = nid
        self.p = subprocess.Popen([binary, str(nid)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, cwd=WORK)
        self.buf = ""
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in iter(self.p.stdout.readline, b""):
            s = line.decode(errors="replace")
            with self.lock:
                self.buf += s
            with open(f"{WORK}/node{self.nid}.log", "a") as f:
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
        return [l.strip() for l in out.replace("\r", "").split("\n") if l.strip() and l.strip() not in ("Done", ">") and not l.strip().startswith(">")]

    def state(self):
        ls = self.lines("state")
        return ls[-1] if ls else ""

    def stop(self):
        try:
            self.p.stdin.write(b"factoryreset\n")
            self.p.stdin.flush()
            time.sleep(0.3)
        except Exception:  # noqa: BLE001
            pass
        self.p.kill()


def ping(node, args, settle):
    """What `ping` printed, and how many times it was asked: a node that attached or became a router
    this moment has no link or address registration yet, so it is asked up to three times."""
    for tries in range(1, 4):
        out = node.cmd(f"ping {args}", timeout=10)
        time.sleep(settle)
        with node.lock:
            out += node.buf
        if "bytes from" in out:
            break
    return out, tries


def start_thsm():
    out = open(f"{WORK}/thsm.log", "a")
    p = subprocess.Popen([THSM, "run", "--config", f"{WORK}/thsm.toml"], stdout=out, stderr=out,
                         env={**os.environ, "THSM_LOG": os.environ.get("THSM_LOG", "info")})
    ok = wait("thsm API", lambda: http("GET", "/api/v1/info")[0] == 200, 20)
    return p, bool(ok)


def snapshot():
    st, v = http("GET", "/api/v1/networks")
    if st == 200 and isinstance(v, list) and v:
        return v[0]
    return {}


def main():
    os.makedirs(WORK, exist_ok=True)
    with open(f"{WORK}/thsm.toml", "w") as f:
        f.write(f"""data_dir = "{WORK}/data"
[server]
listen = "127.0.0.1:8091"
otbr_listen = "127.0.0.1:8081"
ui = false
[infrastructure]
interface = "eth0"
[[networks]]
id = "home"
name = "Simulated home"
radio = "spawn:///ot/ot-rcp?args=1"
interface = "wpan0"
""")
    thsm, ok = start_thsm()
    check("thsm starts and serves its API", ok)
    if not ok:
        return
    s = wait("radio ready", lambda: snapshot().get("radio", {}).get("state") in ("ready", "running") and snapshot(), 20)
    check("thsm talks to the simulated RCP", bool(s), json.dumps(snapshot().get("radio")))

    st, form = http("POST", "/api/v1/networks/home/form", {"name": "thsm-sim", "channel": 15})
    check("form a network", st == 200, f"{st} {str(form)[:200]}")
    leader = wait("leader", lambda: snapshot().get("role") == "leader", 20)
    check("thsm becomes leader", bool(leader), snapshot().get("role"))
    st, tlvs = http("GET", "/node/dataset/active", accept="text/plain")
    check("OTBR REST: active dataset as hex TLVs", st == 200 and len(tlvs) > 40, f"{st} {len(str(tlvs))} chars")
    st, node = http("GET", "/node")
    check("OTBR REST: /node", st == 200 and isinstance(node, dict) and node.get("state") == "leader", str(node)[:200])

    # Node 2: a router-eligible FTD with the dataset.
    n2 = Node("/ot/ot-cli-ftd", 2)
    n2.cmd(f"dataset set active {tlvs.strip()}")
    n2.cmd("ifconfig up")
    n2.cmd("thread start")
    st2 = wait("node 2 attached", lambda: n2.state() in ("child", "router"), 30)
    check("OpenThread FTD attaches to thsm", bool(st2), n2.state())
    st2r = wait("node 2 router", lambda: n2.state() == "router", 150)
    check("OpenThread FTD upgrades to router", bool(st2r), n2.state())
    router_since = time.time()
    s = snapshot()
    check("thsm counts the router", s.get("routers", 0) >= 2, f"routers={s.get('routers')}")

    leader_aloc = None
    for l in n2.lines("ipaddr"):
        if l.endswith(":ff:fe00:fc00"):
            leader_aloc = l
    mlp = s.get("mesh_local_prefix", "")
    if not leader_aloc and mlp:
        net = ipaddress.ip_network(mlp, strict=False)
        leader_aloc = str(net.network_address + 0xfffe00fc00)
    out, tries = ping(n2, f"{leader_aloc} 32 3 0.5", 3)
    if not check("node 2 pings thsm (leader ALOC)", "bytes from" in out, f"{leader_aloc}, try {tries}"):
        log("node 2 router table: " + n2.cmd("router table").replace(chr(10), " | ")[:1500])
        log("node 2 neighbor table: " + n2.cmd("neighbor table").replace(chr(10), " | ")[:800])
        log("node 2 rloc16/leader: " + n2.cmd("rloc16").replace(chr(10), " ") + n2.cmd("leaderdata").replace(chr(10), " | "))
        log("node 2 mac counters: " + n2.cmd("counters mac").replace(chr(10), " | ")[:900])
        d = http("GET", "/api/v1/networks/home/details")[1]
        if isinstance(d, dict):
            log("thsm routers: " + json.dumps(d.get("routers"))[:1500])
            log("thsm mac counters: " + json.dumps(d.get("counters", {}).get("mac")))
    ml_eid = next((l for l in n2.lines("ipaddr mleid")), "")
    st, pr = http("POST", "/api/v1/networks/home/ping", {"address": ml_eid, "size": 32})
    time.sleep(3)
    st, det = http("GET", "/api/v1/networks/home/details")
    pings = det.get("pings", []) if isinstance(det, dict) else []
    check("thsm pings node 2 (ML-EID)", any(p.get("from") == ml_eid for p in pings), f"{ml_eid} {pings[:2]}")

    # The network-wide diagnostic query: node 2 answers it, not only thsm itself.
    n2_rloc = int((n2.lines("rloc16") or ["ffff"])[-1], 16)
    http("POST", "/api/v1/networks/home/topology")
    ans = wait("node 2's diagnostic answer", lambda: any(
        d.get("rloc16") == n2_rloc for d in (http("GET", "/api/v1/networks/home/details")[1] or {}).get("diagnostics", [])), 10)
    check("node 2 answers the network diagnostic query", bool(ans), f"rloc16 {n2_rloc:04x}")
    if os.environ.get("QUICK"):
        log("details: " + json.dumps(det)[:3000])
        log("node 2 counters: " + n2.cmd("counters mac").replace(chr(10), " | ")[:1500])
        log("node 2 neighbors: " + n2.cmd("neighbor table").replace(chr(10), " | ")[:800])
        return

    # SRP registration with thsm's server.
    n2.cmd(f"srp client host name node2-{RUN}")
    n2.cmd("srp client host address auto")
    n2.cmd(f"srp client service add ins2-{RUN} _test._udp 5683")
    n2.cmd("srp client autostart enable")
    reg = wait("SRP registered", lambda: "Registered" in n2.cmd("srp client host"), 30)
    check("node 2 registers with thsm's SRP server", bool(reg), n2.cmd("srp client host").strip()[:120])
    st, svc = http("GET", "/api/v1/networks/home/services")
    check("thsm lists the SRP host", st == 200 and "node2" in json.dumps(svc), json.dumps(svc)[:200])

    # Node 3: joins with a joiner code through thsm's commissioner.
    st, j = http("POST", "/api/v1/networks/home/joiners", {"pskd": "J01NME", "timeout_s": 120})
    check("add a joiner (any device)", st == 200, f"{st} {str(j)[:200]}")
    wait("commissioner active", lambda: snapshot().get("commissioner") == "active", 15)
    n3 = Node("/ot/ot-cli-ftd", 3)
    n3.cmd("ifconfig up")
    n3.cmd("joiner start J01NME")
    joined = wait("joiner", lambda: "Join success" in open(f"{WORK}/node3.log").read() or ("Join failed" in open(f"{WORK}/node3.log").read() and "failed"), 60)
    check("OpenThread joiner joins through thsm", joined is True or joined == "Join success" or (joined and joined != "failed"), open(f"{WORK}/node3.log").read()[-300:])
    n3.cmd("thread start")
    st3 = wait("node 3 attached", lambda: n3.state() in ("child", "router"), 30)
    check("the joined node attaches", bool(st3), n3.state())

    # Node 4: a sleepy end device.
    n4 = Node("/ot/ot-cli-mtd", 4)
    n4.cmd(f"dataset set active {tlvs.strip()}")
    n4.cmd("mode -")
    n4.cmd("pollperiod 2000")
    n4.cmd("ifconfig up")
    n4.cmd("thread start")
    st4 = wait("node 4 attached", lambda: n4.state() == "child", 30)
    check("OpenThread SED attaches", bool(st4), n4.state())
    out, tries = ping(n4, f"{leader_aloc} 16 2 1", 6)
    check("the SED pings thsm", "bytes from" in out, f"try {tries}: " + out[-200:].replace("\n", " | "))

    st, topo = http("POST", "/api/v1/networks/home/topology")
    time.sleep(5)
    st, det = http("GET", "/api/v1/networks/home/details")
    diags = det.get("diagnostics", []) if isinstance(det, dict) else []
    check("network diagnostics answered", len(diags) >= 1, f"{len(diags)} answers")
    s = snapshot()
    # The sleepy device chose any router as its parent: the parent counts it.
    others = sum("| 0x" in l for n in (n2, n3) for l in n.lines("child table"))
    check("the SED is its parent's child", s.get("children", 0) + others >= 1, f"thsm's children={s.get('children')}, nodes 2's and 3's={others}")

    # A router leaves a leader that seems gone (its router ID sequence stands still) after 120 s.
    part = s.get("partition_id")
    time.sleep(max(0, router_since + 135 - time.time()))
    n2_part = n2.cmd("leaderdata")
    check("node 2 stays in the partition", n2.state() == "router" and str(part) in n2_part, f"{n2.state()} {part} {n2_part[:60]!r}")

    # Restart thsm: the network keeps going with the same partition.
    thsm.terminate()
    try:
        thsm.wait(timeout=10)
    except subprocess.TimeoutExpired:
        thsm.kill()
    check("thsm stops on SIGTERM", thsm.returncode is not None, f"code {thsm.returncode}")
    time.sleep(2)
    thsm, ok = start_thsm()
    back = wait("leader again", lambda: snapshot().get("role") in ("leader", "router"), 40)
    s = snapshot()
    check("after a restart thsm is back in the network", bool(back), f"role={s.get('role')} partition {part} -> {s.get('partition_id')}")
    time.sleep(5)
    check("node 2 is still a router", n2.state() == "router", n2.state())
    out = n2.cmd(f"ping {leader_aloc} 32 2 0.5", timeout=10)
    time.sleep(3)
    with n2.lock:
        out += n2.buf
    check("node 2 pings thsm after the restart", "bytes from" in out)
    again = wait("SRP registered again", lambda: "node2" in json.dumps(http("GET", "/api/v1/networks/home/services")[1]), 60)
    check("node 2 registers again after the restart", bool(again))

    for n in (n2, n3, n4):
        n.stop()
    thsm.terminate()
    try:
        thsm.wait(timeout=10)
    except subprocess.TimeoutExpired:
        thsm.kill()


if __name__ == "__main__":
    try:
        main()
    finally:
        failed = [n for n, ok in results if not ok]
        log(f"{len(results) - len(failed)} passed, {len(failed)} failed")
        sys.exit(1 if failed or not results else 0)
