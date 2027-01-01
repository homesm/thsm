"""HomeSM with thsm as its Thread module, end to end through HomeSM's API, in the simulator
container (tools/homesm-e2e.sh): HomeSM's core starts thsm's module role; the Thread network is
added through the module's conversation on OpenThread's simulated RCP; a stock OpenThread node
joins it with a joiner code through the joiner conversation; the Matter module's side reads the
credentials socket; the network is stopped, started and restarted, and its map is read.
"""

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request

LISTEN = os.environ.get("LISTEN", "127.0.0.1:18090")
BASE = "http://127.0.0.1:" + LISTEN.rsplit(":", 1)[1] + "/api/v1"
DATA = "/work/homesm"
# The network's radio (default: OpenThread's simulated RCP) and channel; the joiner's radio.
RADIO = os.environ.get("RADIO") or "spawn:///ot/ot-rcp?args=1"
CHANNEL = int(os.environ.get("CHANNEL", "15"))
JOINER_RCP = os.environ.get("JOINER_RCP", "")
JOINER_BAUD = os.environ.get("JOINER_BAUD", "460800")
# Seconds HomeSM keeps running after the checks, for a person to look at it.
HOLD = int(os.environ.get("HOLD", "0"))
HOMESM = os.environ.get("HOMESM_BIN", "/homesm/homesm")
THSM = os.environ.get("THSM_BIN", "/t/x86_64-unknown-linux-musl/debug/thsm")
results = []
cookie = ""


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def check(name, ok, detail=""):
    results.append((name, ok))
    log(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""))
    return ok


def call(method, path, body=None):
    global cookie
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("X-Requested-With", "homesm")
    if cookie:
        req.add_header("Cookie", cookie)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            set_cookie = r.headers.get("Set-Cookie")
            if set_cookie:
                cookie = set_cookie.split(";")[0]
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw
    except Exception as e:  # noqa: BLE001 - a test driver reports every failure
        return 0, str(e)


def until(what, fn, seconds):
    end = time.time() + seconds
    last = None
    while time.time() < end:
        last = fn()
        if last:
            return last
        time.sleep(0.5)
    log(f"timed out waiting for {what} (last: {str(last)[:300]})")
    return None


def step_of(answer):
    return answer.get("step", answer) if isinstance(answer, dict) else {}


def answer(flow, inp):
    st, a = call("POST", f"/setup/{flow}/step", {"input": inp})
    return st, step_of(a)


def settle(flow, step, seconds):
    """Asks for the step a progress step moved on to (HomeSM keeps it for an empty input)."""
    end = time.time() + seconds
    while step.get("kind") == "progress" and time.time() < end:
        time.sleep(1)
        st, nxt = answer(flow, {})
        if st == 200 and nxt.get("kind"):
            step = nxt
    return step


class Unix(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)


def unix_get(path, url, accept="application/json"):
    c = Unix(path)
    c.request("GET", url, headers={"Accept": accept})
    r = c.getresponse()
    return r.status, r.read().decode()


class Node:
    """The joiner: a simulated OpenThread FTD, or with JOINER_RCP (host:port) OpenThread's posix
    CLI on a real RCP reached over TCP, through a socat pty."""

    def __init__(self, nid):
        self.bridge = None
        if JOINER_RCP:
            host, port = JOINER_RCP.rsplit(":", 1)
            self.bridge = subprocess.Popen(["socat", "pty,link=/tmp/ttyJ,raw,echo=0", f"tcp:{host}:{port}"])
            time.sleep(1)
            argv = ["ot-cli", "-I", "wpanJ", f"spinel+hdlc+uart:///tmp/ttyJ?uart-baudrate={JOINER_BAUD}"]
        else:
            argv = ["/ot/ot-cli-ftd", str(nid)]
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, cwd="/work")
        self.all = ""
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in iter(self.p.stdout.readline, b""):
            self.all += line.decode(errors="replace")

    def cmd(self, c):
        self.p.stdin.write((c + "\n").encode())
        self.p.stdin.flush()
        time.sleep(0.5)

    def stop(self):
        # A real radio is left without the network.
        self.cmd("factoryreset")
        time.sleep(1)
        self.p.kill()
        if self.bridge:
            self.bridge.kill()


def thread_net(nid):
    return next((n for n in (call("GET", "/modules/thread")[1] or {}).get("networks", []) if n.get("id") == nid), {})


def op_end(op, seconds=100):
    """The operation once it ended."""
    oid = op.get("id") if isinstance(op, dict) else None
    if not oid:
        return {}
    return until(f"operation {oid}", lambda: (lambda o: o if isinstance(o, dict) and o.get("state") in ("done", "failed", "cancelled") else None)(call("GET", f"/operations/{oid}")[1]), seconds) or {}


def rcp_running():
    """Whether the network's simulated RCP (OpenThread's ot-rcp, node 1) runs."""
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                args = f.read().split(b"\0")
        except OSError:
            continue
        if args[0].endswith(b"ot-rcp") and args[1:2] == [b"1"]:
            return True
    return False


def network_map(nid, what, links=1, says=""):
    """The network's map through HomeSM's API, with at least `links` links and the module's
    evidence saying `says`. Its Thread devices are no devices of HomeSM's (a Matter device is
    the Matter module's), so HomeSM counts the links to them as hidden."""
    st, op = call("POST", f"/modules/thread/networks/{nid}/map")
    check(f"reading {what} is accepted", st == 202, f"{st} {str(op)[:200]}")
    end = op_end(op, 60)
    check(f"{what} is read", end.get("state") == "done" and says in (end.get("evidence") or ""), str(end)[:300])
    log(f"   {end.get('evidence')}")
    st, m = call("GET", f"/modules/thread/networks/{nid}/map")
    m = m if isinstance(m, dict) else {}
    log(f"   map: {str(m)[:300]}")
    check(f"HomeSM keeps {what}", st == 200 and bool(m.get("read_at")), f"{st} {str(m)[:300]}")
    got = len(m.get("links") or []) + (m.get("hidden") or 0)
    check(f"{what} holds the joined device's links", got >= links and not m.get("truncated"), str(m)[:300])


def node_state(node):
    """The OpenThread node's role."""
    mark = len(node.all)
    node.cmd("state")
    return next((r for r in ("router", "leader", "child", "detached") if r in node.all[mark:]), "")


def control(nid):
    """Stopping, starting and restarting the network through HomeSM's API."""
    simulated = RADIO.startswith("spawn:")
    check("the network can be stopped and started", thread_net(nid).get("control") is True, str(thread_net(nid))[:300])
    st, op = call("POST", f"/modules/thread/networks/{nid}/stop")
    check("stopping it is accepted", st == 202, f"{st} {str(op)[:200]}")
    end = op_end(op)
    check("the stop ends done", end.get("state") == "done", str(end)[:300])
    net = until("the network stopped", lambda: (lambda n: n if n.get("state") == "stopped" else None)(thread_net(nid)), 10) or {}
    check("Networks shows it stopped, its radio too", (net.get("radios") or [{}])[0].get("state") == "stopped", str(net)[:300])
    if simulated:
        check("its radio is free", not rcp_running())
    st, r = call("POST", "/modules/thread/setup", {"flow": "joiner", "network": nid})
    check("a joiner is refused on it", st != 200, f"{st} {str(r)[:200]}")
    st, r = call("POST", f"/modules/thread/networks/{nid}/map")
    check("its map is not read while it is stopped", st == 409, f"{st} {str(r)[:200]}")

    # The module starts again: the network stays stopped.
    before = (call("GET", "/modules/thread")[1] or {}).get("started")
    st, r = call("POST", "/modules/thread/restart")
    check("the module restarts", st in (200, 202), f"{st} {str(r)[:200]}")
    again = until("the module back", lambda: (lambda m: m if m.get("state") == "running" and m.get("started") != before and m.get("networks") else None)(call("GET", "/modules/thread")[1] or {}), 60)
    check("the module runs again", bool(again), str(call("GET", "/modules/thread")[1])[:300])
    time.sleep(3)
    check("the network is still stopped", thread_net(nid).get("state") == "stopped", str(thread_net(nid))[:300])
    if simulated:
        check("its radio is still free", not rcp_running())
    st, op = call("POST", f"/modules/thread/networks/{nid}/stop")
    end = op_end(op, 10)
    check("stopping it again is done at once", st == 202 and end.get("state") == "done", f"{st} {str(end)[:300]}")

    # Started, and restarted.
    st, op = call("POST", f"/modules/thread/networks/{nid}/start")
    end = op_end(op)
    check("the start ends done", st == 202 and end.get("state") == "done", f"{st} {str(end)[:300]}")
    check("Networks shows it running", thread_net(nid).get("state") == "running", str(thread_net(nid))[:300])
    if simulated:
        check("its radio runs again", rcp_running())
    st, op = call("POST", f"/modules/thread/networks/{nid}/restart")
    end = op_end(op)
    check("the restart ends done", st == 202 and end.get("state") == "done", f"{st} {str(end)[:300]}")
    back = until("the device back", lambda: (lambda n: n if n.get("state") == "running" and (n.get("devices") or 0) >= 1 else None)(thread_net(nid)), 180)
    check("the joined device is back on it", bool(back), str(thread_net(nid))[:300])


def main():
    os.makedirs(DATA, exist_ok=True)
    core = subprocess.Popen([HOMESM, "core", "--data", DATA, "--listen", LISTEN, "--thsm", THSM],
                            stdout=open("/work/homesm.log", "w"), stderr=subprocess.STDOUT,
                            env={**os.environ, "HOMESM_LOG": os.environ.get("HOMESM_LOG", "info")})
    ok = until("the core", lambda: call("GET", "/health")[0] == 200, 60)
    if not check("HomeSM's core answers", bool(ok)):
        return
    st, r = call("POST", "/system/setup", {"home_name": "Thread test home",
                                            "person": {"name": "Olivia", "user": "owner", "password": "a long enough password"},
                                            "time_zone": "Europe/London"})
    check("the home is set up", st == 200, str(r)[:200])
    st, mods = call("GET", "/modules")
    thread = next((m for m in mods if m.get("id") == "thread"), None) if isinstance(mods, list) else None
    if not check("HomeSM lists the Thread module", bool(thread), str([m.get("id") for m in mods or []])):
        return
    check("it connects Thread", thread.get("connects") == ["thread"], str(thread.get("connects")))
    if not thread.get("enabled"):
        st, r = call("PATCH", "/modules/thread", {"enabled": True})
        check("the Thread module is turned on", st == 200, str(r)[:200])
    mod = until("the module runs", lambda: (lambda m: m if m.get("state") in ("running", "degraded") else None)(call("GET", "/modules/thread")[1] or {}), 60)
    if not check("the Thread module runs", bool(mod), str(call("GET", "/modules/thread")[1])[:300]):
        return
    flows = [f["id"] for f in mod.get("setup_flows", [])]
    check("it offers adding a network", "network" in flows, str(flows))

    # Add a network through the module's conversation.
    st, r = call("POST", "/modules/thread/setup", {"flow": "network"})
    flow = r.get("flow_id") if isinstance(r, dict) else None
    step = step_of(r)
    check("the network conversation asks for the radio", st == 200 and step.get("kind") == "form", str(r)[:300])
    st, step = answer(flow, {"name": "Home Thread", "radio": RADIO})
    log(f"   step: {step.get('kind')} {step.get('title')!r}")
    step = settle(flow, step, 60)
    check("the radio answers and the conversation asks how", step.get("kind") == "choice", str(step)[:300])
    st, step = answer(flow, {"choice": "form"})
    check("it asks for the new network's name and channel", step.get("kind") == "form", str(step)[:300])
    st, step = answer(flow, {"network_name": "homesm-sim" if not JOINER_RCP else "homesm-air", "channel": CHANNEL})
    step = settle(flow, step, 60)
    check("the Thread network runs", step.get("kind") == "done", str(step)[:300])

    net = until("the network in health", lambda: next((n for n in (call("GET", "/modules/thread")[1] or {}).get("networks", []) if n.get("type") == "thread" and n.get("state") == "running"), None), 30)
    check("Networks shows a running Thread network", bool(net), str((call("GET", "/modules/thread")[1] or {}).get("networks"))[:400])
    if not net:
        return
    log(f"   network {net['id']} {net.get('title')!r}: channel {net.get('channel')}, radios {net.get('radios')}, setup {net.get('setup')}")
    check(f"on channel {CHANNEL}", net.get("channel") == CHANNEL, str(net.get("channel")))

    # The Matter module's side: the credentials socket.
    sock = f"{DATA}/run/modules/thread-credentials.sock"
    if not os.path.exists(sock):
        found = subprocess.run(["sh", "-c", f"find {DATA} -name thread-credentials.sock"], capture_output=True, text=True).stdout.split()
        sock = found[0] if found else sock
    st, body = unix_get(sock, "/networks")
    check("the credentials socket lists the network", st == 200 and net["id"] in body, f"{st} {body[:200]}")
    st, tlvs = unix_get(sock, f"/networks/{net['id']}/node/dataset/active", "text/plain")
    check("it gives the active dataset as hex", st == 200 and len(tlvs.strip()) > 40, f"{st} {len(tlvs)} chars")
    mode = oct(os.stat(sock).st_mode & 0o777)
    check("the socket is the user's only", mode == "0o600", mode)
    c = Unix(sock)
    c.request("PUT", f"/networks/{net['id']}/node/state", body='"disable"', headers={"Content-Type": "application/json"})
    r = c.getresponse()
    check("nothing changes through it", r.status in (403, 405), str(r.status))

    # A device joins with its joiner code.
    st, r = call("POST", "/modules/thread/setup", {"flow": "joiner", "network": net["id"]})
    flow = r.get("flow_id") if isinstance(r, dict) else None
    step = step_of(r)
    check("the joiner conversation asks for the code", step.get("kind") == "form", str(r)[:300])
    st, step = answer(flow, {"code": "J01NME"})
    check("it opens the network", step.get("kind") == "progress", str(step)[:300])
    # The person starts joining when told to.
    told = until("start joining", lambda: (lambda s: s if s.get("title") == "Waiting for the device" else None)(answer(flow, {})[1]), 30)
    check("it asks to start joining on the device", bool(told), str(told)[:200])
    step = told or step
    node = Node(2)
    node.cmd("ifconfig up")
    node.cmd("joiner start J01NME")
    joined = until("Join success", lambda: "Join success" in node.all or ("Join failed" in node.all and "failed"), 90)
    check("the OpenThread joiner joins", joined is True, node.all[-200:])
    node.cmd("thread start")
    step = settle(flow, step, 60)
    check("the conversation says the device joined", step.get("kind") == "done" and "joined" in step.get("title", ""), str(step)[:300])
    net2 = until("devices counted", lambda: next((n for n in (call("GET", "/modules/thread")[1] or {}).get("networks", []) if n.get("id") == net["id"] and (n.get("devices") or 0) >= 1), None), 30)
    check("Networks counts the device", bool(net2), str(net2))

    # Who hears whom: read on request.
    check("the network's map can be read", thread_net(net["id"]).get("map") is True, str(thread_net(net["id"]))[:300])
    st, r = call("GET", f"/modules/thread/networks/{net['id']}/map")
    check("no map is kept before one is read", st == 404, f"{st} {str(r)[:200]}")
    network_map(net["id"], "the map")

    # The settings conversation shows the credentials.
    st, r = call("POST", "/modules/thread/setup", {"flow": "network_settings", "network": net["id"]})
    flow = r.get("flow_id") if isinstance(r, dict) else None
    step = step_of(r)
    ids = [c.get("id") for c in step.get("choices") or []]
    check("the settings offer credentials, channel, radio, removal", {"credentials", "channel", "change", "remove"} <= set(ids), str(ids))
    st, step = answer(flow, {"choice": "credentials"})
    check("the credentials step holds the dataset", step.get("kind") == "done" and tlvs.strip().lower() in (step.get("text") or "").lower(), f"{step.get('kind')} {step.get('title')!r}")

    control(net["id"])

    # The joined device as a router: the map waits for its answer and holds a link each way.
    node.cmd("state router")
    became = until("the device a router", lambda: node_state(node) == "router", 60)
    check("the joined device becomes a router", bool(became), node.all[-200:])
    time.sleep(10)  # its link with the border router
    network_map(net["id"], "the map with two routers", 2, "1 of 1 other router of")

    if HOLD:
        log(f"HomeSM keeps running for {HOLD} s on {LISTEN} (owner / a long enough password)")
        time.sleep(HOLD)
    node.stop()
    core.terminate()
    try:
        core.wait(timeout=15)
    except subprocess.TimeoutExpired:
        core.kill()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        check("the test ran to its end", False, repr(e))
    finally:
        failed = [n for n, ok in results if not ok]
        log(f"{len(results) - len(failed)} passed, {len(failed)} failed")
        sys.exit(1 if failed or not results else 0)
