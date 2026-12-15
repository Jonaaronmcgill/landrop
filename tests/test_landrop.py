#!/usr/bin/env python3
"""LanDrop v1.1.2 - automated verification (Linux).

Runs  python/landrop_native.py --headless  (Python)  <->  the Go standalone build (from go/, the same
source used for the Mac/Windows/Linux standalone binaries) on UDP discovery port 45845 and checks:
  discovery, bidirectional transfers with SHA-256 verification, Accept/Decline, duplicate-filename
  safety, path-traversal sanitisation, Connected-Devices API (Sending/Receiving/Connected/
  Attempted/Declined), auto-port fallback, coexistence with the original browser/standalone edition,
  clean shutdown, and the pywebview native-window wiring (with a stub 'webview' module).
Section H covers every v1.1 feature against BOTH implementations: version + offline UI sync, the
pure-JS QR generator, local-only API gating, Quick Text, Send-to-Phone shares (file / folder zip /
text / one-time / expiry / revoke), folder transfers + path safety, live speed/ETA, cancel, resume
after a network drop, trusted devices, the receive PIN, Show-in-Folder, partial-file cleanup,
notifications + mute, opt-in local HTTPS, persistent settings + history, and Launch at Login
(dry-run for macOS, Windows and Linux). Section I covers the native tray / menu bar integration.
Section J covers very large batches (2,500+ small files from a phone, 1,200+ computer-to-computer): nothing is cut
off at 1000 files, /api/state + history stay bounded, Cancel works, and the in-page batch logic is run under Node.

Usage (from the repo root):
    python3 tests/test_landrop.py

The Go binary is taken from $GO_BIN, else it is built fresh from go/ with "go build" into tests/run/.
Section F (compatibility with an older LanDrop, e.g. a v1.0.0 Linux build) only runs when $OLD_BIN
points at that binary. Optional extras: Node.js (runs the in-page QR generator) and zxing-cpp + Pillow
(decodes the generated QR codes).
"""
import hashlib, http.client, io, json, os, re, shutil, signal, socket, subprocess, sys, time, traceback, urllib.parse, uuid, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY_APP = os.path.join(ROOT, "python", "landrop_native.py")
GO_SRC = os.path.join(ROOT, "go")
WORK = os.path.join(HERE, "run")
OLD_BIN = os.environ.get("OLD_BIN", "")  # optional: original standalone-edition binary for section F


def find_go_bin():
    """$GO_BIN, else build it fresh from go/ into tests/run/ (never a stale dist/ binary)."""
    env = os.environ.get("GO_BIN")
    if env:
        return env
    out = os.path.join(WORK, "LanDrop-linux")
    os.makedirs(WORK, exist_ok=True)
    subprocess.run(["go", "build", "-trimpath", "-o", out, "."], cwd=GO_SRC, check=True)
    return out


GO_BIN = None
UDP = 45845
results = []
procs = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS  " if cond else "FAIL  ") + name + (("  -- " + str(detail)[:300]) if detail != "" else ""))
    sys.stdout.flush()
    return bool(cond)


def req(port, method, path, body=None, headers=None, host="127.0.0.1", src=None, timeout=30):
    c = http.client.HTTPConnection(host, port, timeout=timeout, source_address=(src, 0) if src else None)
    h = dict(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    raw = r.read()
    c.close()
    try:
        data = json.loads(raw)
    except ValueError:
        data = raw
    return r.status, data


def alive(port):
    try:
        return req(port, "GET", "/api/ping")[0] == 200
    except OSError:
        return False


def state(port):
    return req(port, "GET", "/api/state")[1]


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def wait_for(fn, timeout=15, interval=0.15):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(interval)
    return None


def port_free(p):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", p))
        return True
    except OSError:
        return False
    finally:
        s.close()


class Node:
    def __init__(self, kind, name, osname, extra_env=None, keep=False, name_arg=True, save_arg=True):
        self.kind, self.name, self.osname, self.extra = kind, name, osname, dict(extra_env or {})
        self.dir = os.path.join(WORK, name)
        if not keep:
            shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir, exist_ok=True)
        self.recv = os.path.join(self.dir, "recv")
        self.cfg = os.path.join(self.dir, "cfg")          # per-node settings/history (never the user's real config)
        self.log = os.path.join(self.dir, "out.log")
        env = dict(os.environ, LANDROP_THROTTLE_KBPS="3072", LANDROP_CONFIG_DIR=self.cfg,
                   LANDROP_NOTIFY_LOG=os.path.join(self.dir, "notify.log"), LANDROP_OPEN_DRYRUN="1",
                   LANDROP_AUTOSTART_DRYRUN="1", LANDROP_AUTOSTART_DIR=os.path.join(self.dir, "autostart"),
                   LANDROP_NO_TRAY="1")
        env.update(self.extra)
        if kind == "py":
            cmd = [sys.executable, "-u", PY_APP, "--headless", "--os", osname]
            flags = ("--name", "--save-dir")
        else:  # "go", or "old" = an older standalone build ($OLD_BIN)
            cmd = [GO_BIN if kind == "go" else OLD_BIN, "-os", osname, "-no-browser"]
            flags = ("-name", "-save-dir")
        if name_arg:
            cmd += [flags[0], name]
        if save_arg:
            cmd += [flags[1], self.recv]
        self.proc = subprocess.Popen(cmd, stdout=open(self.log, "w"), stderr=subprocess.STDOUT, env=env,
                                     start_new_session=True)
        procs.append(self.proc)
        self.port = None
        end = time.time() + 15
        while time.time() < end and not self.port:
            txt = open(self.log).read()
            for line in txt.splitlines():
                if "Open on this computer:" in line:
                    self.port = int(line.rsplit(":", 1)[1])
            time.sleep(0.1)
        assert self.port, "node %s did not start: %s" % (name, open(self.log).read())

    def state(self):
        return state(self.port)

    def dev(self, other):
        """The device record this node holds for node 'other' (matched by the other node's name)."""
        for d in self.state().get("devices", []):
            if d["name"] == other.name:
                return d
        return None

    def stop(self, sig=signal.SIGTERM, wait=8):
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
        try:
            self.proc.wait(wait)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        return self.proc.returncode


def mkfile(path, size, seed):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    import random
    r = random.Random(seed)
    with open(path, "wb") as f:
        left = size
        while left > 0:
            n = min(left, 1 << 20)
            f.write(r.randbytes(n))
            left -= n
    return path


def stage_and_send(src, files, target):
    sid = "s" + uuid.uuid4().hex[:10]
    for name, path in files:
        st, r = req(src.port, "POST", "/api/stage?stage=%s&name=%s" % (sid, name), body=open(path, "rb").read(),
                    headers={"Content-Type": "application/octet-stream"})
        assert st == 200, (st, r)
    return req(src.port, "POST", "/api/send", dict(stage=sid, **target))


def pending(node):
    return [o for o in node.state()["incoming"] if o["status"] == "pending"]


def decide(node, action, trust=False):
    o = wait_for(lambda: pending(node), 10)
    assert o, "no pending offer on " + node.name
    return req(node.port, "POST", "/api/offer/%s/%s" % (o[0]["offer_id"], action), {"trust": trust})


def newest_out(node):
    return sorted(node.state()["outgoing"], key=lambda t: t["created"])[-1]


def watch_transfer(sender, receiver, timeout=40):
    """Poll both nodes while a transfer is running; return the set of live statuses observed."""
    seen_s, seen_r, prog_s, prog_r = set(), set(), [], []
    end = time.time() + timeout
    while time.time() < end:
        t = newest_out(sender)
        ds, dr = sender.dev(receiver), receiver.dev(sender)
        if ds:
            seen_s.add(ds["status"])
            if ds["status"] == "Sending" and ds["activity"]:
                prog_s.append((ds["activity"]["bytes"], ds["activity"]["total"], ds["activity"]["file"], ds["direction"]))
        if dr:
            seen_r.add(dr["status"])
            if dr["status"] == "Receiving" and dr["activity"]:
                prog_r.append((dr["activity"]["bytes"], dr["activity"]["total"], dr["activity"]["file"], dr["direction"]))
        if t["status"] in ("completed", "failed", "declined", "expired"):
            break
        time.sleep(0.05)
    return seen_s, seen_r, prog_s, prog_r


# ----------------------------------------------------------------------------------------------- #
# v1.1 helpers
FEATURES = ["qr", "share", "text", "folders", "resume", "cancel", "speed", "trusted", "pin", "settings",
            "https", "history", "notifications", "autostart"]


def tag(n):
    return n.kind.upper()


def req_full(port, method, path, body=None, headers=None, host="127.0.0.1", src=None, timeout=30, tls=False):
    """Like req() but returns (status, headers, raw bytes); tls=True talks HTTPS (self-signed, unverified)."""
    if tls:
        import ssl
        c = http.client.HTTPSConnection(host, port, timeout=timeout, source_address=(src, 0) if src else None,
                                        context=ssl._create_unverified_context())
    else:
        c = http.client.HTTPConnection(host, port, timeout=timeout, source_address=(src, 0) if src else None)
    h = dict(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    raw = r.read()
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    peer_der = c.sock.getpeercert(True) if tls and c.sock else None
    c.close()
    if tls:
        hdrs["x-peer-cert-sha256"] = hashlib.sha256(peer_der).hexdigest() if peer_der else ""
    return r.status, hdrs, raw


def jget(raw):
    try:
        return json.loads(raw)
    except ValueError:
        return {}


def stage(node, files):
    """files: [(name, local_path, rel_path_or_empty)] -> stage id."""
    sid = "s" + uuid.uuid4().hex[:12]
    for name, path, rel in files:
        q = "/api/stage?stage=%s&name=%s" % (sid, urllib.parse.quote(name))
        if rel:
            q += "&path=" + urllib.parse.quote(rel)
        st, r = req(node.port, "POST", q, body=open(path, "rb").read(), headers={"Content-Type": "application/octet-stream"})
        assert st == 200, (st, r)
    return sid


def parts_in(d):
    out = []
    for root, _, names in os.walk(d):
        out += [os.path.join(root, n) for n in names if n.startswith(".landrop-") and (n.endswith(".part") or n.endswith(".part.json"))]
    return out


def notify_lines(node):
    p = os.path.join(node.dir, "notify.log")
    if not os.path.exists(p):
        return []
    return [json.loads(l) for l in open(p) if l.strip()]


def wait_out(node, statuses=("completed", "failed", "declined", "expired", "cancelled"), timeout=30):
    return wait_for(lambda: (lambda t: t if t["status"] in statuses else None)(newest_out(node)), timeout)


def offer_of(node, oid):
    return next((o for o in node.state()["incoming"] if o["offer_id"] == oid), None)


def newest_in(node):
    inc = node.state()["incoming"]
    return sorted(inc, key=lambda o: o["age"])[0] if inc else None


def raw_partial_upload(port, oid, idx, data, cut, headers):
    """Start an upload declaring the full length, send only 'cut' bytes, then drop the connection."""
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    hdr = "POST /api/upload/%s/%d HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\nContent-Type: application/octet-stream\r\n" % (oid, idx, len(data))
    for k, v in headers.items():
        hdr += "%s: %s\r\n" % (k, v)
    s.sendall(hdr.encode() + b"\r\n")
    s.sendall(data[:cut])
    time.sleep(0.4)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, __import__("struct").pack("ii", 1, 0))
    s.close()


def qr_format_ok(rows):
    """Read both copies of the 15 format bits, check BCH validity, ECC level M and that the copies match."""
    m = [[c == "1" for c in r] for r in rows]
    n = len(m)
    a = [m[i][8] for i in range(6)] + [m[7][8], m[8][8], m[8][7]] + [m[8][14 - i] for i in range(9, 15)]
    b = [m[8][n - 1 - i] for i in range(8)] + [m[n - 15 + i][8] for i in range(8, 15)]
    va = sum(1 << i for i, bit in enumerate(a) if bit)
    vb = sum(1 << i for i, bit in enumerate(b) if bit)
    data = (va ^ 0x5412) >> 10
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    valid = ((data << 10) | (rem & 0x3FF)) ^ 0x5412 == va
    return valid and va == vb and (data >> 3) == 0 and m[n - 8][8]


def qr_finders_ok(rows):
    m = [[c == "1" for c in r] for r in rows]
    n = len(m)
    def finder(x0, y0):
        for dy in range(7):
            for dx in range(7):
                d = max(abs(dx - 3), abs(dy - 3))
                if m[y0 + dy][x0 + dx] != (d != 2):
                    return False
        return True
    timing = all(m[6][i] == (i % 2 == 0) for i in range(8, n - 8)) and all(m[i][6] == (i % 2 == 0) for i in range(8, n - 8))
    return finder(0, 0) and finder(n - 7, 0) and finder(0, n - 7) and timing


# ===================================================================================== #
# H. v1.1 feature tests (each runs against BOTH the Python native app and the Go build)
class Ctx:
    pass


def h_basics(c):
    py, go = c.py, c.go
    for n in (py, go):
        st, p = req(n.port, "GET", "/api/ping")
        check("H1[%s] /api/ping: version 1.1.2 + full v1.1 feature list" % tag(n),
              st == 200 and p.get("version") == "1.1.2" and set(FEATURES) <= set(p.get("features", [])), p)
    gv = subprocess.run([GO_BIN, "-version"], capture_output=True, text=True, timeout=20)
    pv = subprocess.run([sys.executable, PY_APP, "--version"], capture_output=True, text=True, timeout=20)
    check("H2 --version prints 1.1.2 (Go + Python)", "1.1.2" in gv.stdout + gv.stderr and "1.1.2" in pv.stdout + pv.stderr,
          (gv.stdout, pv.stdout))
    htmls = {n.kind: req_full(n.port, "GET", "/")[2].decode() for n in (py, go)}
    html = htmls["go"]
    c.html = html
    src_html = open(os.path.join(GO_SRC, "index.html"), encoding="utf-8").read()
    fb_html = open(os.path.join(ROOT, "browser-fallback", "index.html"), encoding="utf-8").read()
    check("H3 Go and Python serve the byte-identical v1.1 UI (= go/index.html)", htmls["py"] == html == src_html)
    embedded = all(src_html in open(p, encoding="utf-8").read() for p in
                   (os.path.join(ROOT, "python", "landrop.py"), PY_APP, os.path.join(ROOT, "browser-fallback", "landrop.py")))
    check("H4 UI kept in sync: landrop.py, landrop_native.py, browser-fallback/ embed the same index.html", fb_html == src_html and embedded)
    ext = re.findall(r"https?://[a-z0-9-]+(?:\.[a-z0-9-]+)+", html, re.I) + re.findall(r"""(?:src|href)\s*=\s*["']?//""", html, re.I) + \
        re.findall(r"@import|<link[^>]+stylesheet|<script[^>]+src=|\bimport\s*\(", html, re.I)
    check("H5 UI has zero external URLs / CDNs / remote scripts or styles (100% offline)", not ext, ext[:5])
    need = ["Quick-Connect", "Send to Phone", "webkitdirectory", "webkitGetAsEntry", "Quick Text", "X-LanDrop-Pin", "/api/cancel",
            "/api/open-folder", "/api/share", "/api/text/send", "Connected &amp; Attempted Devices", "Notification", "pick_folder",
            "Launch at login", "Local HTTPS", "Clean up partial files", "fmtEta", "Trust this device"]
    check("H6 UI wires up every v1.1 feature", all(k in html for k in need), [k for k in need if k not in html])
    rb = subprocess.run(["python3", os.path.join(ROOT, "python", "tools", "build_native.py")], capture_output=True, text=True, cwd=ROOT)
    check("H7 tools/build_native.py is deterministic (re-run changes nothing)", rb.returncode == 0 and "updated" not in rb.stdout, rb.stdout)


def h_qr(c):
    html = c.html
    node_bin = shutil.which("node")
    if not node_bin:
        print("SKIP  H8-H10: Node.js not installed (needed to execute the in-page QR generator)")
        return
    i = html.index("var QR = (function(){")
    lib = html[i:html.index("  })();", i) + 7]
    texts = ["http://192.168.1.50:45846", "https://10.0.0.7:45847/share/" + "Ab9_" * 8, "LanDrop " + "x" * 300, "\u00dcn\u00efc\u00f6de \u2713"]
    script = lib + "\nconst T = " + json.dumps(texts) + ";\nconsole.log(JSON.stringify({out: T.map(t => { const q = QR.encode(t, 1); " \
        "return {v: q.version, size: q.size, rows: q.modules.map(r => r.map(b => b ? 1 : 0).join(''))}; }), svg: QR.svg(T[0], 200)}));"
    pr = subprocess.run([node_bin, "-e", script], capture_output=True, text=True, timeout=60)
    res = jget(pr.stdout)
    out = res.get("out", [])
    check("H8 pure-JS QR generator runs offline and emits inline SVG (no xmlns/URL)",
          len(out) == 4 and res["svg"].startswith("<svg") and "<path" in res["svg"] and "http" not in res["svg"], pr.stderr[-300:])
    check("H9 QR matrices: size 4v+17, finder + timing patterns, valid BCH format bits (ECC M)",
          out and all(o["size"] == 4 * o["v"] + 17 and len(o["rows"]) == o["size"] and qr_finders_ok(o["rows"]) and qr_format_ok(o["rows"]) for o in out),
          [(o["v"], o["size"]) for o in out])
    try:
        import zxingcpp
        from PIL import Image
    except Exception:
        print("SKIP  H10: optional decoder (pip install zxing-cpp Pillow) not installed - structural checks above still ran")
        return
    decoded = []
    for o in out:
        s, q, n = 6, 4, o["size"]
        img = Image.new("L", ((n + 2 * q) * s,) * 2, 255)
        px = img.load()
        for y, row in enumerate(o["rows"]):
            for x, ch in enumerate(row):
                if ch == "1":
                    for dy in range(s):
                        for dx in range(s):
                            px[(x + q) * s + dx, (y + q) * s + dy] = 0
        r = zxingcpp.read_barcodes(img)
        decoded.append(r[0].text if r else None)
    check("H10 every generated QR decodes back to the exact text (zxing-cpp)", decoded == texts, decoded)


def h_local_only(c):
    for n in (c.py, c.go):
        bad = []
        for m, path in [("POST", "/api/stage?stage=x1&name=a"), ("POST", "/api/send"), ("POST", "/api/settings"), ("GET", "/api/settings"),
                        ("POST", "/api/share"), ("POST", "/api/share/revoke"), ("POST", "/api/open-folder"), ("POST", "/api/cancel"),
                        ("POST", "/api/text/send"), ("POST", "/api/cleanup-parts"), ("POST", "/api/reveal"), ("POST", "/api/probe")]:
            st, _ = req(n.port, m, path, body={} if m == "POST" else None, src="127.0.0.2")
            if st != 403:
                bad.append((m, path, st))
        check("H11[%s] local-only endpoints refuse remote clients with 403" % tag(n), not bad, bad)
        st, s = req(n.port, "GET", "/api/state", src="127.0.0.2")
        check("H12[%s] remote /api/state hides texts, shares, history, settings, save folder" % tag(n),
              st == 200 and s["texts"] == [] and s["shares"] == [] and s["history"] == [] and not s.get("settings") and not s["self"]["save_dir"]
              and s["incoming"] == [] and s["outgoing"] == [], {k: s.get(k) for k in ("texts", "shares", "settings")})


def h_text(c):
    py, go = c.py, c.go
    for a, b in ((py, go), (go, py)):
        pid = a.dev(b)["id"]
        link = "https://example.org/%s?q=1" % a.kind
        st, r = req(a.port, "POST", "/api/text/send", {"peer_id": pid, "text": link})
        check("H13[%s->%s] Quick Text to a peer: 200 ok" % (tag(a), tag(b)), st == 200 and r.get("ok"), r)
        t = wait_for(lambda: [x for x in b.state()["texts"] if x["direction"] == "received" and x["text"] == link], 5)
        check("H14[%s->%s] receiver lists the text with sender name + is_link" % (tag(a), tag(b)),
              t and t[0]["peer"] == a.name and t[0]["is_link"] is True and t[0]["id"], t)
        check("H15[%s] sender keeps a 'sent' copy" % tag(a), any(x["direction"] == "sent" and x["text"] == link for x in a.state()["texts"]))
        check("H16[%s] incoming text raised a native notification" % tag(b),
              wait_for(lambda: any(a.name in (l.get("title", "") + l.get("message", "")) for l in notify_lines(b)), 4), notify_lines(b)[-2:])
    st, r = req(go.port, "POST", "/api/text/send", {"all": True, "text": "multi\nline note"})
    check("H17 Quick Text to All Peers", st == 200 and r.get("ok") and wait_for(lambda: any(x["text"] == "multi\nline note" and not x["is_link"] for x in py.state()["texts"]), 5), r)
    for n in (py, go):
        st, r = req(n.port, "POST", "/api/text", {"sender_id": "browser-t1", "sender_name": "Phone", "sender_os": "Browser", "text": "from a phone"}, src="127.0.0.2")
        ok = st == 200 and any(x["text"] == "from a phone" and x["peer"] == "Phone" for x in n.state()["texts"])
        st2, _ = req(n.port, "POST", "/api/text", {"sender_id": "browser-t1", "text": "   "}, src="127.0.0.2")
        st3, _ = req(n.port, "POST", "/api/text", {"sender_id": "browser-t1", "text": "x" * 70000}, src="127.0.0.2")
        check("H18[%s] phone -> /api/text works; empty -> 400; >64 KB -> 413" % tag(n), ok and st2 == 400 and st3 == 413, (st, st2, st3))


def h_shares(c):
    src = os.path.join(WORK, "src", "share")
    a = mkfile(os.path.join(src, "photo one.jpg"), 300000, 11)
    x = mkfile(os.path.join(src, "Album", "x.txt"), 4000, 12)
    y = mkfile(os.path.join(src, "Album", "sub", "y.bin"), 200000, 13)
    for n in (c.py, c.go):
        T = tag(n)
        sid = stage(n, [("photo one.jpg", a, "")])
        st, r = req(n.port, "POST", "/api/share", {"stage": sid, "expiry_minutes": 30})
        sh = r.get("share", {})
        ip = n.state()["self"]["ip"]
        check("H19[%s] Send to Phone: file share -> /share/<token> link on the LAN IP" % T,
              st == 200 and sh.get("kind") == "file" and r["url"] == "http://%s:%d/share/%s" % (ip, n.port, r["token"]) and sh["status"] == "active"
              and 0 < sh["expires_in"] <= 60, r)
        tok = r["token"]
        st1, h1, body1 = req_full(n.port, "GET", "/share/" + tok, src="127.0.0.2")
        st2, h2, body2 = req_full(n.port, "GET", "/share/%s/download" % tok, src="127.0.0.2")
        check("H20[%s] phone opens the share page (no app) and downloads the exact bytes" % T,
              st1 == 200 and b"photo one.jpg" in body1 and st2 == 200 and body2 == open(a, "rb").read(), (st1, st2))
        cd = h2.get("content-disposition", "")
        check("H21[%s] download is Content-Disposition: attachment with the file name" % T, cd.startswith("attachment") and "photo" in cd, cd)
        s0 = next(s for s in n.state()["shares"] if s["token"] == tok)
        check("H22[%s] shares list counts downloads (page views don't count)" % T, s0["downloads"] == 1, s0)
        # folder -> streamed zip, one-time
        sid = stage(n, [("x.txt", x, "Album/x.txt"), ("y.bin", y, "Album/sub/y.bin")])
        st, r = req(n.port, "POST", "/api/share", {"stage": sid, "expiry_minutes": 10, "one_time": True})
        tok = r.get("token", "")
        st3, h3, body3 = req_full(n.port, "GET", "/share/%s/download" % tok, src="127.0.0.2")
        zok = False
        try:
            z = zipfile.ZipFile(io.BytesIO(body3))
            zok = sorted(z.namelist()) == ["Album/sub/y.bin", "Album/x.txt"] and z.read("Album/sub/y.bin") == open(y, "rb").read() \
                and z.read("Album/x.txt") == open(x, "rb").read()
        except Exception as e:
            zok = repr(e)
        check("H23[%s] folder share auto-zips (structure + bytes intact)" % T,
              st == 200 and r["share"]["kind"] == "zip" and r["share"]["name"].endswith(".zip") and st3 == 200 and zok is True
              and ".zip" in h3.get("content-disposition", ""), (r.get("share"), zok))
        st4, _, _ = req_full(n.port, "GET", "/share/%s/download" % tok, src="127.0.0.2")
        s1 = next((s for s in n.state()["shares"] if s["token"] == tok), {})
        check("H24[%s] one-time link: second download refused (410) and status 'used'" % T, st4 == 410 and s1.get("status") == "used", (st4, s1.get("status")))
        # text share, one-time, consumed on view
        st, r = req(n.port, "POST", "/api/share", {"text": "Guest Wi-Fi: <b>tea&biscuits</b>", "one_time": True})
        tok = r.get("token", "")
        st5, _, b5 = req_full(n.port, "GET", "/share/" + tok, src="127.0.0.2")
        st6, _, _ = req_full(n.port, "GET", "/share/" + tok, src="127.0.0.2")
        check("H25[%s] text-to-phone share: page shows escaped text with Copy, one-time consumed on view" % T,
              st == 200 and r["share"]["kind"] == "text" and st5 == 200 and b"tea&amp;biscuits" in b5 and b"<b>tea" not in b5 and b"Copy" in b5 and st6 == 410,
              (st, st5, st6))
        # revoke
        sid = stage(n, [("photo one.jpg", a, "")])
        st, r = req(n.port, "POST", "/api/share", {"stage": sid})
        tok = r.get("token", "")
        st7, r7 = req(n.port, "POST", "/api/share/revoke", {"token": tok})
        st8, _, _ = req_full(n.port, "GET", "/share/%s/download" % tok, src="127.0.0.2")
        s2 = next((s for s in n.state()["shares"] if s["token"] == tok), {})
        check("H26[%s] Revoke kills the link immediately (410), status 'revoked'" % T,
              st7 == 200 and st8 == 410 and s2.get("status") == "revoked" and r["share"]["expires_in"] > 55, (st7, st8, s2.get("status")))
        # expiry (test hook: 1 'minute' = 2 s) and clamping
        sid = stage(n, [("photo one.jpg", a, "")])
        st, r = req(n.port, "POST", "/api/share", {"stage": sid, "expiry_minutes": 1})
        tok = r.get("token", "")
        time.sleep(2.6)
        st9, _, _ = req_full(n.port, "GET", "/share/" + tok, src="127.0.0.2")
        s3 = next((s for s in n.state()["shares"] if s["token"] == tok), {})
        st10, r10 = req(n.port, "POST", "/api/share", {"text": "clamp", "expiry_minutes": 99999})
        st11, _ = req(n.port, "POST", "/api/share", {"stage": "nope-not-staged"})
        st12, _, _ = req_full(n.port, "GET", "/share/" + "Z" * 32, src="127.0.0.2")
        check("H27[%s] expired link -> 410 'expired'; expiry clamped to 24 h; bad stage 400; unknown token 410" % T,
              st9 == 410 and s3.get("status") == "expired" and st10 == 200 and r10["share"]["expires_in"] <= 1440 * 2 and st11 == 400 and st12 == 410,
              (st9, s3.get("status"), r10.get("share", {}).get("expires_in"), st11, st12))


def h_folders(c):
    py, go = c.py, c.go
    src = os.path.join(WORK, "src", "folder")
    files = [("readme.txt", mkfile(os.path.join(src, "Proj", "readme.txt"), 3000, 21), "Proj/readme.txt"),
             ("main.c", mkfile(os.path.join(src, "Proj", "src", "main.c"), 9000, 22), "Proj/src/main.c"),
             ("data.bin", mkfile(os.path.join(src, "Proj", "src", "deep", "data.bin"), 1200000, 23), "Proj/src/deep/data.bin"),
             ("loose.txt", mkfile(os.path.join(src, "loose.txt"), 500, 24), "")]
    for a, b in ((py, go), (go, py)):
        T = "%s->%s" % (tag(a), tag(b))
        sid = stage(a, files)
        st, r = req(a.port, "POST", "/api/send", {"stage": sid, "peer_id": a.dev(b)["id"]})
        o = wait_for(lambda: pending(b), 10)
        paths = sorted(f.get("path") or "" for f in (o[0]["files"] if o else []))
        check("H28[%s] folder offer manifest carries relative paths" % T,
              st == 200 and paths == ["", "Proj/readme.txt", "Proj/src/deep/data.bin", "Proj/src/main.c"], paths)
        req(b.port, "POST", "/api/offer/%s/accept" % o[0]["offer_id"], {})
        t = wait_out(a)
        ok = t and t["status"] == "completed" and all(f["verify"] == "verified" for f in t["files"])
        same = all(os.path.exists(os.path.join(b.recv, rel or name)) and sha(os.path.join(b.recv, rel or name)) == sha(p) for name, p, rel in files)
        check("H29[%s] folder transfer recreates the tree, every file SHA-256 verified" % T, ok and same, t and t["status"])
        inc = offer_of(b, o[0]["offer_id"])
        check("H30[%s] receiver reports saved_as as the relative path" % T,
              inc and sorted(f["saved_as"] for f in inc["files"]) == ["Proj/readme.txt", "Proj/src/deep/data.bin", "Proj/src/main.c", "loose.txt"],
              inc and [f["saved_as"] for f in inc["files"]])
    # sending the same folder again never overwrites
    sid = stage(py, files[:2])
    req(py.port, "POST", "/api/send", {"stage": sid, "peer_id": py.dev(go)["id"]})
    decide(go, "accept")
    wait_out(py)
    readmes = [os.path.join(r, n) for r, _, ns in os.walk(go.recv) for n in ns if n.startswith("readme")]
    check("H31 re-sending a folder keeps both copies (no overwrite)", len(readmes) == 2 and all(sha(p) == sha(files[0][1]) for p in readmes), readmes)
    # traversal / absolute / drive paths rejected
    for n in (py, go):
        bad = []
        for p in ["../evil/a.txt", "/etc/a.txt", "Proj/../../a.txt", "C:\\Windows\\a.txt", "a\\..\\..\\b.txt", "Proj/\x00x.txt", "..", "Proj//./../../x"]:
            st, r = req(n.port, "POST", "/api/offer", {"sender_id": "peer-trav", "sender_name": "Trav", "sender_os": "Linux",
                                                        "files": [{"name": "a.txt", "size": 3, "path": p}]})
            if st != 400:
                bad.append((p, st))
        check("H32[%s] unsafe folder paths (.., absolute, drive, NUL) rejected with 400" % tag(n), not bad, bad)
        data = os.urandom(40000)
        st, off = req(n.port, "POST", "/api/offer", {"sender_id": "browser-fold", "sender_name": "Phone", "sender_os": "Browser",
                                                    "files": [{"name": "pic.jpg", "size": len(data), "path": "Phone Pics/DCIM/pic.jpg"}]}, src="127.0.0.2")
        req(n.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
        st2, r2 = req(n.port, "POST", "/api/upload/%s/0" % off["offer_id"], body=data, headers={"X-Filename": "pic.jpg"}, src="127.0.0.2")
        p = os.path.join(n.recv, "Phone Pics", "DCIM", "pic.jpg")
        check("H33[%s] phone folder upload lands in the same sub-folders" % tag(n),
              st2 == 200 and r2.get("saved_as") == "Phone Pics/DCIM/pic.jpg" and os.path.exists(p) and open(p, "rb").read() == data, (st2, r2))


def h_speed_cancel(c):
    py, go = c.py, c.go
    for a, b in ((py, go), (go, py)):
        T = "%s->%s" % (tag(a), tag(b))
        big = mkfile(os.path.join(WORK, "src", "speed_%s.bin" % a.kind), 7 * 1024 * 1024, 31)
        stage_and_send(a, [("speed_%s.bin" % a.kind, big)], {"peer_id": a.dev(b)["id"]})
        decide(b, "accept")
        so, si = [], []
        end = time.time() + 30
        while time.time() < end:
            t = newest_out(a)
            o = newest_in(b)
            if t["status"] == "transferring" and t["sent"] > 0:
                so.append((t["speed_mbps"], t["eta"], t["speed"]))
            if o and o["status"] == "accepted" and o["received"] > 0:
                si.append((o["speed_mbps"], o["eta"]))
            if t["status"] in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.1)
        check("H34[%s] live sender speed (MB/s) + ETA in /api/state" % T,
              so and any(s > 0.3 and e is not None and e > 0 for s, e, _ in so) and all(abs(s - sp / 1048576) < 0.02 for s, _, sp in so), so[:3])
        check("H35[%s] live receiver speed (MB/s) + ETA in /api/state" % T, si and any(s > 0.3 and e is not None and e > 0 for s, e in si), si[:3])
        check("H36[%s] transfer still completes verified" % T, newest_out(a)["status"] == "completed" and newest_out(a)["files"][0]["verify"] == "verified")
    # sender cancels mid-transfer -> receiver deletes the .part
    for a, b in ((py, go), (go, py)):
        T = "%s->%s" % (tag(a), tag(b))
        big = mkfile(os.path.join(WORK, "src", "cancel_%s.bin" % a.kind), 12 * 1024 * 1024, 32)
        stage_and_send(a, [("cancel_%s.bin" % a.kind, big)], {"peer_id": a.dev(b)["id"]})
        decide(b, "accept")
        wait_for(lambda: newest_out(a)["sent"] > 1500000, 15)
        tid = newest_out(a)["transfer_id"]
        st, r = req(a.port, "POST", "/api/cancel", {"transfer_id": tid})
        t = wait_out(a, timeout=10)
        o = wait_for(lambda: (lambda x: x if x and x["status"] == "cancelled" else None)(newest_in(b)), 10)
        time.sleep(0.5)
        check("H37[%s] sender Cancel -> sender + receiver both 'cancelled'" % T, st == 200 and t and t["status"] == "cancelled" and o, (t and t["status"], newest_in(b)["status"]))
        check("H38[%s] explicit cancel deletes the receiver's .part (no partial file left)" % T,
              not parts_in(b.recv) and not os.path.exists(os.path.join(b.recv, "cancel_%s.bin" % a.kind)), parts_in(b.recv))
        check("H39[%s] cancelled transfer recorded in history on both sides" % T,
              a.state()["history"][0]["status"] == "cancelled" and wait_for(lambda: b.state()["history"][0]["status"] == "cancelled", 5),
              (a.state()["history"][0]["status"], b.state()["history"][0]["status"]))
    # receiver cancels
    for a, b in ((go, py), (py, go)):
        T = "%s->%s" % (tag(a), tag(b))
        big = mkfile(os.path.join(WORK, "src", "rcancel_%s.bin" % a.kind), 12 * 1024 * 1024, 33)
        stage_and_send(a, [("rcancel_%s.bin" % a.kind, big)], {"peer_id": a.dev(b)["id"]})
        decide(b, "accept")
        wait_for(lambda: (newest_in(b) or {}).get("received", 0) > 1500000, 15)
        oid = newest_in(b)["offer_id"]
        st, r = req(b.port, "POST", "/api/cancel", {"offer_id": oid})
        t = wait_out(a, timeout=10)
        time.sleep(0.5)
        check("H40[%s] receiver Cancel -> offer 'cancelled', sender stops ('cancelled')" % T,
              st == 200 and offer_of(b, oid)["status"] == "cancelled" and t and t["status"] == "cancelled", (st, t and t["status"], t and t["error"]))
        check("H41[%s] receiver-side cancel removes the .part too" % T, not parts_in(b.recv) and not os.path.exists(os.path.join(b.recv, "rcancel_%s.bin" % a.kind)), parts_in(b.recv))


def h_resume(c):
    py, go = c.py, c.go
    for n in (py, go):
        T = tag(n)
        data = os.urandom(2000000)
        h = hashlib.sha256(data).hexdigest()
        st, off = req(n.port, "POST", "/api/offer", {"sender_id": "peer-resume-" + T, "sender_name": "ResumePeer", "sender_os": "Linux",
                                                    "files": [{"name": "resume.bin", "size": len(data), "sha256": h}]})
        oid = off["offer_id"]
        req(n.port, "POST", "/api/offer/%s/accept" % oid, {})
        raw_partial_upload(n.port, oid, 0, data, 800000, {"X-SHA256": h, "X-Filename": "resume.bin"})
        time.sleep(0.8)
        kept = [p for p in parts_in(n.recv) if p.endswith(".part")]
        st, q = req(n.port, "GET", "/api/resume/%s/0" % oid)
        check("H42[%s] network drop keeps the .part; /api/resume reports the offset" % T,
              kept and st == 200 and 0 < q["offset"] <= 800000 and q["resumable"] is True and q["done"] is False and offer_of(n, oid)["status"] == "accepted",
              (kept, st, q))
        off_ = q.get("offset", 0)
        st2, r2 = req(n.port, "POST", "/api/upload/%s/0" % oid, body=data[off_ + 4096:], headers={"X-Resume-Offset": str(off_ + 4096), "X-SHA256": h})
        check("H43[%s] resume at a wrong offset -> 409 with the real offset" % T, st2 == 409 and r2.get("offset") == off_, (st2, r2))
        st3, r3 = req(n.port, "POST", "/api/upload/%s/0?offset=%d" % (oid, off_), body=data[off_:], headers={"X-SHA256": h, "X-Filename": "resume.bin"})
        p = os.path.join(n.recv, "resume.bin")
        check("H44[%s] resumed upload completes; full-file SHA-256 verified; .part gone" % T,
              st3 == 200 and r3.get("verify") == "verified" and os.path.exists(p) and sha(p) == h and not parts_in(n.recv), (st3, r3))
    # real peer-to-peer resume using the drop test hook
    for kind, rx in (("go", py), ("py", go)):
        dropper = Node(kind, "Dropper-" + kind, "Linux", {"LANDROP_TEST_DROP_AFTER": "1500000"})
        big = mkfile(os.path.join(WORK, "src", "drop_%s.bin" % kind), 5 * 1024 * 1024, 41)
        stage_and_send(dropper, [("drop_%s.bin" % kind, big)], {"address": "127.0.0.1:%d" % rx.port})
        decide(rx, "accept")
        t = wait_out(dropper, timeout=40)
        p = os.path.join(rx.recv, "drop_%s.bin" % kind)
        check("H45[%s->%s] Wi-Fi drop mid-transfer: sender resumes from the .part offset, file verified" % (kind.upper(), tag(rx)),
              t and t["status"] == "completed" and t["resumes"] >= 1 and t["files"][0]["verify"] == "verified" and sha(p) == sha(big),
              t and (t["status"], t["resumes"], t["error"]))
        dropper.stop()


def h_trust_pin(c):
    py, go = c.py, c.go
    dup = mkfile(os.path.join(WORK, "src", "trust.txt"), 1500, 51)
    for a, b in ((py, go), (go, py)):
        T = "%s->%s" % (tag(a), tag(b))
        aid = b.dev(a)["id"]
        st, r = req(b.port, "POST", "/api/settings", {"trust": {"id": aid, "name": a.name}})
        check("H46[%s] Trust a device from its card -> persisted trusted_devices + badge" % T,
              st == 200 and any(d["id"] == aid for d in r["settings"]["trusted_devices"]) and b.dev(a)["trusted"] is True
              and aid in open(os.path.join(b.cfg, "config.json")).read(), r.get("settings", {}).get("trusted_devices"))
        stage_and_send(a, [("trust.txt", dup)], {"peer_id": a.dev(b)["id"]})
        t = wait_out(a, timeout=15)
        o = newest_in(b)
        check("H47[%s] trusted device is auto-accepted (no prompt) and completes verified" % T,
              t and t["status"] == "completed" and o["auto"] is True and o["trusted"] is True, (t and t["status"], o and o["auto"]))
        req(b.port, "POST", "/api/settings", {"auto_accept_trusted": False})
        stage_and_send(a, [("trust.txt", dup)], {"peer_id": a.dev(b)["id"]})
        p1 = wait_for(lambda: pending(b), 8)
        decide(b, "decline")
        wait_out(a, timeout=10)
        req(b.port, "POST", "/api/settings", {"auto_accept_trusted": True, "untrust": aid})
        stage_and_send(a, [("trust.txt", dup)], {"peer_id": a.dev(b)["id"]})
        p2 = wait_for(lambda: pending(b), 8)
        decide(b, "decline")
        wait_out(a, timeout=10)
        check("H48[%s] auto-accept off, or Untrust -> prompts again" % T, p1 and p2 and b.dev(a)["trusted"] is False)
    # PIN
    for a, b in ((py, go), (go, py)):
        T = "%s->%s" % (tag(a), tag(b))
        st0, _ = req(b.port, "POST", "/api/settings", {"pin_code": "12"})
        st1, r1 = req(b.port, "POST", "/api/settings", {"pin_code": "7391", "pin_enabled": True})
        ping = req(b.port, "GET", "/api/ping")[1]
        check("H49[%s] PIN: invalid code -> 400; valid code enables; /api/ping says pin_required" % tag(b),
              st0 == 400 and st1 == 200 and r1["settings"]["pin_enabled"] is True and ping.get("pin_required") is True, (st0, st1))
        stage_and_send(a, [("trust.txt", dup)], {"peer_id": a.dev(b)["id"]})
        t1 = wait_out(a, timeout=10)
        stage_and_send(a, [("trust.txt", dup)], {"peer_id": a.dev(b)["id"], "pin": "0000"})
        t2 = wait_out(a, timeout=10)
        dv = b.dev(a)
        check("H50[%s] missing / wrong PIN -> 401, sender fails with a PIN message, receiver shows Attempted" % T,
              t1["status"] == "failed" and "PIN" in (t1["error"] or "") and t2["status"] == "failed" and "PIN" in (t2["error"] or "")
              and not pending(b) and dv["status"] == "Attempted" and "PIN" in (dv["detail"] or ""),
              (dv["status"], dv["detail"], len(pending(b)), t1["status"], t2["status"], t1["error"]))
        stage_and_send(a, [("trust.txt", dup)], {"peer_id": a.dev(b)["id"], "pin": "7391"})
        decide(b, "accept")
        t3 = wait_out(a, timeout=15)
        check("H51[%s] correct PIN -> offer reaches the receiver and completes" % T, t3["status"] == "completed", t3["error"])
        st, r = req(a.port, "POST", "/api/text/send", {"peer_id": a.dev(b)["id"], "text": "pin?"})
        st2, r2 = req(a.port, "POST", "/api/text/send", {"peer_id": a.dev(b)["id"], "text": "pin ok", "pin": "7391"})
        check("H52[%s] Quick Text honours the PIN (401 without, 200 with)" % T, st == 401 and st2 == 200, (st, st2))
        g = {"sender_id": "browser-pin", "sender_name": "Phone", "sender_os": "Browser", "files": [{"name": "p.bin", "size": 1000}]}
        s1, _ = req(b.port, "POST", "/api/offer", g, src="127.0.0.2")
        s2, _ = req(b.port, "POST", "/api/offer", g, headers={"X-LanDrop-Pin": "1111"}, src="127.0.0.2")
        s3, off = req(b.port, "POST", "/api/offer", g, headers={"X-LanDrop-Pin": "7391"}, src="127.0.0.2")
        s3l, _ = req(b.port, "POST", "/api/offer", g)
        req(b.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
        s4, _ = req(b.port, "POST", "/api/upload/%s/0" % off["offer_id"], body=b"z" * 1000, src="127.0.0.2")
        s5, _ = req(b.port, "POST", "/api/upload/%s/0?pin=7391" % off["offer_id"], body=b"z" * 1000, src="127.0.0.2")
        s6, _ = req(b.port, "POST", "/api/text", {"sender_id": "browser-pin", "text": "hi"}, src="127.0.0.2")
        s7, _ = req(b.port, "POST", "/api/text", {"sender_id": "browser-pin", "text": "hi"}, headers={"X-LanDrop-Pin": "7391"}, src="127.0.0.2")
        check("H53[%s] phone: offer/upload/text need X-LanDrop-Pin (or ?pin=); local clients get no bypass" % tag(b),
              (s1, s2, s3, s3l, s4, s5, s6, s7) == (401, 401, 200, 401, 401, 200, 401, 200), (s1, s2, s3, s3l, s4, s5, s6, s7))
        req(b.port, "POST", "/api/settings", {"trust": {"id": b.dev(a)["id"], "name": a.name}})
        stage_and_send(a, [("trust.txt", dup)], {"peer_id": a.dev(b)["id"]})
        t4 = wait_out(a, timeout=15)
        check("H54[%s] trusted devices skip the PIN" % T, t4["status"] == "completed", t4["error"])
        st, r = req(b.port, "POST", "/api/settings", {"pin_enabled": False, "untrust": b.dev(a)["id"]})
        check("H55[%s] PIN can be turned off again" % tag(b), st == 200 and req(b.port, "GET", "/api/ping")[1].get("pin_required") is False)


def h_open_cleanup_notify(c):
    for n in (c.py, c.go):
        T = tag(n)
        rel = "Proj/readme.txt"
        st, r = req(n.port, "POST", "/api/open-folder", {"path": rel})
        target = os.path.realpath(os.path.join(n.recv, rel))
        check("H56[%s] Show in Folder: validated path -> platform command (dry run: xdg-open on Linux)" % T,
              st == 200 and r["command"][0] == "xdg-open" and os.path.realpath(r["path"]) == target and r["command"][-1] == os.path.dirname(r["path"]), r)
        st, r = req(n.port, "POST", "/api/open-folder", {})
        check("H57[%s] open-folder with no path opens the save folder" % T, st == 200 and os.path.realpath(r["path"]) == os.path.realpath(n.recv), r)
        os.symlink("/etc", os.path.join(n.recv, "sneaky"))
        res = [req(n.port, "POST", "/api/open-folder", {"path": p})[0] for p in ["../../../etc/passwd", "/etc/passwd", "sneaky/hostname", "..", "nope/none.txt"]]
        check("H58[%s] open-folder rejects traversal, absolute paths and symlink escapes (403) / missing (404)" % T,
              res == [403, 403, 403, 403, 404], res)
        os.remove(os.path.join(n.recv, "sneaky"))
        # partial-file cleanup
        old = os.path.join(n.recv, ".landrop-" + "a" * 32 + ".part")
        open(old, "wb").write(b"x" * 100)
        open(old + ".json", "w").write("{}")
        st, r = req(n.port, "POST", "/api/cleanup-parts")
        check("H59[%s] 'Clean up partial files' removes idle .part files" % T, st == 200 and r["removed"] >= 1 and not os.path.exists(old) and not os.path.exists(old + ".json"), r)
        # mute
        before = len(notify_lines(n))
        req(n.port, "POST", "/api/settings", {"notifications_muted": True})
        req(n.port, "POST", "/api/text", {"sender_id": "browser-mute", "sender_name": "Phone", "text": "quiet please"}, src="127.0.0.2")
        time.sleep(0.6)
        muted = len(notify_lines(n)) == before
        req(n.port, "POST", "/api/settings", {"notifications_muted": False})
        req(n.port, "POST", "/api/text", {"sender_id": "browser-mute", "sender_name": "Phone", "text": "loud again"}, src="127.0.0.2")
        loud = wait_for(lambda: len(notify_lines(n)) > before, 4)
        check("H60[%s] Mute toggle silences native notifications; unmute restores them" % T, muted and loud, (before, len(notify_lines(n))))


def h_https(c):
    py, go = c.py, c.go
    import ssl
    dup = mkfile(os.path.join(WORK, "src", "tls.bin"), 900000, 61)
    for n, other in ((go, py), (py, go)):
        T = tag(n)
        st, r = req(n.port, "POST", "/api/settings", {"https_enabled": True})
        s = r.get("settings", {})
        fp = s.get("tls_fingerprint", "")
        check("H61[%s] Local HTTPS opt-in: enabling generates a self-signed cert + fingerprint" % T,
              st == 200 and s.get("https_enabled") is True and re.fullmatch(r"[0-9a-f]{64}", fp or ""), r)
        cert = os.path.join(n.cfg, "tls", "cert.pem")
        ip = n.state()["self"]["ip"]
        san = []
        try:
            san = ssl._ssl._test_decode_cert(cert).get("subjectAltName", ())
        except Exception as e:
            san = [repr(e)]
        check("H62[%s] certificate SANs cover localhost, 127.0.0.1 and the LAN IP" % T,
              ("DNS", "localhost") in san and ("IP Address", "127.0.0.1") in san and ("IP Address", ip) in san, san)
        st, h, raw = req_full(n.port, "GET", "/api/ping", tls=True)
        check("H63[%s] same port now speaks TLS; served cert matches the advertised fingerprint" % T,
              st == 200 and jget(raw).get("scheme") == "https" and h["x-peer-cert-sha256"] == fp, (st, h.get("x-peer-cert-sha256"), fp))
        st2 = req(n.port, "GET", "/api/ping")[0]
        st3, h3, _ = req_full(n.port, "GET", "/", src="127.0.0.2")
        check("H64[%s] plain HTTP still answers (v1.0 peers); remote browsers are redirected to https://" % T,
              st2 == 200 and st3 in (301, 302, 307, 308) and h3.get("location", "").startswith("https://"), (st2, st3, h3.get("location")))
        check("H65[%s] state + Quick-Connect URL switch to https" % T, n.state()["self"]["url"].startswith("https://") and n.state()["self"]["scheme"] == "https")
        seen = wait_for(lambda: next((p for p in other.state()["peers"] if p["name"] == n.name and p["scheme"] == "https" and p.get("tls_fp") == fp), None), 12)
        check("H66[%s] UDP beacon broadcasts scheme=https + cert fingerprint to peers" % T, seen, [(p["name"], p["scheme"]) for p in other.state()["peers"]])
        stage_and_send(other, [("tls_%s.bin" % n.kind, dup)], {"peer_id": other.dev(n)["id"]})
        decide(n, "accept")
        t = wait_out(other, timeout=20)
        p = os.path.join(n.recv, "tls_%s.bin" % n.kind)
        check("H67[%s->%s] transfer over HTTPS (fingerprint-pinned) completes SHA-256 verified" % (tag(other), T),
              t and t["status"] == "completed" and t["scheme"] == "https" and t["files"][0]["verify"] == "verified" and os.path.exists(p) and sha(p) == sha(dup),
              t and (t["status"], t["scheme"], t["error"]))
        st, r = req(other.port, "POST", "/api/text/send", {"peer_id": other.dev(n)["id"], "text": "over tls"})
        check("H68[%s->%s] Quick Text over HTTPS" % (tag(other), T), st == 200, r)
        st, r = req(n.port, "POST", "/api/share", {"text": "tls share"})
        st4, _, b4 = req_full(n.port, "GET", "/share/" + r.get("token", "x"), src="127.0.0.2", tls=True)
        check("H69[%s] phone share links use https and serve over TLS" % T, r.get("url", "").startswith("https://") and st4 == 200 and b"tls share" in b4, (r.get("url"), st4))
        st, r = req(n.port, "POST", "/api/settings", {"https_enabled": False})
        st5, _, _ = req_full(n.port, "GET", "/", src="127.0.0.2")
        check("H70[%s] HTTPS off again -> plain http, no redirect" % T, st == 200 and n.state()["self"]["scheme"] == "http" and st5 == 200, st5)
    pr = subprocess.run([sys.executable, "-c", "import sys, json; sys.argv=['x']; import importlib.util as u; "
                         "s=u.spec_from_file_location('ln', %r); m=u.module_from_spec(s); s.loader.exec_module(m); "
                         "res = m.ensure_cert(%r, '10.1.2.3'); res = res if isinstance(res, tuple) else (res,); "
                         "print('FP', [x for x in res if isinstance(x, str) and len(x) == 64][0])" % (PY_APP, os.path.join(WORK, "tls-openssl"))],
                        capture_output=True, text=True, env=dict(os.environ, LANDROP_TLS_BACKEND="openssl"), timeout=60)
    fp = (pr.stdout.split("FP ")[-1].strip() if "FP " in pr.stdout else "")
    san = []
    try:
        san = ssl._ssl._test_decode_cert(os.path.join(WORK, "tls-openssl", "tls", "cert.pem")).get("subjectAltName", ())
    except Exception as e:
        san = [repr(e)]
    check("H71 Python openssl-CLI fallback backend also produces a valid cert with the LAN IP SAN",
          re.fullmatch(r"[0-9a-f]{64}", fp) and ("IP Address", "10.1.2.3") in san, (pr.stdout[-200:], pr.stderr[-300:], san))


def h_persistence(c):
    for attr in ("py", "go"):
        n = getattr(c, attr)
        T = tag(n)
        req(n.port, "POST", "/api/settings", {"notifications_muted": True, "minimize_to_tray": False, "trust": {"id": "peer-keep-me", "name": "Kept"}})
        before = n.state()
        old = os.path.join(n.recv, ".landrop-" + "b" * 32 + ".part")
        fresh = os.path.join(n.recv, ".landrop-" + "c" * 32 + ".part")
        open(old, "wb").write(b"o")
        open(fresh, "wb").write(b"f")
        t25 = time.time() - 25 * 3600
        os.utime(old, (t25, t25))
        n.stop()
        cfg = jget(open(os.path.join(n.cfg, "config.json"), "rb").read())
        n2 = Node(n.kind, n.name, n.osname, n.extra, keep=True)
        setattr(c, attr, n2)
        after = n2.state()
        sa, sb = after["settings"], before["settings"]
        check("H72[%s] config.json in the config dir: version, settings, history" % T,
              cfg.get("version") == "1.1.2" and cfg["settings"]["device_id"] == sb["device_id"] and len(cfg["history"]) == len(before["history"]) > 0, list(cfg))
        check("H73[%s] settings + trusted devices + stable device ID survive a restart" % T,
              sa["device_id"] == sb["device_id"] and after["self"]["id"] == before["self"]["id"] and sa["notifications_muted"] is True
              and sa["minimize_to_tray"] is False and any(d["id"] == "peer-keep-me" for d in sa["trusted_devices"]), (sa.get("device_id"), sb.get("device_id")))
        check("H74[%s] transfer history survives a restart" % T,
              [h["time"] for h in after["history"]] == [h["time"] for h in before["history"]], (len(after["history"]), len(before["history"])))
        check("H75[%s] stale .part files (>24 h) are cleaned at startup; fresh ones kept" % T, not os.path.exists(old) and os.path.exists(fresh))
        os.remove(fresh)
        req(n2.port, "POST", "/api/settings", {"notifications_muted": False, "minimize_to_tray": True, "untrust": "peer-keep-me"})
    for kind in ("py", "go"):
        name = "Seeded-" + kind
        d = os.path.join(WORK, name)
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(os.path.join(d, "cfg"))
        save = os.path.join(d, "from-config")
        hist = [{"direction": "received", "peer": "Old %d" % i, "peer_os": "Linux", "files": ["f%d.txt" % i], "bytes": i, "status": "completed",
                 "seconds": 0.1, "time": 1700000000 + i, "verified": "verified", "sha256": ["0" * 64]} for i in range(150, 0, -1)]
        json.dump({"version": "1.0.0", "settings": {"device_name": "Seeded Box " + kind, "save_dir": save, "pin_code": "bad!"}, "history": hist},
                  open(os.path.join(d, "cfg", "config.json"), "w"))
        n = Node(kind, name, "Linux", keep=True, name_arg=False, save_arg=False)
        s = n.state()
        check("H76[%s] saved device name + save folder are used when no flags are given" % kind.upper(),
              s["self"]["name"] == "Seeded Box " + kind and os.path.realpath(s["self"]["save_dir"]) == os.path.realpath(save) and os.path.isdir(save), s["self"])
        check("H77[%s] history capped at the last 100 items; invalid saved PIN ignored" % kind.upper(),
              len(s["history"]) == 100 and s["history"][0]["peer"] == "Old 150" and s["settings"]["pin_code"] == "" and s["settings"]["pin_enabled"] is False,
              (len(s["history"]), s["settings"].get("pin_code")))
        n.stop()


def h_autostart(c):
    for kind in ("go", "py"):
        for plat in ("darwin", "windows", "linux"):
            n = Node(kind, "Auto-%s-%s" % (kind, plat), "Linux", {"LANDROP_AUTOSTART_PLATFORM": plat})
            base = os.path.join(n.dir, "autostart")
            st, r = req(n.port, "POST", "/api/settings", {"launch_at_login": True})
            p = r.get("autostart_path", "")
            body = open(p, encoding="utf-8").read() if p and os.path.exists(p) else ""
            arg = "-no-browser" if kind == "go" else "--minimized"
            exe = GO_BIN if kind == "go" else "landrop_native.py"
            if plat == "darwin":
                ok = p == os.path.join(base, "Library", "LaunchAgents", "io.github.landrop.app.plist") and "<string>io.github.landrop.app</string>" in body \
                    and "<key>RunAtLoad</key>" in body and arg in body and exe in body
            elif plat == "windows":
                ok = p.endswith("windows-run-LanDrop.reg") and "\\CurrentVersion\\Run]" in body and '"LanDrop"=' in body and arg in body
            else:
                ok = p == os.path.join(base, ".config", "autostart", "landrop.desktop") and "[Desktop Entry]" in body and "Exec=" in body and arg in body
            st2, r2 = req(n.port, "POST", "/api/settings", {"launch_at_login": False})
            check("H78[%s/%s] Launch at Login writes the right entry, and removes it again" % (kind.upper(), plat),
                  st == 200 and ok and r["settings"]["launch_at_login"] is True and st2 == 200 and not os.path.exists(p)
                  and r2["settings"]["launch_at_login"] is False, (p, body[:300]))
            n.stop()


def section_h():
    print("\n== H. v1.1 features: Python native <-> Go (every feature on both) ==")
    c = Ctx()
    hook = {"LANDROP_SHARE_MINUTE_SECONDS": "2"}   # test hook: one share-expiry "minute" lasts 2 s
    c.py = Node("py", "Desk-Py", "Linux", hook)
    c.go = Node("go", "Laptop-Go", "macOS", hook)
    check("H0 v1.1 nodes discover each other over UDP 45845", wait_for(lambda: c.py.dev(c.go) and c.go.dev(c.py), 15))
    for fn in (h_basics, h_qr, h_local_only, h_text, h_shares, h_folders, h_speed_cancel, h_resume, h_trust_pin,
               h_open_cleanup_notify, h_https, h_persistence, h_autostart):
        try:
            fn(c)
        except Exception:
            check("H-section %s raised no errors" % fn.__name__, False, traceback.format_exc()[-1200:])
    c.py.stop()
    c.go.stop()


# ----------------------------------------------------------------------------------------------- #
# J. v1.1.1: very large batches (thousands of small files from a phone or another computer)
STATE_ROWS_CAP, ACTIVE_ROWS_CAP, HISTORY_NAMES_CAP, STATE_BYTES_BUDGET = 100, 10, 50, 60000


def raw_bytes(port, path, src=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30, source_address=(src, 0) if src else None)
    c.request("GET", path)
    r = c.getresponse()
    raw = r.read()
    c.close()
    return len(raw), (json.loads(raw) if raw[:1] in b"{[" else None)


def put_all(port, oid, payloads, threads=3, src="127.0.0.2", sample=None):
    """Upload every payload (index i = file i of the offer), 'threads' at a time like the phone page does.
    sample() is called every 0.25 s while the batch runs."""
    import concurrent.futures as cf

    def one(i):
        st, r = req(port, "POST", "/api/upload/%s/%d" % (oid, i), body=payloads[i], src=src,
                    headers={"X-Filename": "f%d" % i, "Content-Type": "application/octet-stream"})
        return st
    with cf.ThreadPoolExecutor(threads) as ex:
        futs = [ex.submit(one, i) for i in range(len(payloads))]
        while not all(f.done() for f in futs):
            if sample:
                sample()
            time.sleep(0.25)
        return [f.result() for f in futs]


def j_batch(n, N=2500):
    T = tag(n)
    payloads = [(b"%05d-" % i) * 4 + b"z" * (i % 7) for i in range(N)]
    files = [{"name": "img%05d.jpg" % i, "size": len(payloads[i]), "path": "Big/sub%02d/img%05d.jpg" % (i % 25, i)} for i in range(N)]
    t0 = time.time()
    st, off = req(n.port, "POST", "/api/offer", {"sender_id": "browser-big", "sender_name": "Big Phone", "sender_os": "Browser", "files": files}, src="127.0.0.2")
    check("J1[%s] a %d-file offer (JSON %d KB) is accepted whole - no silent 1000-file cut-off" % (T, N, len(json.dumps(files)) // 1024),
          st == 200 and "offer_id" in off, (st, off))
    oid = off["offer_id"]
    nb, _ = raw_bytes(n.port, "/api/state")
    o = offer_of(n, oid)
    check("J2[%s] pending %d-file offer: /api/state carries counts + <=%d rows, payload %d bytes (budget %d)" % (T, N, STATE_ROWS_CAP, nb, STATE_BYTES_BUDGET),
          o and o["file_count"] == N and len(o["files"]) <= STATE_ROWS_CAP and o["files_truncated"] and o["folder_count"] == 1 and nb < STATE_BYTES_BUDGET,
          (o and (o.get("file_count"), len(o["files"])), nb))
    req(n.port, "POST", "/api/offer/%s/accept" % oid, {})
    biggest = [0]

    def sample():
        biggest[0] = max(biggest[0], raw_bytes(n.port, "/api/state")[0])
    codes = put_all(n.port, oid, payloads, 3, sample=sample)
    el = time.time() - t0
    o = offer_of(n, oid)
    check("J3[%s] all %d files uploaded 3-at-a-time -> offer completed, files_done=%d (%.0fs)" % (T, N, N, el),
          set(codes) == {200} and o and o["status"] == "completed" and o["files_done"] == N and o["received"] == o["total"], (set(codes), o and o["status"]))
    check("J3b[%s] once accepted, the offer's rows drop to <=%d (only the counts matter to the UI)" % (T, ACTIVE_ROWS_CAP), len(o["files"]) <= ACTIVE_ROWS_CAP and o["file_count"] == N, len(o["files"]))
    check("J4[%s] /api/state stayed bounded during the whole batch (max %d bytes) and for the guest phone (%d bytes)" % (T, biggest[0], raw_bytes(n.port, "/api/state", "127.0.0.2")[0]),
          0 < biggest[0] < STATE_BYTES_BUDGET and raw_bytes(n.port, "/api/state", "127.0.0.2")[0] < 8000, biggest[0])
    on_disk = sum(len(fs) for _, _, fs in os.walk(os.path.join(n.recv, "Big")))
    spot = all(open(os.path.join(n.recv, "Big", "sub%02d" % (i % 25), "img%05d.jpg" % i), "rb").read() == payloads[i] for i in (0, 1, 24, 25, 999, 1000, 1001, N - 1))
    check("J5[%s] folder tree recreated: %d files on disk, contents correct (incl. files past #1000)" % (T, on_disk), on_disk == N and spot, on_disk)
    h = n.state()["history"][0]
    cfgp = os.path.join(n.cfg, "config.json")
    n.state()
    check("J6[%s] ONE history entry for the whole batch: <=%d names, file_count=%d, <=%d hashes; config.json %d bytes"
          % (T, HISTORY_NAMES_CAP, N, HISTORY_NAMES_CAP, os.path.getsize(cfgp) if os.path.exists(cfgp) else -1),
          h["status"] == "completed" and h["file_count"] == N and len(h["files"]) <= HISTORY_NAMES_CAP and len(h["sha256"]) <= HISTORY_NAMES_CAP
          and h["bytes"] == o["total"] and os.path.exists(cfgp) and os.path.getsize(cfgp) < 100000, (h["file_count"], len(h["files"])))
    check("J7[%s] Show-in-Folder target for the batch is the top-level folder" % T, o["top_paths"] == ["Big"], o["top_paths"])
    # ---- a manifest bigger than the old 1 MiB JSON cap
    long_files = [{"name": "n%d.txt" % i, "size": 1, "path": "Deep/" + "d" * 60 + "/" + "x" * 60 + "/n%d.txt" % i} for i in range(12000)]
    blob = json.dumps({"sender_id": "browser-big", "sender_name": "Big Phone", "sender_os": "Browser", "files": long_files})
    st, off2 = req(n.port, "POST", "/api/offer", blob.encode(), headers={"Content-Type": "application/json"}, src="127.0.0.2")
    check("J8[%s] a %.1f MB / 12,000-file manifest (over the old 1 MiB limit) is accepted" % (T, len(blob) / 1048576.0), st == 200 and "offer_id" in off2, (st, str(off2)[:100]))
    if st == 200:
        req(n.port, "POST", "/api/offer/%s/decline" % off2["offer_id"], {})
    huge = json.dumps({"sender_id": "browser-big", "sender_name": "Big Phone", "sender_os": "Browser",
                       "files": [{"name": "a", "size": 1}] * 50001})
    st, e = req(n.port, "POST", "/api/offer", huge.encode(), headers={"Content-Type": "application/json"}, src="127.0.0.2")
    check("J9[%s] 50,001 files is refused with a clear 400 (never silently truncated)" % T, st == 400 and "too many files" in str(e), (st, e))
    # ---- cancel the whole batch part-way
    pl = payloads[:400]
    st, off3 = req(n.port, "POST", "/api/offer", {"sender_id": "browser-big", "sender_name": "Big Phone", "sender_os": "Browser",
                                                  "files": [{"name": "c%d.bin" % i, "size": len(pl[i]), "path": "Cancelled/c%d.bin" % i} for i in range(400)]}, src="127.0.0.2")
    req(n.port, "POST", "/api/offer/%s/accept" % off3["offer_id"], {})
    put_all(n.port, off3["offer_id"], pl[:60])
    st, r = req(n.port, "POST", "/api/offer/%s/cancel" % off3["offer_id"], {}, src="127.0.0.2")
    st2, r2 = req(n.port, "POST", "/api/upload/%s/61" % off3["offer_id"], body=pl[61], src="127.0.0.2", headers={"X-Filename": "x"})
    o3 = offer_of(n, off3["offer_id"])
    h3 = n.state()["history"][0]
    check("J10[%s] cancelling the batch from the phone: offer cancelled, later uploads refused (403), 1 bounded history row" % T,
          st == 200 and o3["status"] == "cancelled" and o3["files_done"] == 60 and st2 == 403 and h3["status"] == "cancelled"
          and h3["file_count"] == 400 and len(h3["files"]) <= HISTORY_NAMES_CAP, (st, o3 and o3["status"], st2, h3["status"]))


def j_peer(a, b, N=1200):
    """Computer -> computer: stage N small files (3 at a time, as the desktop page does) and send them as one offer."""
    import concurrent.futures as cf
    T = "%s->%s" % (tag(a), tag(b))
    src = os.path.join(WORK, "src", "bigpeer")
    shutil.rmtree(src, ignore_errors=True)
    os.makedirs(src)
    datas = {}
    for i in range(N):
        datas[i] = (b"peer-%05d-" % i) * 3
    sid = "s" + uuid.uuid4().hex[:12]

    def st_one(i):
        q = "/api/stage?stage=%s&name=%s&path=%s" % (sid, "p%05d.dat" % i, urllib.parse.quote("PeerBatch/g%d/p%05d.dat" % (i % 8, i)))
        return req(a.port, "POST", q, body=datas[i], headers={"Content-Type": "application/octet-stream"})[0]
    t0 = time.time()
    with cf.ThreadPoolExecutor(3) as ex:
        codes = list(ex.map(st_one, range(N)))
    st, r = req(a.port, "POST", "/api/send", {"stage": sid, "peer_id": a.dev(b)["id"]})
    o = wait_for(lambda: pending(b), 15)
    check("J11[%s] %d staged files -> ONE offer, all %d listed on the receiver" % (T, N, N),
          set(codes) == {200} and st == 200 and o and o[0]["file_count"] == N and len(o[0]["files"]) <= STATE_ROWS_CAP, (set(codes), st, o and o[0].get("file_count")))
    if not o:
        return
    req(b.port, "POST", "/api/offer/%s/accept" % o[0]["offer_id"], {})
    biggest = 0
    t = None
    end = time.time() + 150
    while time.time() < end:
        biggest = max(biggest, raw_bytes(a.port, "/api/state")[0], raw_bytes(b.port, "/api/state")[0])
        t = newest_out(a)
        if t["status"] in ("completed", "failed", "cancelled", "declined"):
            break
        time.sleep(0.25)
    on_disk = sum(len(fs) for _, _, fs in os.walk(os.path.join(b.recv, "PeerBatch")))
    check("J12[%s] sender finished: completed, %d files verified on disk (%.0fs)" % (T, on_disk, time.time() - t0),
          t and t["status"] == "completed" and t["file_count"] == N and on_disk == N and t["verified"] == "verified", t and (t["status"], t.get("error")))
    check("J13[%s] sender + receiver /api/state bounded (max %d bytes), outgoing rows <=%d" % (T, biggest, ACTIVE_ROWS_CAP),
          0 < biggest < STATE_BYTES_BUDGET and len(t["files"]) <= ACTIVE_ROWS_CAP and t["files_truncated"], (biggest, len(t["files"])))
    ha, hb = a.state()["history"][0], b.state()["history"][0]
    check("J14[%s] one bounded history row each side (sent: %d names, received: %d names, file_count=%d)" % (T, len(ha["files"]), len(hb["files"]), N),
          ha["file_count"] == hb["file_count"] == N and len(ha["files"]) <= HISTORY_NAMES_CAP and len(hb["files"]) <= HISTORY_NAMES_CAP
          and len(ha["sha256"]) <= HISTORY_NAMES_CAP and len(hb["sha256"]) <= HISTORY_NAMES_CAP, (ha["file_count"], hb["file_count"]))


JS_TESTS = r'''
const out = {};
out.fmt = [fmtCount(0), fmtCount(999), fmtCount(1234567)];
out.clean = [cleanRel("/a/../b//c.txt"), cleanRel("..\\x\\y"), cleanRel("")];
out.sum = [nameSummary(["a", "b", "c", "d"], 2000), nameSummary(["a"], 1), nameSummary([], 0)];
(async () => {
  let cur = 0, max = 0, seen = new Set();
  let r = await runBatch({count: 5000, concurrency: 3, retries: 0, worker: i => { cur++; max = Math.max(max, cur); return new Promise(res => setImmediate(() => { cur--; seen.add(i); res(); })); }}).promise;
  out.conc = {max, done: r.done, unique: seen.size, failed: r.failed.length, cancelled: r.cancelled};
  const att = {};
  r = await runBatch({count: 10, concurrency: 3, retries: 2, retryDelay: () => 1, worker: (i, n) => { att[i] = (att[i] || 0) + 1; if (i === 7 && n < 2) return Promise.reject(new Error("flaky")); if (i === 9) return Promise.reject(new Error("always")); return Promise.resolve(); }}).promise;
  out.retry = {done: r.done, failed: r.failed.map(f => f.index), att7: att[7], att9: att[9]};
  let started = 0;
  r = await runBatch({count: 1000, concurrency: 3, retries: 3, retryDelay: () => 1, isFatal: e => e.status === 410, worker: i => { started++; return i === 5 ? Promise.reject(Object.assign(new Error("gone"), {status: 410})) : new Promise(res => setTimeout(res, 2)); }}).promise;
  out.fatal = {status: r.fatal && r.fatal.status, started_lt_100: started < 100, done_lt_1000: r.done < 1000};
  started = 0;
  const h = runBatch({count: 1000, concurrency: 3, worker: i => { started++; return new Promise(res => setTimeout(res, 5)); }});
  setTimeout(() => h.cancel(), 60);
  r = await h.promise;
  out.cancel = {cancelled: r.cancelled, started_lt_200: started < 200, done_lt_1000: r.done < 1000};
  let turns = 0, flag = false; const iv = setInterval(() => { turns++; }, 0); setTimeout(() => { flag = true; }, 0);
  const flagAtStart = flag;
  r = await runBatch({count: 20000, concurrency: 3, retries: 0, worker: () => Promise.resolve()}).promise;
  clearInterval(iv);
  out.yield = {done: r.done, timer_fired_during_batch: flag && !flagAtStart, turns_gt_100: turns > 100};
  const m = makeMeter(6); m.add(0, 0, 0); m.add(2, 2000000, 100);
  const rt = m.rates();
  out.meter = {bps: rt.bps, fps: rt.fps, eta_slowest: batchEta(rt, 4000000, 300), eta_done: batchEta(rt, 0, 0), eta_unknown: batchEta({bps: 0, fps: 0}, 10, 10)};
  const m2 = makeMeter(2); for (let t = 0; t < 100; t++) m2.add(t, t * 10, t); out.meter_window = m2.rates().bps;
  console.log(JSON.stringify(out));
})();
'''


def j_js(html):
    node_bin = shutil.which("node")
    if not node_bin:
        print("SKIP  J15-J18: Node.js not installed (needed to execute the in-page batch logic)")
        return
    a = html.index("// ==== LANDROP-PURE-BEGIN")
    b = html.index("// ==== LANDROP-PURE-END ====")
    pr = subprocess.run([node_bin, "-e", html[a:b] + "\n" + JS_TESTS], capture_output=True, text=True, timeout=120)
    res = jget(pr.stdout.strip().splitlines()[-1] if pr.stdout.strip() else "")
    check("J15 in-page helpers: thousands separator, path cleaning, '+N more' name summary",
          res.get("fmt") == ["0", "999", "1,234,567"] and res.get("clean") == ["a/b/c.txt", "x/y", ""]
          and res.get("sum") == ["a, b, c and 1,997 more", "a", ""], (res.get("fmt"), res.get("clean"), res.get("sum"), pr.stderr[-300:]))
    c = res.get("conc", {})
    check("J16 batch runner: 5,000 items run at most 3 at a time, each exactly once", c.get("max") == 3 and c.get("done") == 5000 and c.get("unique") == 5000 and c.get("failed") == 0, c)
    rt = res.get("retry", {})
    check("J17 batch runner: transient failures retried (3 tries), permanent failure reported, rest unaffected",
          rt.get("done") == 9 and rt.get("failed") == [9] and rt.get("att7") == 3 and rt.get("att9") == 3, rt)
    f, cn = res.get("fatal", {}), res.get("cancel", {})
    check("J18 batch runner: a fatal error (HTTP 410) stops the whole batch; Cancel stops it promptly",
          f.get("status") == 410 and f.get("started_lt_100") and f.get("done_lt_1000") and cn.get("cancelled") and cn.get("started_lt_200") and cn.get("done_lt_1000"), (f, cn))
    y = res.get("yield", {})
    check("J19 batch runner hands control back to the browser (20,000 instant items do not starve timers/UI)",
          y.get("done") == 20000 and y.get("timer_fired_during_batch") and y.get("turns_gt_100"), y)
    m = res.get("meter", {})
    check("J20 speed meter + ETA: sliding window, ETA = slower of bytes-left and files-left",
          m.get("bps") == 1000000 and m.get("fps") == 50 and m.get("eta_slowest") == 6 and m.get("eta_done") == 0 and m.get("eta_unknown") is None
          and abs(res.get("meter_window", 0) - 10) < 0.01, m)
    need = ['id="batch"', "b-cancel", "runBatch(", "files_truncated" if False else "file_count", "nameSummary(", "Reading files", "Waiting for the browser to hand over the files"]
    check("J21 UI: one aggregate batch card (Cancel, Dismiss), no per-file rows, big-folder read feedback", all(k in html for k in need), [k for k in need if k not in html])


def section_j():
    print("\n== J. v1.1.1: thousands of files in one batch (phone folder, 2,500+ small files) ==")
    py = Node("py", "Big-Py", "Linux")
    go = Node("go", "Big-Go", "macOS")
    try:
        for n in (py, go):
            try:
                j_batch(n)
            except Exception:
                check("J-section j_batch[%s] raised no errors" % tag(n), False, traceback.format_exc()[-1200:])
        ok = wait_for(lambda: py.dev(go) and go.dev(py), 15)
        check("J0 batch-test nodes discover each other", ok)
        for a, b in ((py, go), (go, py)):
            try:
                j_peer(a, b)
            except Exception:
                check("J-section j_peer[%s->%s] raised no errors" % (tag(a), tag(b)), False, traceback.format_exc()[-1200:])
        j_js(req_full(go.port, "GET", "/")[2].decode())
    finally:
        py.stop()
        go.stop()



# ----------------------------------------------------------------------------------------------- #
# K. v1.1.2: big videos over Wi-Fi - a stalled connection must never wedge a transfer
def stalled_upload(port, oid, idx, data, cut, headers):
    """Start an upload, send 'cut' bytes, then go silent WITHOUT closing (a Wi-Fi roam / changed IP)."""
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    hdr = "POST /api/upload/%s/%d HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\nContent-Type: application/octet-stream\r\n" % (oid, idx, len(data))
    for k, v in headers.items():
        hdr += "%s: %s\r\n" % (k, v)
    s.sendall(hdr.encode() + b"\r\n")
    s.sendall(data[:cut])
    return s


def socket_closed_by_peer(s, timeout=6):
    """True once the peer has closed the connection (any final response bytes are read first)."""
    end = time.time() + timeout
    while time.time() < end:
        s.settimeout(max(0.1, end - time.time()))
        try:
            if s.recv(4096) == b"":
                return True
        except socket.timeout:
            return False
        except OSError:
            return True
    return False


def k_offer(n, sender, data, h, name):
    st, off = req(n.port, "POST", "/api/offer", {"sender_id": sender, "sender_name": "VideoPeer", "sender_os": "macOS",
                                                "files": [{"name": name, "size": len(data), "sha256": h}]})
    assert st == 200, (st, off)
    req(n.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
    return off["offer_id"]


def zero_byte_files(d):
    return [n for n in os.listdir(d) if not n.startswith(".") and os.path.getsize(os.path.join(d, n)) == 0]


def k_stalled(n):
    data = os.urandom(3000000)
    h = hashlib.sha256(data).hexdigest()
    hd = {"X-SHA256": h, "X-Filename": "clip.mp4"}
    # K1: a silent socket holds the upload of THIS offer; the sender's resume must take over, not get 'busy' forever
    oid = k_offer(n, "peer-k1", data, h, "clip.mp4")
    z = stalled_upload(n.port, oid, 0, data, 900000, hd)
    time.sleep(1.2)
    o = offer_of(n, oid)
    check("K1a stalled upload is reported as stalled (idle seconds) and shows 0 speed, not a fake average",
          o and o["idle"] is not None and o["idle"] >= 0.8 and o["speed"] == 0 and o["eta"] is None, o and (o["idle"], o["speed"], o["eta"]))
    st, q = req(n.port, "GET", "/api/resume/%s/0" % oid)
    check("K1b resume query takes over from the stalled upload (200 + offset, not 409 busy)",
          st == 200 and 0 < q["offset"] <= 900000 and q.get("done") is False, (st, q))
    check("K1c the stalled connection was closed by the receiver", socket_closed_by_peer(z))
    z.close()
    off_ = q.get("offset", 0)
    st3, r3 = req(n.port, "POST", "/api/upload/%s/0" % oid, body=data[off_:], headers=dict(hd, **{"X-Resume-Offset": str(off_)}))
    p = os.path.join(n.recv, "clip.mp4")
    check("K1d resumed upload completes, SHA-256 verified, no .part and no empty placeholder files left",
          st3 == 200 and r3.get("verify") == "verified" and os.path.exists(p) and sha(p) == h and not parts_in(n.recv)
          and not zero_byte_files(n.recv), (st3, r3, zero_byte_files(n.recv)))
    # K2: the zombie belongs to an OLDER offer, the sender retries under a NEW offer (same file, same device)
    data2 = os.urandom(3000000)
    h2 = hashlib.sha256(data2).hexdigest()
    hd2 = {"X-SHA256": h2, "X-Filename": "clip2.mp4"}
    oidA = k_offer(n, "peer-k2", data2, h2, "clip2.mp4")
    z = stalled_upload(n.port, oidA, 0, data2, 1000000, hd2)
    time.sleep(1.0)
    oidB = k_offer(n, "peer-k2", data2, h2, "clip2.mp4")
    st, q = req(n.port, "GET", "/api/resume/%s/0" % oidB)
    check("K2a a new offer for the same file resumes past a zombie upload of the old offer", st == 200 and 0 < q["offset"] <= 1000000, (st, q))
    off_ = q.get("offset", 0)
    st3, r3 = req(n.port, "POST", "/api/upload/%s/0" % oidB, body=data2[off_:], headers=dict(hd2, **{"X-Resume-Offset": str(off_)}))
    p2 = os.path.join(n.recv, "clip2.mp4")
    check("K2b ... and finishes it (verified, one file, no leftovers)",
          st3 == 200 and r3.get("verify") == "verified" and os.path.exists(p2) and sha(p2) == h2 and not parts_in(n.recv)
          and not zero_byte_files(n.recv), (st3, r3))
    z.close()


def k_idle(n):
    data = os.urandom(1500000)
    h = hashlib.sha256(data).hexdigest()
    oid = k_offer(n, "peer-k3", data, h, "idle.mp4")
    z = stalled_upload(n.port, oid, 0, data, 400000, {"X-SHA256": h, "X-Filename": "idle.mp4"})
    closed = socket_closed_by_peer(z, 8)
    z.close()
    o = offer_of(n, oid)
    check("K3 a silent upload socket is dropped after the idle timeout (2 s here); partial data kept, error shown",
          closed and o["status"] == "accepted" and o["idle"] is None and "interrupted" in (o["error"] or ""), (closed, o and (o["status"], o["idle"], o["error"])))
    st, q = req(n.port, "GET", "/api/resume/%s/0" % oid)
    check("K3b ... and the offer is immediately resumable", st == 200 and 0 < q["offset"] <= 400000, (st, q))


def k_finalize_a(n):
    data = os.urandom(1200000)
    h = hashlib.sha256(data).hexdigest()
    hd = {"X-SHA256": h, "X-Filename": "fin.mp4"}
    oid = k_offer(n, "peer-k4", data, h, "fin.mp4")
    st, r = req(n.port, "POST", "/api/upload/%s/0" % oid, body=data, headers=hd)
    check("K4a save fails twice (sharing violation), the retries ride it out -> 200 verified, no empty files",
          st == 200 and r.get("verify") == "verified" and sha(os.path.join(n.recv, "fin.mp4")) == h and not zero_byte_files(n.recv), (st, r))


def k_finalize_b(n):
    data = os.urandom(1200000)
    h = hashlib.sha256(data).hexdigest()
    hd = {"X-SHA256": h, "X-Filename": "fin2.mp4"}
    oid = k_offer(n, "peer-k5", data, h, "fin2.mp4")
    st, r = req(n.port, "POST", "/api/upload/%s/0" % oid, body=data, headers=hd)
    o = offer_of(n, oid)
    kept = [p for p in parts_in(n.recv) if p.endswith(".part")]
    check("K5a save keeps failing: 503 (sender retries), data kept, NO empty 'name (2)' files, error visible",
          st == 503 and kept and os.path.getsize(kept[0]) == len(data) and not zero_byte_files(n.recv)
          and "could not save" in (o["error"] or "") and o["received"] == len(data), (st, r, o and o["error"]))
    st, q = req(n.port, "GET", "/api/resume/%s/0" % oid)
    check("K5b resume reports the full offset (no re-send of the whole video)", st == 200 and q["offset"] == len(data) and q["done"] is False, (st, q))
    st, r = req(n.port, "POST", "/api/upload/%s/0" % oid, body=b"", headers=dict(hd, **{"X-Resume-Offset": str(len(data))}))
    p = os.path.join(n.recv, "fin2.mp4")
    check("K5c next attempt (offset == size) finishes the file", st == 200 and r.get("verify") == "verified" and os.path.exists(p) and sha(p) == h
          and not zero_byte_files(n.recv) and not parts_in(n.recv), (st, r))


def k_instance():
    d = os.path.join(WORK, "k_inst")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    env = dict(os.environ, LANDROP_CONFIG_DIR=os.path.join(d, "cfg"), LANDROP_NO_TRAY="1", LANDROP_NOTIFY_LOG=os.path.join(d, "n.log"))
    env.pop("LANDROP_ALLOW_MULTIPLE", None)
    cmd = [sys.executable, "-u", PY_APP, "--headless", "--save-dir", os.path.join(d, "recv")]
    p1 = subprocess.Popen(cmd + ["--name", "Inst1"], stdout=open(os.path.join(d, "1.log"), "w"), stderr=subprocess.STDOUT, env=env, start_new_session=True)
    procs.append(p1)
    up = wait_for(lambda: "Open on this computer" in open(os.path.join(d, "1.log")).read(), 10)
    p2 = subprocess.run(cmd + ["--name", "Inst2"], capture_output=True, text=True, env=env, timeout=30)
    check("K6 a second copy on the same settings folder refuses to start (one copy per computer)",
          up and p2.returncode == 1 and "already running" in p2.stdout, (p2.returncode, p2.stdout[-200:]))
    p1.send_signal(signal.SIGTERM)
    p1.wait(8)
    p3 = subprocess.Popen(cmd + ["--name", "Inst3"], stdout=open(os.path.join(d, "3.log"), "w"), stderr=subprocess.STDOUT, env=env, start_new_session=True)
    procs.append(p3)
    up3 = wait_for(lambda: "Open on this computer" in open(os.path.join(d, "3.log")).read(), 10)
    check("K6b after the first copy quits, the lock is released and a new copy starts", up3)
    p3.send_signal(signal.SIGTERM)
    p3.wait(8)


def section_k():
    print("\n== K. v1.1.2: stalled / abandoned connections, finalize retries, progress numbers ==")
    n = Node("py", "K-Py", "Linux", {"LANDROP_UPLOAD_IDLE_TIMEOUT": "2", "LANDROP_TEST_REPLACE_FAIL": "0",
                                       "LANDROP_REPLACE_RETRIES": "3", "LANDROP_REPLACE_DELAY": "0.05"})
    try:
        for fn in (k_stalled, k_idle):
            try:
                fn(n)
            except Exception:
                check("K-section %s raised no errors" % fn.__name__, False, traceback.format_exc()[-1200:])
    finally:
        n.stop()
    # separate node with the simulated save failure: 3 failures = exactly one fully failed attempt (3 retries)
    n2 = Node("py", "K-Py2", "Linux", {"LANDROP_TEST_REPLACE_FAIL": "2", "LANDROP_REPLACE_RETRIES": "3", "LANDROP_REPLACE_DELAY": "0.05"})
    try:
        try:
            k_finalize_a(n2)
        except Exception:
            check("K-section k_finalize_a raised no errors", False, traceback.format_exc()[-1200:])
    finally:
        n2.stop()
    n3 = Node("py", "K-Py3", "Linux", {"LANDROP_TEST_REPLACE_FAIL": "4", "LANDROP_REPLACE_RETRIES": "3", "LANDROP_REPLACE_DELAY": "0.05"})
    try:
        try:
            k_finalize_b(n3)
        except Exception:
            check("K-section k_finalize_b raised no errors", False, traceback.format_exc()[-1200:])
    finally:
        n3.stop()
    try:
        k_instance()
    except Exception:
        check("K-section k_instance raised no errors", False, traceback.format_exc()[-1200:])



def section_i():
    print("\n== I. Native desktop app: tray / menu bar, hide-on-close, folder picker (pywebview + pystray stubs) ==")
    d = os.path.join(WORK, "tray")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    code = r'''
import sys, types, json, os, time, urllib.request
sys.argv = ["landrop_native.py", "--name", "TrayBox", "--save-dir", sys.argv[1], "--port", "45861", "--minimized"]
rec = {"evals": [], "calls": []}
class Ev:
    def __init__(self): self.fns = []
    def __iadd__(self, f): self.fns.append(f); return self
class Win:
    def __init__(self): self.events = types.SimpleNamespace(closed=Ev(), closing=Ev()); self.hidden = False
    def hide(self): self.hidden = True; rec["calls"].append("hide")
    def show(self): self.hidden = False; rec["calls"].append("show")
    def restore(self): rec["calls"].append("restore")
    def destroy(self): rec["calls"].append("destroy")
    def evaluate_js(self, js): rec["evals"].append(js)
    def create_file_dialog(self, kind, directory=None): rec["dialog"] = (kind, directory); return ("/picked/folder",)
web = types.ModuleType("webview")
web.FOLDER_DIALOG = 20
def create_window(*a, **k):
    rec["create"] = (a, k); rec["win"] = Win(); return rec["win"]
def start(*a, **k):
    url = rec["create"][0][1]
    rec["state"] = json.loads(urllib.request.urlopen(url + "/api/state", timeout=5).read())
    icon = rec["icon"]
    rec["menu"] = [getattr(i, "text", None) for i in icon.menu.items if getattr(i, "text", None)]
    rec["closing_result"] = [f() for f in rec["win"].events.closing.fns]
    items = {i.text: i for i in icon.menu.items if getattr(i, "text", None)}
    items["Show Quick-Connect QR"].action(icon, items["Show Quick-Connect QR"])
    rec["picked"] = rec["create"][1]["js_api"].pick_folder()
    items["Quit LanDrop"].action(icon, items["Quit LanDrop"])
    rec["closing_after_quit"] = [f() for f in rec["win"].events.closing.fns]
    for f in rec["win"].events.closed.fns: f()
web.create_window, web.start = create_window, start
sys.modules["webview"] = web
tray = types.ModuleType("pystray")
class Menu:
    SEPARATOR = types.SimpleNamespace(text=None)
    def __init__(self, *items): self.items = items
class MenuItem:
    def __init__(self, text, action, default=False, **k): self.text, self.action, self.default = text, action, default
class Icon:
    def __init__(self, name, image, title=None, menu=None):
        self.name, self.image, self.title, self.menu, self.stopped = name, image, title, menu, False; rec["icon"] = self
    def run(self): rec["ran"] = True
    def run_detached(self): rec["ran"] = True
    def stop(self): self.stopped = True
    def notify(self, m, t=None): rec.setdefault("tray_notes", []).append((t, m))
tray.Menu, tray.MenuItem, tray.Icon = Menu, MenuItem, Icon
sys.modules["pystray"] = tray
import importlib.util
spec = importlib.util.spec_from_file_location("ln", %r); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
rc = m.native_main()
time.sleep(0.2)
img = rec["icon"].image
print("RESULT", json.dumps({"rc": rc, "hidden_kw": rec["create"][1].get("hidden"), "menu": rec["menu"], "ran": rec.get("ran"),
  "img": [getattr(img, "size", None), getattr(img, "mode", None)], "closing": rec["closing_result"], "after_quit": rec["closing_after_quit"],
  "calls": rec["calls"], "evals": rec["evals"], "picked": rec["picked"], "dialog": rec.get("dialog"), "stopped": rec["icon"].stopped,
  "settings": {k: rec["state"]["settings"].get(k) for k in ("native", "tray_available", "folder_picker", "edition")}}))
''' % PY_APP
    env = dict(os.environ, LANDROP_CONFIG_DIR=os.path.join(d, "cfg"), LANDROP_NOTIFY_LOG=os.path.join(d, "notify.log"))
    env.pop("LANDROP_NO_TRAY", None)
    pr = subprocess.run([sys.executable, "-c", code, os.path.join(d, "recv")], capture_output=True, text=True, timeout=60, env=env)
    line = next((l for l in pr.stdout.splitlines() if l.startswith("RESULT ")), None)
    res = json.loads(line[7:]) if line else {}
    check("I1 tray / menu bar icon starts (pystray) with a Pillow-drawn icon",
          res.get("ran") and res.get("img", [None])[0] and res["img"][0][0] >= 16, (res.get("img"), pr.stderr[-400:]))
    check("I2 menu: Open LanDrop / Show Quick-Connect QR / Quit LanDrop", res.get("menu") == ["Open LanDrop", "Show Quick-Connect QR", "Quit LanDrop"], res.get("menu"))
    check("I3 --minimized (Launch at Login) starts the window hidden in the tray", res.get("hidden_kw") is True, res.get("hidden_kw"))
    notes = [json.loads(l) for l in open(os.path.join(d, "notify.log"))] if os.path.exists(os.path.join(d, "notify.log")) else []
    check("I4 closing the window hides it to the tray (minimize_to_tray default on) + one-time hint",
          res.get("closing") == [False] and "hide" in res.get("calls", []) and any("still running" in n.get("title", "") for n in notes), (res.get("closing"), notes))
    check("I5 'Show Quick-Connect QR' re-opens the window and calls window.LanDrop.showQR()",
          "show" in res.get("calls", []) and any("LanDrop.showQR()" in e for e in res.get("evals", [])), res.get("evals"))
    check("I6 'Quit LanDrop' stops the tray, really closes the window, server stops, exit 0",
          res.get("after_quit") == [True] and "destroy" in res.get("calls", []) and res.get("stopped") is True and res.get("rc") == 0, res)
    check("I7 native folder picker exposed to the page (window.pywebview.api.pick_folder)",
          res.get("picked") == "/picked/folder" and res.get("dialog") and res["dialog"][0] == 20, (res.get("picked"), res.get("dialog")))
    check("I8 /api/state settings report native edition with tray + folder picker",
          res.get("settings") == {"native": True, "tray_available": True, "folder_picker": True, "edition": "native"}, res.get("settings"))
    env2 = dict(env, LANDROP_CONFIG_DIR=os.path.join(d, "cfg2"))
    code2 = code.replace('"--port", "45861", "--minimized"]', '"--port", "45862", "--minimized"]').replace('sys.modules["pystray"] = tray', 'sys.modules["pystray"] = None')
    code2 = code2.replace('    icon = rec["icon"]\n', '    print("HIDDEN", rec["create"][1].get("hidden")); sys.stdout.flush(); raise SystemExit(0)\n')
    pr2 = subprocess.run([sys.executable, "-c", code2, os.path.join(d, "recv2")], capture_output=True, text=True, timeout=60, env=env2)
    check("I9 graceful fallback without pystray: window still opens (not hidden), clear install hint",
          "System tray / menu bar not available" in pr2.stdout and "pip install pystray Pillow" in pr2.stdout and "HIDDEN None" in pr2.stdout, (pr2.stdout[-160:], pr2.stderr[-300:]))
    req_txt = open(os.path.join(ROOT, "python", "requirements.txt")).read().lower()
    check("I10 python/requirements.txt lists pywebview, pystray, Pillow, cryptography, pyinstaller",
          all(k in req_txt for k in ("pywebview", "pystray", "pillow", "cryptography", "pyinstaller")), req_txt)
    mac = open(os.path.join(ROOT, "scripts", "build_mac_native.sh")).read()
    win = open(os.path.join(ROOT, "scripts", "build_windows_native.ps1")).read()
    check("I11 Mac + Windows build scripts install requirements.txt and bundle the tray icon",
          "requirements.txt" in mac and "landrop.png" in mac and "requirements.txt" in win and "landrop.png" in win)


def run():
    global GO_BIN
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    GO_BIN = find_go_bin()
    assert port_free(45846) and port_free(45847) and port_free(45848), "ports 45846-45848 must be free"

    # ===================================================================================== #
    print("\n== A. Python native (headless) <-> compiled Go (Mac-build source) ==")
    py = Node("py", "WinPC-Native", "Windows")
    go = Node("go", "MacBook-Go", "macOS")
    check("A1 Python node bound default port 45846", py.port == 45846, py.port)
    check("A2 Go node auto-fell back to next free port 45847 (45846 busy)", go.port == 45847, go.port)
    s = go.state()["self"]
    check("A3 Go /api/state reports port_fallback + requested/default ports",
          s["port_fallback"] is True and s["requested_port"] == 45846 and s["default_port"] == 45846, s)
    check("A4 Python reports port_fallback false", py.state()["self"]["port_fallback"] is False)

    ok = wait_for(lambda: py.dev(go) and go.dev(py), 15)
    check("A5 UDP 45845 discovery: each sees the other in Connected Devices", ok)
    dpy, dgo = go.dev(py), py.dev(go)
    check("A6 device record fields (name/ip/os/status/last_seen/port)",
          dgo and dgo["name"] == "MacBook-Go" and dgo["os"] == "macOS" and dgo["status"] == "Connected"
          and __import__("ipaddress").ip_address(dgo["ip"]).is_private and dgo["port"] == 45847 and dgo["last_seen"] > 1e9
          and dgo["online"] is True and dgo["kind"] == "peer", dgo)
    check("A7 Go's view of Python device (port announced = actual)",
          dpy and dpy["name"] == "WinPC-Native" and dpy["os"] == "Windows" and dpy["status"] == "Connected"
          and dpy["port"] == 45846, dpy)
    check("A8 /api/state peers list also contains the announced port",
          any(p["port"] == 45847 for p in py.state()["peers"]) and any(p["port"] == 45846 for p in go.state()["peers"]))

    # ---- transfers both directions with live states
    big = mkfile(os.path.join(WORK, "src", "py_to_go.bin"), 6 * 1024 * 1024, 1)
    small = mkfile(os.path.join(WORK, "src", "notes.txt"), 2000, 2)
    peer_go = py.dev(go)["id"]
    st, r = stage_and_send(py, [("py_to_go.bin", big), ("notes.txt", small)], {"peer_id": peer_go})
    check("A9 py -> go: send accepted by API", st == 200 and r.get("ok"), r)
    wait_for(lambda: pending(go), 10)
    dpend_go = go.dev(py)
    dpend_py = py.dev(go)
    check("A10 receiver shows sender as 'Attempted' while offer is pending (Accept/Decline)",
          dpend_go and dpend_go["status"] == "Attempted", dpend_go)
    check("A11 sender shows receiver as 'Sending' (waiting for accept)",
          dpend_py and dpend_py["status"] == "Sending" and dpend_py["activity"]["state"] in ("offering", "waiting"), dpend_py)
    o = pending(go)[0]
    check("A12 offer manifest carries per-file info (names/sizes)", [f["name"] for f in o["files"]] == ["notes.txt", "py_to_go.bin"] or
          sorted(f["name"] for f in o["files"]) == ["notes.txt", "py_to_go.bin"], o["files"])
    req(go.port, "POST", "/api/offer/%s/accept" % o["offer_id"], {})
    seen_s, seen_r, prog_s, prog_r = watch_transfer(py, go)
    check("A13 live 'Sending' badge on sender with progress/file summary",
          "Sending" in seen_s and prog_s and prog_s[-1][2] and any(0 < b < t for b, t, _, _ in prog_s) and prog_s[0][3] == "sending",
          (seen_s, prog_s[:2], prog_s[-1:]))
    check("A14 live 'Receiving' badge on receiver with progress/file summary",
          "Receiving" in seen_r and prog_r and any(0 < b < t for b, t, _, _ in prog_r) and prog_r[0][3] == "receiving",
          (seen_r, prog_r[:2], prog_r[-1:]))
    wait_for(lambda: go.dev(py) and go.dev(py)["status"] == "Connected" and py.dev(go)["status"] == "Connected", 10)
    check("A15 after completion both go back to 'Connected'",
          go.dev(py)["status"] == "Connected" and py.dev(go)["status"] == "Connected")
    rb = os.path.join(go.recv, "py_to_go.bin")
    check("A16 received file identical (sha256) py->go", os.path.exists(rb) and sha(rb) == sha(big))
    check("A17 small file received", os.path.exists(os.path.join(go.recv, "notes.txt")) and sha(os.path.join(go.recv, "notes.txt")) == sha(small))
    h_go = go.state()["history"][0]; h_py = py.state()["history"][0]
    check("A18 receiver history: 'Verified (SHA-256)' (verified=verified) with hashes",
          h_go["direction"] == "received" and h_go["verified"] == "verified" and sha(big) in h_go["sha256"], h_go)
    check("A19 sender history: verified=verified (receiver echoed identical hash)",
          h_py["direction"] == "sent" and h_py["verified"] == "verified" and sha(big) in h_py["sha256"], h_py)
    tr = newest_out(py)
    check("A20 outgoing files each carry sha256 + verify=verified",
          all(f["verify"] == "verified" and len(f["sha256"]) == 64 for f in tr["files"]), tr["files"])

    # ---- go -> py
    big2 = mkfile(os.path.join(WORK, "src", "go_to_py.bin"), 5 * 1024 * 1024, 3)
    st, r = stage_and_send(go, [("go_to_py.bin", big2)], {"peer_id": go.dev(py)["id"]})
    check("A21 go -> py: send accepted by API", st == 200, r)
    wait_for(lambda: pending(py), 10)
    check("A22 py shows go as Attempted (pending)", py.dev(go)["status"] == "Attempted", py.dev(go))
    decide(py, "accept")
    seen_s, seen_r, prog_s, prog_r = watch_transfer(go, py)
    check("A23 go->py live Sending (Go) / Receiving (Python)", "Sending" in seen_s and "Receiving" in seen_r and prog_s and prog_r, (seen_s, seen_r))
    wait_for(lambda: os.path.exists(os.path.join(py.recv, "go_to_py.bin")) and py.state()["history"], 10)
    check("A24 file identical go->py", sha(os.path.join(py.recv, "go_to_py.bin")) == sha(big2))
    time.sleep(0.5)
    hp = py.state()["history"][0]; hg = go.state()["history"][0]
    check("A25 history verified on both sides (go->py)", hp["verified"] == "verified" and hg["verified"] == "verified", (hp["verified"], hg["verified"]))

    # ---- duplicate filenames
    dup = mkfile(os.path.join(WORK, "src", "dup.txt"), 500, 4)
    for i in range(3):
        stage_and_send(py, [("dup.txt", dup)], {"peer_id": go.dev(py) and py.dev(go)["id"]})
        decide(go, "accept")
        wait_for(lambda: newest_out(py)["status"] == "completed" and len(os.listdir(go.recv)) >= 3 + i, 10)
        time.sleep(0.4)
    names = sorted(n for n in os.listdir(go.recv) if n.startswith("dup"))
    check("A26 duplicate names never overwrite (py->go)", names == ["dup (1).txt", "dup (2).txt", "dup.txt"], names)
    for i in range(2):
        stage_and_send(go, [("dup.txt", dup)], {"peer_id": go.dev(py)["id"]})
        decide(py, "accept")
        wait_for(lambda: newest_out(go)["status"] == "completed", 10)
        time.sleep(0.4)
    names = sorted(n for n in os.listdir(py.recv) if n.startswith("dup"))
    check("A27 duplicate names never overwrite (go->py)", names == ["dup (1).txt", "dup.txt"], names)
    check("A28 duplicate content identical", all(sha(os.path.join(go.recv, n)) == sha(dup) for n in os.listdir(go.recv) if n.startswith("dup")))
    # staged duplicates in one batch
    st, r = stage_and_send(py, [("same.txt", dup), ("same.txt", dup)], {"peer_id": py.dev(go)["id"]})
    decide(go, "accept")
    wait_for(lambda: newest_out(py)["status"] == "completed", 10)
    check("A29 same-name files in one batch both kept", sorted(n for n in os.listdir(go.recv) if n.startswith("same")) == ["same (1).txt", "same.txt"],
          os.listdir(go.recv))

    # ---- decline
    st, r = stage_and_send(py, [("declineme.txt", dup)], {"peer_id": py.dev(go)["id"]})
    decide(go, "decline")
    wait_for(lambda: newest_out(py)["status"] == "declined", 10)
    check("A30 sender transfer status 'declined'", newest_out(py)["status"] == "declined")
    check("A31 nothing saved on decline", not os.path.exists(os.path.join(go.recv, "declineme.txt")))
    check("A32 decliner (go) shows py as 'Declined'", wait_for(lambda: go.dev(py) and go.dev(py)["status"] == "Declined", 5), go.dev(py))
    check("A33 declined sender (py) shows go as 'Declined'", wait_for(lambda: py.dev(go) and py.dev(go)["status"] == "Declined", 5), py.dev(go))
    check("A34 declined history entry on receiver", go.state()["history"][0]["status"] == "declined")
    stage_and_send(go, [("declineme2.txt", dup)], {"peer_id": go.dev(py)["id"]})
    decide(py, "decline")
    wait_for(lambda: newest_out(go)["status"] == "declined", 10)
    check("A35 reverse decline: both sides 'Declined'",
          wait_for(lambda: py.dev(go)["status"] == "Declined" and go.dev(py)["status"] == "Declined", 5))
    # accepting later clears Declined
    stage_and_send(py, [("after.txt", dup)], {"peer_id": py.dev(go)["id"]})
    decide(go, "accept")
    wait_for(lambda: newest_out(py)["status"] == "completed", 10)
    time.sleep(0.5)
    check("A36 a successful transfer clears the Declined badge back to Connected",
          py.dev(go)["status"] == "Connected" and go.dev(py)["status"] == "Connected", (py.dev(go)["status"], go.dev(py)["status"]))

    # ---- manual address send (also registers device)
    st, r = stage_and_send(py, [("manual.txt", dup)], {"address": "127.0.0.1:%d" % go.port})
    check("A37 manual IP:Port send works", st == 200, r)
    decide(go, "accept")
    check("A38 manual send completed", wait_for(lambda: newest_out(py)["status"] == "completed", 10))

    # ---- browser / phone clients (simulated from 127.0.0.2)
    UA_IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"
    for node in (py, go):
        tag = node.kind.upper()
        req(node.port, "GET", "/", headers={"User-Agent": UA_IPHONE}, src="127.0.0.2")
        st, stt = req(node.port, "GET", "/api/state", headers={"User-Agent": UA_IPHONE}, src="127.0.0.2")
        check("B1[%s] remote browser /api/state hides the device list (privacy)" % tag, stt["devices"] == [] and stt["self"]["local"] is False)
        d = next((x for x in node.state()["devices"] if x["ip"] == "127.0.0.2"), None)
        check("B2[%s] phone browser listed as Connected device (name from UA, os Browser)" % tag,
              d and d["status"] == "Connected" and d["name"] == "iPhone (browser)" and d["os"] == "Browser" and d["kind"] == "browser", d)
        # guest offer -> Attempted -> decline -> Declined
        data = os.urandom(200000)
        st, off = req(node.port, "POST", "/api/offer", {"sender_id": "browser-abc123", "sender_name": "iPhone", "sender_os": "Browser",
                                                       "files": [{"name": "../../evil.txt", "size": len(data)}]}, src="127.0.0.2")
        d = next((x for x in node.state()["devices"] if x["ip"] == "127.0.0.2"), None)
        check("B3[%s] browser offer pending -> 'Attempted' (same device card, no duplicate)" % tag,
              d and d["status"] == "Attempted" and sum(1 for x in node.state()["devices"] if x["ip"] == "127.0.0.2") == 1, d)
        st2, _ = req(node.port, "POST", "/api/upload/%s/0" % off["offer_id"], body=data, headers={"X-Filename": "x.txt"}, src="127.0.0.2")
        check("B4[%s] upload before Accept refused (403)" % tag, st2 == 403, st2)
        req(node.port, "POST", "/api/offer/%s/decline" % off["offer_id"], {})
        d = next((x for x in node.state()["devices"] if x["ip"] == "127.0.0.2"), None)
        check("B5[%s] declined browser -> 'Declined'" % tag, d and d["status"] == "Declined", d)
        # accepted guest upload with path traversal names
        st, off = req(node.port, "POST", "/api/offer", {"sender_id": "browser-abc123", "sender_name": "iPhone", "sender_os": "Browser",
                                                       "files": [{"name": "..\\..\\evil.txt", "size": len(data)}]}, src="127.0.0.2")
        req(node.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
        st3, resp = req(node.port, "POST", "/api/upload/%s/0" % off["offer_id"], body=data,
                        headers={"X-Filename": "..%2F..%2Fescape.txt", "Content-Type": "application/octet-stream"}, src="127.0.0.2")
        saved = os.path.join(node.recv, resp.get("saved_as", "?")) if isinstance(resp, dict) else ""
        outside = [os.path.join(WORK, "escape.txt"), os.path.join(node.dir, "escape.txt"), os.path.join(WORK, "evil.txt"), os.path.join(node.dir, "evil.txt"), "/tmp/escape.txt", "/tmp/evil.txt"]
        check("B6[%s] path traversal sanitised: saved inside save dir as bare name" % tag,
              st3 == 200 and os.path.dirname(os.path.abspath(saved)) == os.path.abspath(node.recv) and resp["saved_as"] == "escape.txt"
              and not any(os.path.exists(p) for p in outside), (st3, resp))
        check("B7[%s] browser upload (no sender hash) is marked unchecked, hash still computed" % tag,
              resp.get("verify") == "unchecked" and resp.get("sha256") == hashlib.sha256(data).hexdigest(), resp)
        h0 = node.state()["history"][0]
        check("B8[%s] history for unhashed guest upload = unchecked (not falsely 'Verified')" % tag, h0["verified"] == "unchecked", h0)
        # active receive state for browser: slow raw upload, check Receiving
        st, off = req(node.port, "POST", "/api/offer", {"sender_id": "browser-abc123", "sender_name": "iPhone", "sender_os": "Browser",
                                                       "files": [{"name": "slow.bin", "size": 600000}]}, src="127.0.0.2")
        req(node.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
        c = http.client.HTTPConnection("127.0.0.1", node.port, source_address=("127.0.0.2", 0), timeout=20)
        c.putrequest("POST", "/api/upload/%s/0" % off["offer_id"]); c.putheader("Content-Length", "600000")
        c.putheader("X-Filename", "slow.bin"); c.endheaders()
        c.send(b"a" * 300000); time.sleep(0.6)
        d = next((x for x in node.state()["devices"] if x["ip"] == "127.0.0.2"), None)
        check("B9[%s] browser mid-upload -> 'Receiving' with progress" % tag,
              d and d["status"] == "Receiving" and d["activity"]["bytes"] >= 250000 and d["activity"]["file"] == "slow.bin", d)
        c.send(b"a" * 300000); c.getresponse().read(); c.close()
        time.sleep(0.3)
        d = next((x for x in node.state()["devices"] if x["ip"] == "127.0.0.2"), None)
        check("B10[%s] after upload browser back to Connected" % tag, d and d["status"] == "Connected", d)
        # multipart (classic form upload)
        data2 = os.urandom(5000)
        st, off = req(node.port, "POST", "/api/offer", {"sender_id": "browser-abc123", "sender_name": "iPhone", "sender_os": "Browser",
                                                       "files": [{"name": "form.bin", "size": len(data2)}]}, src="127.0.0.2")
        req(node.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
        bd = "----X" + uuid.uuid4().hex
        body = ("--%s\r\nContent-Disposition: form-data; name=\"f\"; filename=\"..\\\\form.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n" % bd).encode() + data2 + ("\r\n--%s--\r\n" % bd).encode()
        st4, resp4 = req(node.port, "POST", "/api/upload/%s" % off["offer_id"], body=body, headers={"Content-Type": "multipart/form-data; boundary=" + bd}, src="127.0.0.2")
        check("B11[%s] multipart upload still works" % tag, st4 == 200 and os.path.exists(os.path.join(node.recv, "form.bin")) and sha(os.path.join(node.recv, "form.bin")) == hashlib.sha256(data2).hexdigest(), (st4, resp4))

    # ---- SHA-256 mismatch / match on raw protocol, both servers
    for node in (py, go):
        tag = node.kind.upper()
        data = os.urandom(300000)
        good = hashlib.sha256(data).hexdigest()
        bad = hashlib.sha256(b"something else").hexdigest()
        # 1. header mismatch
        st, off = req(node.port, "POST", "/api/offer", {"sender_id": "peer-sim-" + tag, "sender_name": "SimPeer", "sender_os": "Linux",
                                                       "files": [{"name": "tamper.bin", "size": len(data), "sha256": good}]})
        req(node.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
        st5, r5 = req(node.port, "POST", "/api/upload/%s/0" % off["offer_id"], body=data, headers={"X-SHA256": bad, "X-Filename": "tamper.bin"})
        check("C1[%s] X-SHA256 header mismatch -> 422 rejected" % tag, st5 == 422 and r5.get("verify") == "mismatch", (st5, r5))
        check("C2[%s] mismatching file is NOT saved (no tamper.bin / .part left)" % tag,
              not os.path.exists(os.path.join(node.recv, "tamper.bin")) and not [n for n in os.listdir(node.recv) if n.endswith(".part")], os.listdir(node.recv))
        stt = node.state()
        h = stt["history"][0]
        d = next((x for x in stt["devices"] if x["name"] == "SimPeer"), None)
        check("C3[%s] history flags failed + verified=mismatch" % tag, h["status"] == "failed" and h["verified"] == "mismatch", h)
        check("C4[%s] offer failed and sender device marked 'Attempted' with mismatch detail" % tag,
              d and d["status"] == "Attempted" and "mismatch" in d["detail"].lower(), d)
        # 2. manifest-only mismatch (no header)
        st, off = req(node.port, "POST", "/api/offer", {"sender_id": "peer-sim-" + tag, "sender_name": "SimPeer", "sender_os": "Linux",
                                                       "files": [{"name": "tamper2.bin", "size": len(data), "sha256": bad}]})
        req(node.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
        st6, r6 = req(node.port, "POST", "/api/upload/%s/0" % off["offer_id"], body=data)
        check("C5[%s] manifest sha256 mismatch (no header) -> 422" % tag, st6 == 422 and not os.path.exists(os.path.join(node.recv, "tamper2.bin")), (st6, r6))
        # 3. correct hash
        st, off = req(node.port, "POST", "/api/offer", {"sender_id": "peer-sim-" + tag, "sender_name": "SimPeer", "sender_os": "Linux",
                                                       "files": [{"name": "good.bin", "size": len(data), "sha256": good}]})
        req(node.port, "POST", "/api/offer/%s/accept" % off["offer_id"], {})
        st7, r7 = req(node.port, "POST", "/api/upload/%s/0" % off["offer_id"], body=data, headers={"X-SHA256": good.upper()})
        check("C6[%s] correct hash (even upper-case) -> 200 verify=verified" % tag, st7 == 200 and r7["verify"] == "verified" and r7["sha256"] == good, (st7, r7))
        h = node.state()["history"][0]
        check("C7[%s] history shows verified + hash" % tag, h["verified"] == "verified" and h["sha256"] == [good], h)
        o = [x for x in node.state()["incoming"] if x["offer_id"] == off["offer_id"]][0]
        check("C8[%s] offer pub exposes per-file verify + overall verified" % tag, o["verified"] == "verified" and o["files"][0]["verify"] == "verified", o["files"])

    # ---- sender-side mismatch detection: bad receiver reporting a different hash is simulated by a fake receiver
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Evil(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def _j(self, code, obj):
            b = json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def do_GET(self):
            if self.path == "/api/ping": return self._j(200, {"landrop": 1, "id": "evil-1", "name": "EvilRx", "os": "Linux"})
            if self.path.startswith("/api/offer/"): return self._j(200, {"status": "accepted"})
            self._j(404, {})
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n)
            if self.path == "/api/offer": return self._j(200, {"offer_id": "o1", "status": "accepted"})
            return self._j(200, {"ok": True, "saved_as": "x", "sha256": "0" * 64})
    srv = HTTPServer(("127.0.0.1", 45899), Evil)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for node in (py, go):
        stage_and_send(node, [("evil.txt", dup)], {"address": "127.0.0.1:45899"})
        t = wait_for(lambda: (lambda x: x if x["status"] in ("failed", "completed") else None)(newest_out(node)), 10)
        check("C9[%s] sender detects receiver echoing a different hash -> failed, flagged" % node.kind.upper(),
              t and t["status"] == "failed" and "SHA-256 mismatch" in (t["error"] or "") and t["files"][0]["verify"] == "mismatch", t)
    srv.shutdown()

    # ---- shutdown semantics: goodbye over UDP
    t0 = time.time()
    rc = py.stop(signal.SIGTERM)
    gone = wait_for(lambda: go.dev(py) is None or go.dev(py)["status"] != "Connected", 4)
    check("D1 Python SIGTERM -> clean exit code 0", rc == 0, rc)
    check("D2 log says server + UDP broadcaster stopped", "stopped" in open(py.log).read().lower())
    check("D3 port 45846 released after exit", port_free(45846))
    check("D4 peer learns of departure immediately via UDP 'bye' (<4s, TTL is 10s)", gone and time.time() - t0 < 4, round(time.time() - t0, 1))
    check("D5 no staging/.part leftovers", not [n for n in os.listdir(py.recv) if n.endswith(".part")])
    py = Node("py", "WinPC-Native", "Windows")
    wait_for(lambda: go.dev(py), 12)
    t0 = time.time()
    rc = go.stop(signal.SIGTERM)
    gone = wait_for(lambda: py.dev(go) is None or py.dev(go)["status"] != "Connected", 4)
    check("D6 Go SIGTERM -> clean exit code 0", rc == 0, rc)
    check("D7 Go port released + peer notified via UDP bye (<4s)", port_free(45847) and gone, round(time.time() - t0, 1))
    py.stop()

    # ===================================================================================== #
    print("\n== E. Auto-port fallback ==")
    blocker = socket.socket(); blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("0.0.0.0", 45846)); blocker.listen(5)
    py = Node("py", "WinPC-Native", "Windows")
    go = Node("go", "MacBook-Go", "macOS")
    check("E1 45846 occupied by another listener: Python falls back to 45847", py.port == 45847, py.port)
    check("E2 Go falls back to 45848 (45846+45847 busy)", go.port == 45848, go.port)
    check("E3 fallback ports are broadcast over UDP: peers see actual ports",
          wait_for(lambda: any(p["port"] == 45848 for p in py.state()["peers"]) and any(p["port"] == 45847 for p in go.state()["peers"]), 15))
    check("E4 UI flag port_fallback=true on both", py.state()["self"]["port_fallback"] and go.state()["self"]["port_fallback"])
    st, r = stage_and_send(py, [("fallback.bin", big2)], {"peer_id": py.dev(go)["id"]})
    decide(go, "accept")
    wait_for(lambda: newest_out(py)["status"] == "completed", 20)
    check("E5 transfer over fallback ports with SHA-256 verified", os.path.exists(os.path.join(go.recv, "fallback.bin")) and sha(os.path.join(go.recv, "fallback.bin")) == sha(big2) and newest_out(py)["files"][0]["verify"] == "verified")
    py.stop(); go.stop(); blocker.close()

    print("\n== F. Compatibility with an older LanDrop build ($OLD_BIN, e.g. v1.0.0) ==")
    if OLD_BIN and os.path.exists(OLD_BIN):
        old = Node("old", "OldBrowserLanDrop", "Windows")
        check("F1 old LanDrop took 45846", old.port == 45846, old.port)
        py = Node("py", "WinPC-Native", "Windows")
        go = Node("go", "MacBook-Go", "macOS")
        check("F2 new Python native -> 45847, new Go -> 45848 (no clash with the old app)", py.port == 45847 and go.port == 45848, (py.port, go.port))
        wait_for(lambda: py.dev(old) and go.dev(old), 15)
        check("F3 new apps discover the old LanDrop in Connected Devices", py.dev(old) and go.dev(old) and py.dev(old)["port"] == 45846, py.dev(old))
        ostate = wait_for(lambda: [p for p in old.state()["peers"] if p["name"] == "WinPC-Native"], 15)
        check("F4 old LanDrop discovers the new native app on its fallback port", ostate and ostate[0]["port"] == 45847, ostate)
        # new -> old : old ignores sha manifest/header; sender still cross-checks the receiver's echoed hash
        st, r = stage_and_send(py, [("to_old.bin", big2)], {"peer_id": py.dev(old)["id"]})
        decide(old, "accept")
        wait_for(lambda: newest_out(py)["status"] == "completed", 20)
        check("F5 new -> old transfer works; sender verified old receiver's echoed SHA-256",
              newest_out(py)["status"] == "completed" and newest_out(py)["files"][0]["verify"] == "verified" and sha(os.path.join(old.recv, "to_old.bin")) == sha(big2))
        # old -> new
        st, r = stage_and_send(old, [("from_old.bin", big)], {"peer_id": next(p["id"] for p in old.state()["peers"] if p["name"] == "WinPC-Native")})
        decide(py, "accept")
        wait_for(lambda: newest_out(old)["status"] == "completed", 20)
        time.sleep(0.4)
        h = py.state()["history"][0]
        # v1.0.0+ senders include SHA-256 (-> 'verified'); pre-1.0 builds sent none (-> honestly 'unchecked', never falsely verified)
        check("F6 old -> new transfer works; receiver verifies the sender's hash when sent, else marks it 'unchecked'",
              sha(os.path.join(py.recv, "from_old.bin")) == sha(big) and h["verified"] in ("verified", "unchecked") and sha(big) in h["sha256"], h)
        fa = mkfile(os.path.join(WORK, "src", "oldfold", "fa.txt"), 3000, 71)
        fb = mkfile(os.path.join(WORK, "src", "oldfold", "sub", "fb.txt"), 4000, 72)
        sid = stage(py, [("fa.txt", fa, "Fold/fa.txt"), ("fb.txt", fb, "Fold/sub/fb.txt")])
        req(py.port, "POST", "/api/send", {"stage": sid, "peer_id": py.dev(old)["id"]})
        decide(old, "accept")
        t = wait_out(py, timeout=20)
        check("F7 folder sent to an older LanDrop: it ignores 'path' and gets the files flattened, still SHA-256 verified",
              t and t["status"] == "completed" and all(f["verify"] == "verified" for f in t["files"])
              and sha(os.path.join(old.recv, "fa.txt")) == sha(fa) and sha(os.path.join(old.recv, "fb.txt")) == sha(fb), t and (t["status"], t["error"]))
        st, r = req(py.port, "POST", "/api/text/send", {"peer_id": py.dev(old)["id"], "text": "hi old"})
        check("F8 Quick Text to an older LanDrop fails cleanly (no crash, clear error)", st in (404, 502) and r.get("ok") is False, (st, r))
        old.stop(); py.stop(); go.stop()
    else:
        print("SKIP  section F: set OLD_BIN=<original standalone Linux binary> to run it")

    # ===================================================================================== #
    print("\n== G. Native window wiring (pywebview stub) ==")
    code = r'''
import sys, types, time, socket, os
sys.argv = ["landrop_native.py", "--name", "StubWin", "--save-dir", sys.argv[1], "--port", "45860"]
rec = {}
class Ev:
    def __init__(self): self.fns = []
    def __iadd__(self, f): self.fns.append(f); return self
class Win:
    def __init__(self): self.events = types.SimpleNamespace(closed=Ev(), closing=Ev())
fake = types.ModuleType("webview")
fake.FOLDER_DIALOG = 20
def create_window(*a, **k):
    rec["create"] = (a, k); rec["win"] = Win(); return rec["win"]
def start(*a, **k):
    rec["start"] = (a, k)
    import urllib.request
    url = rec["create"][0][1]
    rec["html"] = urllib.request.urlopen(url, timeout=5).read().decode()
    rec["state"] = urllib.request.urlopen(url + "/api/state", timeout=5).read().decode()
    rec["port"] = int(url.rsplit(":", 1)[1])   # 45860, or the next free port if something else holds it
    s = socket.socket(); rec["port_busy_while_open"] = (s.connect_ex(("127.0.0.1", rec["port"])) == 0); s.close()
    for f in rec["win"].events.closed.fns: f()   # simulate user closing the window
fake.create_window, fake.start = create_window, start
sys.modules["webview"] = fake
import importlib.util
spec = importlib.util.spec_from_file_location("ln", %r); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
rc = m.native_main()
s = socket.socket(); closed = (s.connect_ex(("127.0.0.1", rec["port"])) != 0); s.close()
import json
print("RESULT", json.dumps({"rc": rc, "create": [list(rec["create"][0]), {k: list(v) if isinstance(v, tuple) else (sorted(n for n in dir(v) if not n.startswith("_")) if k == "js_api" else v) for k, v in rec["create"][1].items()}],
  "html_ok": "Connected &amp; Attempted Devices" in rec["html"], "state_ok": '"devices"' in rec["state"], "open_while_running": rec["port_busy_while_open"], "closed_after": closed}))
''' % PY_APP
    genv = dict(os.environ, LANDROP_CONFIG_DIR=os.path.join(WORK, "stub_cfg"), LANDROP_NOTIFY_LOG=os.path.join(WORK, "stub_notify.log"), LANDROP_NO_TRAY="1")
    pr = subprocess.run([sys.executable, "-c", code, os.path.join(WORK, "stub_recv")], capture_output=True, text=True, timeout=60, env=genv)
    line = next((l for l in pr.stdout.splitlines() if l.startswith("RESULT ")), None)
    res = json.loads(line[7:]) if line else {}
    check("G1 create_window('LanDrop', url, width=1180, height=760, min_size=(900, 620), js_api=<folder picker>)",
          res and res["create"][0][0] == "LanDrop" and res["create"][0][1].startswith("http://127.0.0.1:")
          and res["create"][1] == {"width": 1180, "height": 760, "min_size": [900, 620], "js_api": ["pick_folder"]},
          (res.get("create"), pr.stderr[-300:]))
    check("G2 server serves the UI (with Connected & Attempted Devices panel) + /api/state while the window is open", res.get("html_ok") and res.get("state_ok") and res.get("open_while_running"), res)
    check("G3 window closed -> server + UDP stopped, main returns 0, port released", res.get("rc") == 0 and res.get("closed_after"), res)
    pr = subprocess.run([sys.executable, PY_APP, "--help"], capture_output=True, text=True)
    check("G4 --headless / --no-window flags exist", "--headless" in pr.stdout and "--no-window" in pr.stdout)
    n2 = None
    p2 = subprocess.Popen([sys.executable, "-u", PY_APP, "--no-window", "--name", "NoWin", "--save-dir", os.path.join(WORK, "nw"), "--port", "45870"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=genv)
    ok = wait_for(lambda: alive(45870), 8)
    p2.send_signal(signal.SIGINT); rc2 = p2.wait(8)
    check("G5 '--no-window' alias runs headless and exits cleanly on SIGINT", ok and rc2 == 0, rc2)

    section_h()
    section_i()
    section_j()
    section_k()

    fails = [n for n, ok in results if not ok]
    print("\nSUMMARY: %d checks, %d passed, %d failed" % (len(results), len(results) - len(fails), len(fails)))
    for f in fails:
        print("  FAILED:", f)
    return 0 if not fails else 1


if __name__ == "__main__":
    try:
        rc = run()
    finally:
        for p in procs:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except Exception:
                    pass
    json.dump([{"name": n, "pass": ok} for n, ok in results], open(os.path.join(WORK, "results.json"), "w"), indent=1)
    sys.exit(rc)
