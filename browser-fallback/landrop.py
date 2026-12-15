#!/usr/bin/env python3
"""
LanDrop Browser Fallback - zero-dependency, AirDrop-style file transfer over your local network.

Pure Python 3.8+ standard library. Works between Windows, macOS and Linux,
and any phone/tablet browser on the same WiFi can send files to it too.
100% local: no internet, no cloud, no external scripts or CDNs.

Usage:
    python3 landrop.py [--port 45846] [--name NAME] [--os OS]
                       [--save-dir DIR] [--config-dir DIR] [--no-browser]

v1.0: Connected & Attempted Devices panel, end-to-end SHA-256 verification
(X-SHA256 / offer manifest) and automatic port fallback (45846 -> 45847 -> ...)
announced over UDP discovery 45845.
v1.1: Quick-Connect QR + "Send to Phone" share queue, quick text / link drops,
folder transfers (relative paths), live speed + ETA, resume + cancel,
trusted devices + optional PIN, custom save folder + Show in Folder,
notifications, launch at login, optional local HTTPS, persistent settings + history.
"""

import argparse
import hashlib
import hmac
import http.client
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
import errno
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import ssl
except ImportError:  # pragma: no cover - Python built without OpenSSL
    ssl = None

APP_VERSION = "1.1.2"
DISCOVERY_PORT = 45845
DEFAULT_HTTP_PORT = 45846
BEACON_INTERVAL = 2.0
PEER_TTL = 10.0
OFFER_TIMEOUT = 300.0
CHUNK = 256 * 1024
# A transfer socket that is silent this long is dead (Wi-Fi roam, changed IP, sleeping laptop): the receiver
# closes it so the half-written .part is released and the sender's resume attempt can take over.
UPLOAD_IDLE_TIMEOUT = float(os.environ.get("LANDROP_UPLOAD_IDLE_TIMEOUT", "45") or 45)
UPLOAD_EVICT_WAIT = 8.0          # how long a resume waits for an abandoned upload handler to let go of its .part
REPLACE_RETRIES = int(os.environ.get("LANDROP_REPLACE_RETRIES", "40") or 40)     # Windows: AV / indexer / stale handle
REPLACE_DELAY = float(os.environ.get("LANDROP_REPLACE_DELAY", "0.5") or 0.5)
UPLOAD_ATTEMPTS = 12             # sender: resume attempts per file (exponential back-off, ~75 s in total)
MAX_JSON = 1 * 1024 * 1024
# An offer lists every file of a batch (name, size, path), so it is allowed to be bigger. 50,000 files fit well inside.
MAX_OFFER_JSON = 32 * 1024 * 1024
MAX_FILES_PER_OFFER = 50000
# /api/state is polled every ~800 ms: never send more than this many per-file rows (counts cover the rest).
STATE_FILE_CAP = 100      # a pending offer (the Accept dialog lists them)
STATE_ACTIVE_CAP = 10     # everything else: the UI only ever shows the first few names + the counts
HISTORY_FILE_CAP = 50
MAX_TEXT = 65536
PROTO_VERSION = 1
MAX_PORT_TRIES = 200
SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
STAGE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
PIN_RE = re.compile(r"^[A-Za-z0-9]{4,12}$")
FEATURES = ["qr", "share", "text", "folders", "resume", "cancel", "speed", "trusted", "pin", "settings",
            "https", "history", "notifications", "autostart"]
# How long a Declined / Attempted badge stays on a device card after the event.
EVENT_TTL = float(os.environ.get("LANDROP_EVENT_TTL", "90"))
# Optional test-only throttle (KiB/s) for outgoing streaming, so tests can observe live states.
THROTTLE_KBPS = float(os.environ.get("LANDROP_THROTTLE_KBPS", "0") or 0)
# Test-only: simulate one Wi-Fi drop after this many bytes of an upload (per process).
DROP_AFTER = int(float(os.environ.get("LANDROP_TEST_DROP_AFTER", "0") or 0))
_drop_state = {"done": False}
# Resumable .part files older than this are removed automatically.
PART_TTL = float(os.environ.get("LANDROP_PART_TTL_HOURS", "24") or 24) * 3600.0
# Command-line arguments used for "Launch at login" (landrop_native.py uses --minimized).
AUTOSTART_ARGS = ["--no-browser"]
EDITION = "python"
# Optional hook set by the native app (tray balloon); returns True when it showed the notification.
NOTIFY_HOOK = None


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def detect_os():
    s = platform.system().lower()
    if s.startswith("win"):
        return "Windows"
    if s == "darwin":
        return "macOS"
    if s == "linux":
        return "Linux"
    return platform.system() or "Unknown"


def get_lan_ip():
    """Best-effort detection of this machine's LAN IPv4 address (no packets are sent)."""
    ip = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        ip = None
    if not ip or ip.startswith("127."):
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                cand = info[4][0]
                if not cand.startswith("127."):
                    ip = cand
                    break
        except OSError:
            pass
    return ip or "127.0.0.1"


_RESERVED_WIN = {"CON", "PRN", "AUX", "NUL"} | {"COM%d" % i for i in range(1, 10)} | \
                {"LPT%d" % i for i in range(1, 10)}


def sanitize_filename(name):
    """Return a safe, bare filename (no directories, no traversal)."""
    if not isinstance(name, str):
        name = str(name or "")
    # Drop anything that looks like a path: keep only last component of any OS.
    name = name.replace("\\", "/")
    name = name.split("/")[-1]
    # Strip drive letters like "C:"
    name = re.sub(r"^[A-Za-z]:", "", name)
    # Remove control chars and characters illegal on Windows.
    name = "".join(ch for ch in name if ord(ch) >= 32 and ord(ch) != 127)
    name = re.sub(r'[<>:"|?*]', "_", name)
    name = name.strip().rstrip(". ")
    if name in ("", ".", ".."):
        name = "file"
    stem = name.split(".")[0].upper()
    if stem in _RESERVED_WIN:
        name = "_" + name
    # Keep names reasonably short (preserve extension).
    if len(name.encode("utf-8")) > 200:
        root, ext = os.path.splitext(name)
        ext = ext[:20]
        while len((root + ext).encode("utf-8")) > 200 and root:
            root = root[:-1]
        name = (root or "file") + ext
    return name


def sanitize_rel_path(p):
    """Validate a folder-relative path ("Photos/2024/a.jpg") strictly.

    Rejects null bytes, absolute paths, drive letters and ".." components (ValueError);
    backslashes are normalised to "/". Returns (dir_components, file_name)."""
    if not isinstance(p, str) or "\x00" in p:
        raise ValueError("unsafe relative path")
    p = p.replace("\\", "/")
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        raise ValueError("unsafe relative path")
    parts = []
    for c in p.split("/"):
        c = c.strip()
        if c in ("", "."):
            continue
        if c == "..":
            raise ValueError("unsafe relative path")
        parts.append(sanitize_filename(c))
    if not parts:
        raise ValueError("unsafe relative path")
    if len(parts) > 33:
        raise ValueError("folder nesting too deep")
    return parts[:-1], parts[-1]


def unique_path(directory, filename):
    """Return a path in directory that does not exist, adding ' (n)' if needed."""
    base, ext = os.path.splitext(filename)
    candidate = os.path.join(directory, filename)
    n = 1
    while os.path.lexists(candidate):
        candidate = os.path.join(directory, "%s (%d)%s" % (base, n, ext))
        n += 1
    return candidate


def open_folder(path):
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


def resolve_in_save_dir(save_dir, rel):
    """Map a saved_as value (relative to the save folder) to an absolute path; refuse anything
    that resolves outside the save folder (symlinks included). Raises PermissionError / FileNotFoundError."""
    rel = str(rel or "")
    if "\x00" in rel:
        raise PermissionError("unsafe path")
    rel = rel.replace("\\", "/")
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel) or ".." in rel.split("/"):
        raise PermissionError("unsafe path")
    root = os.path.realpath(save_dir)
    target = os.path.realpath(os.path.join(root, *[c for c in rel.split("/") if c]))
    if target != root and not target.startswith(root + os.sep):
        raise PermissionError("unsafe path")
    if not os.path.exists(target):
        raise FileNotFoundError(rel)
    return target


def reveal_command(path, is_dir):
    if sys.platform.startswith("win"):
        return ["explorer", path] if is_dir else ["explorer", "/select," + path]
    if sys.platform == "darwin":
        return ["open", path] if is_dir else ["open", "-R", path]
    return ["xdg-open", path if is_dir else os.path.dirname(path)]


def parse_hostport(text):
    text = (text or "").strip().replace("http://", "").replace("https://", "").strip("/")
    if not text:
        return None, None
    if ":" in text:
        host, _, p = text.rpartition(":")
        try:
            port = int(p)
        except ValueError:
            return None, None
    else:
        host, port = text, DEFAULT_HTTP_PORT
    if not host or not (0 < port < 65536):
        return None, None
    return host, port


def is_link(s):
    t = (s or "").strip()
    return t.startswith(("http://", "https://")) and not re.search(r"\s", t)


def enable_keepalive(sock, idle=20, interval=10, count=4):
    """TCP keep-alive so a peer that vanished (Wi-Fi roam, changed IP) is noticed in about a minute
    instead of never. Best effort: unsupported options are ignored."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "SIO_KEEPALIVE_VALS"):
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, int(idle * 1000), int(interval * 1000)))
            return
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle)
        elif sys.platform == "darwin":
            sock.setsockopt(socket.IPPROTO_TCP, 0x10, idle)          # TCP_KEEPALIVE (idle seconds)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, interval)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, count)
    except (OSError, AttributeError, ValueError):
        pass


class RateMeter:
    """Smoothed bytes/second (exponential moving average over >=0.25 s samples)."""

    def __init__(self):
        self.last_t = 0.0
        self.last_b = 0
        self.ema = 0.0

    def add(self, total):
        now = time.time()
        if not self.last_t or total < self.last_b:
            self.last_t, self.last_b = now, total
            return
        dt = now - self.last_t
        if dt < 0.25:
            return
        inst = (total - self.last_b) / dt
        self.ema = inst if self.ema == 0 else 0.35 * inst + 0.65 * self.ema
        self.last_t, self.last_b = now, total

    def reset(self, total):
        """The counter jumped without data moving (a resume credits the bytes already on disk):
        re-baseline so the jump is not counted as speed."""
        self.last_t, self.last_b = time.time(), total

    def value(self):
        if not self.last_t or time.time() - self.last_t > 3:
            return 0.0
        return self.ema


def eta_for(done, total, rate):
    if rate <= 0 or total <= 0 or done >= total:
        return None
    return round((total - done) / rate, 1)


def mbps(bps):
    return round((bps or 0) / (1024.0 * 1024.0), 2)


# ---- config (settings + history) ------------------------------------------ #

DEFAULT_SETTINGS = {
    "device_id": "", "device_name": "", "save_dir": "", "trusted_devices": [],
    "auto_accept_trusted": True, "pin_enabled": False, "pin_code": "",
    "notifications_muted": False, "minimize_to_tray": True, "launch_at_login": False,
    "https_enabled": False,
}


def share_minute():
    """Seconds in one "minute" of share-link expiry (60). Tests shorten it via LANDROP_SHARE_MINUTE_SECONDS."""
    try:
        v = float(os.environ.get("LANDROP_SHARE_MINUTE_SECONDS", "60"))
    except ValueError:
        v = 60.0
    return v if v > 0 else 60.0


def config_dir():
    """$LANDROP_CONFIG_DIR, else %APPDATA%\\LanDrop, ~/Library/Application Support/LanDrop, ~/.config/landrop."""
    env = os.environ.get("LANDROP_CONFIG_DIR", "").strip()
    if env:
        return os.path.abspath(os.path.expanduser(env))
    home = os.path.expanduser("~")
    if sys.platform.startswith("win"):
        return os.path.join(os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming"), "LanDrop")
    if sys.platform == "darwin":
        return os.path.join(home, "Library", "Application Support", "LanDrop")
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"), "landrop")


def load_config(cdir):
    settings = json.loads(json.dumps(DEFAULT_SETTINGS))
    history = []
    try:
        with open(os.path.join(cdir, "config.json"), encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data.get("settings"), dict):
            for k, v in data["settings"].items():
                if k not in settings or v is None:
                    continue
                d = settings[k]
                if isinstance(d, bool) and not isinstance(v, bool):
                    continue
                if isinstance(d, str) and not isinstance(v, str):
                    continue
                if isinstance(d, list) and not isinstance(v, list):
                    continue
                settings[k] = v
        if isinstance(data.get("history"), list):
            history = [h for h in data["history"] if isinstance(h, dict)][:100]
    except (OSError, ValueError, AttributeError):
        pass
    if not isinstance(settings.get("trusted_devices"), list):
        settings["trusted_devices"] = []
    settings["trusted_devices"] = [d for d in settings["trusted_devices"] if isinstance(d, dict) and d.get("id")]
    if settings.get("pin_code") and not PIN_RE.match(settings["pin_code"]):
        settings["pin_code"] = ""          # a hand-edited, invalid PIN is ignored
    if not settings.get("pin_code"):
        settings["pin_enabled"] = False
    return settings, history


def save_config(cdir, settings, history):
    os.makedirs(cdir, exist_ok=True)
    p = os.path.join(cdir, "config.json")
    tmp = p + ".tmp-" + secrets.token_hex(4)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"version": APP_VERSION, "settings": settings, "history": history[:100]}, f, indent=2)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


# ---- launch at login ------------------------------------------------------- #

def autostart_command():
    if getattr(sys, "frozen", False):
        return [sys.executable] + list(AUTOSTART_ARGS)
    exe = sys.executable
    if sys.platform.startswith("win") and exe.lower().endswith("python.exe"):
        w = exe[:-10] + "pythonw.exe"
        if os.path.exists(w):
            exe = w
    return [exe, os.path.abspath(__file__)] + list(AUTOSTART_ARGS)


def _win_quote(args):
    out = []
    for a in args:
        out.append('"%s"' % a.replace('"', '\\"') if (not a or re.search(r'[\s"]', a)) else a)
    return " ".join(out)


def set_autostart(enable, cfg_dir):
    """Enable/disable launch at login. LANDROP_AUTOSTART_DRYRUN=1 writes into a sandbox folder
    (LANDROP_AUTOSTART_DIR or <config>/autostart-dryrun) and LANDROP_AUTOSTART_PLATFORM picks
    darwin / windows / linux there, so tests never touch the real login items. Returns the path."""
    plat = sys.platform
    base = os.path.expanduser("~")
    dry = bool(os.environ.get("LANDROP_AUTOSTART_DRYRUN"))
    if dry:
        base = os.environ.get("LANDROP_AUTOSTART_DIR") or os.path.join(cfg_dir, "autostart-dryrun")
        plat = os.environ.get("LANDROP_AUTOSTART_PLATFORM") or plat
    args = autostart_command()
    if plat == "darwin":
        p = os.path.join(base, "Library", "LaunchAgents", "io.github.landrop.app.plist")
        if not enable:
            if os.path.exists(p):
                os.remove(p)
            return p
        esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        items = "".join("    <string>%s</string>\n" % esc(a) for a in args)
        plist = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                 '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                 '<plist version="1.0">\n<dict>\n  <key>Label</key>\n  <string>io.github.landrop.app</string>\n'
                 '  <key>ProgramArguments</key>\n  <array>\n' + items + '  </array>\n  <key>RunAtLoad</key>\n  <true/>\n'
                 '  <key>ProcessType</key>\n  <string>Interactive</string>\n</dict>\n</plist>\n')
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(plist)
        return p
    if plat.startswith("win"):
        if dry:
            p = os.path.join(base, "windows-run-LanDrop.reg")
            if not enable:
                if os.path.exists(p):
                    os.remove(p)
                return p
            os.makedirs(base, exist_ok=True)
            val = _win_quote(args).replace("\\", "\\\\").replace('"', '\\"')
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write("Windows Registry Editor Version 5.00\r\n\r\n"
                        "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n"
                        '"LanDrop"="%s"\r\n' % val)
            return p
        import winreg  # type: ignore
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                             winreg.KEY_SET_VALUE)
        try:
            if enable:
                winreg.SetValueEx(key, "LanDrop", 0, winreg.REG_SZ, _win_quote(args))
            else:
                try:
                    winreg.DeleteValue(key, "LanDrop")
                except FileNotFoundError:
                    pass
        finally:
            winreg.CloseKey(key)
        return r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LanDrop"
    if dry:
        p = os.path.join(base, ".config", "autostart", "landrop.desktop")
    else:
        p = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(base, ".config"), "autostart",
                         "landrop.desktop")
    if not enable:
        if os.path.exists(p):
            os.remove(p)
        return p

    def q(a):
        return '"%s"' % a.replace("\\", "\\\\").replace('"', '\\"') if re.search(r"[\s\"'\\]", a) else a
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write("[Desktop Entry]\nType=Application\nName=LanDrop\nComment=AirDrop-style LAN file transfer\n"
                "Exec=%s\nTerminal=false\nX-GNOME-Autostart-enabled=true\n" % " ".join(q(a) for a in args))
    return p


# ---- optional local HTTPS (self-signed) ------------------------------------ #

def cert_fingerprint_pem(pem_text):
    der = ssl.PEM_cert_to_DER_cert(pem_text)
    return hashlib.sha256(der).hexdigest()


def ensure_cert(cfg_dir, lan_ip):
    """Return (cert_path, key_path, sha256_fingerprint) for a self-signed certificate whose SANs
    cover localhost, 127.0.0.1 and the LAN IP. Uses the 'cryptography' package, else the
    openssl command; raises RuntimeError with a clear message when neither is available."""
    if ssl is None:
        raise RuntimeError("this Python has no ssl module, so Local HTTPS is unavailable")
    tdir = os.path.join(cfg_dir, "tls")
    cp, kp, ip_file = os.path.join(tdir, "cert.pem"), os.path.join(tdir, "key.pem"), os.path.join(tdir, "info.json")
    try:
        info = json.load(open(ip_file, encoding="utf-8"))
        if lan_ip in info.get("ips", []) and info.get("not_after", 0) - time.time() > 30 * 86400 \
                and os.path.exists(cp) and os.path.exists(kp):
            return cp, kp, cert_fingerprint_pem(open(cp, encoding="ascii").read())
    except (OSError, ValueError):
        pass
    os.makedirs(tdir, exist_ok=True)
    ips = ["127.0.0.1"] + ([lan_ip] if lan_ip and not lan_ip.startswith("127.") else [])
    not_after = time.time() + 5 * 365 * 86400
    backend = os.environ.get("LANDROP_TLS_BACKEND", "")
    done = False
    if backend != "openssl":
        try:
            import datetime
            import ipaddress
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LanDrop Local"),
                              x509.NameAttribute(NameOID.ORGANIZATION_NAME, "LanDrop (self-signed)")])
            now = datetime.datetime.now(datetime.timezone.utc)
            san = [x509.DNSName("localhost")] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
                    .not_valid_after(now + datetime.timedelta(days=5 * 365))
                    .add_extension(x509.SubjectAlternativeName(san), critical=False)
                    .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                    .sign(key, hashes.SHA256()))
            with open(kp, "wb") as f:
                f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                          serialization.NoEncryption()))
            with open(cp, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))
            done = True
        except ImportError:
            done = False
    if not done:
        exe = shutil.which("openssl")
        if not exe:
            raise RuntimeError("Local HTTPS needs the 'cryptography' package (pip install cryptography) "
                               "or the 'openssl' command; neither was found")
        san = "subjectAltName=DNS:localhost," + ",".join("IP:" + i for i in ips)
        r = subprocess.run([exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-keyout", kp, "-out", cp, "-days", "1825", "-subj", "/CN=LanDrop Local",
                            "-addext", san], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("openssl could not create the certificate: %s" % (r.stderr or "").strip()[:200])
    try:
        os.chmod(kp, 0o600)
    except OSError:
        pass
    with open(ip_file, "w", encoding="utf-8") as f:
        json.dump({"ips": ips, "not_after": not_after}, f)
    return cp, kp, cert_fingerprint_pem(open(cp, encoding="ascii").read())


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to another LanDrop's self-signed certificate, pinned to its announced fingerprint."""

    def __init__(self, host, port, fp=None, timeout=10):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        http.client.HTTPSConnection.__init__(self, host, port, timeout=timeout, context=ctx)
        self._fp = (fp or "").lower()

    def connect(self):
        http.client.HTTPSConnection.connect(self)
        if self._fp:
            der = self.sock.getpeercert(binary_form=True)
            if hashlib.sha256(der).hexdigest() != self._fp:
                self.sock.close()
                raise ssl.SSLError("peer TLS certificate fingerprint mismatch")


def peer_conn(pa, timeout=10):
    """pa = dict(ip, port, scheme, fp)."""
    if pa.get("scheme") == "https" and ssl is not None:
        return PinnedHTTPSConnection(pa["ip"], pa["port"], pa.get("fp"), timeout=timeout)
    return http.client.HTTPConnection(pa["ip"], pa["port"], timeout=timeout)


def http_json_pa(pa, method, path, payload=None, headers=None, timeout=10):
    conn = peer_conn(pa, timeout)
    try:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        h = {"Content-Type": "application/json"} if body is not None else {}
        h.update(headers or {})
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        raw = resp.read()
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            data = {"error": raw[:200].decode("utf-8", "replace")}
        if not isinstance(data, dict):
            data = {}
        return resp.status, data
    finally:
        conn.close()


def http_json(ip, port, method, path, payload=None, timeout=10):
    return http_json_pa({"ip": ip, "port": port, "scheme": "http"}, method, path, payload, timeout=timeout)


def probe_peer(text):
    """Resolve a manual "IP:Port" / "http(s)://IP:Port" address. Returns (pa, info) or raises ValueError/OSError."""
    t = (text or "").strip()
    schemes = ["http", "https"]
    if t.lower().startswith("https://"):
        schemes = ["https"]
    ip, port = parse_hostport(t)
    if not ip:
        raise ValueError("enter address as IP:Port")
    last = "could not reach %s:%d" % (ip, port)
    for sc in schemes:
        pa = {"ip": ip, "port": port, "scheme": sc, "fp": ""}
        try:
            _, info = http_json_pa(pa, "GET", "/api/ping", timeout=5)
        except Exception:
            last = "could not reach %s:%d" % (ip, port)
            continue
        if "landrop" not in info:
            last = "%s:%d is not a LanDrop device" % (ip, port)
            continue
        if info.get("scheme") == "https" and sc == "http":
            pa["scheme"] = "https"
        return pa, info
    raise OSError(last)


class _Done(Exception):
    pass


class Cancelled(Exception):
    pass


class StopUpload(Exception):
    """A non-retryable upload error."""


class ShaMismatch(Exception):
    def __init__(self, expected, actual):
        Exception.__init__(self, "SHA-256 mismatch (sender %s..., received %s...)" %
                           (expected[:12], actual[:12]))
        self.expected = expected
        self.actual = actual


class FinalizeError(Exception):
    """The fully received .part could not be moved to its final name (kept on disk; the sender retries)."""


class OffsetMismatch(Exception):
    pass


_replace_fail = {"n": int(os.environ.get("LANDROP_TEST_REPLACE_FAIL", "0") or 0)}


def replace_with_retry(src, dst):
    """os.replace that rides out transient Windows sharing violations (antivirus / indexer / a stale handle
    still closing) instead of failing the whole transfer on the very last step."""
    last = None
    for i in range(max(1, REPLACE_RETRIES)):
        try:
            if _replace_fail["n"] > 0:
                _replace_fail["n"] -= 1
                raise PermissionError(13, "simulated sharing violation")
            os.replace(src, dst)
            return
        except PermissionError as e:
            last = e
            time.sleep(REPLACE_DELAY)
    raise last


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def guess_device(ua):
    """Friendly device name for a browser/phone from its User-Agent."""
    ua = ua or ""
    if "iPhone" in ua:
        return "iPhone (browser)"
    if "iPad" in ua:
        return "iPad (browser)"
    if "Android" in ua:
        return "Android device (browser)"
    if "Macintosh" in ua:
        return "Mac (browser)"
    if "Windows" in ua:
        return "Windows PC (browser)"
    if "Linux" in ua or "X11" in ua:
        return "Linux (browser)"
    return "Browser device"


def verdict(states):
    """Combine per-file verify states into 'verified' / 'mismatch' / 'unchecked'."""
    states = list(states)
    if any(s == "mismatch" for s in states):
        return "mismatch"
    if states and all(s == "verified" for s in states):
        return "verified"
    return "unchecked"


def set_received(o, fmeta, new):
    """Set one file's received byte count and keep the offer total in step (O(1), caller holds the lock)."""
    o["received"] += new - fmeta["received"]
    fmeta["received"] = new


def part_key_for(sender_id, sha, rel, size):
    if not sender_id or not sha:
        return None
    return hashlib.sha256(("%s|%s|%s|%d" % (sender_id, sha, rel, size)).encode("utf-8")).hexdigest()[:32]


def collect_files(d):
    """Regular files below d (recursive), as sorted [(abs_path, "rel/posix/path", size)]."""
    out = []
    for root, dirs, files in os.walk(d):
        dirs.sort()
        for n in files:
            if n.startswith(".part-"):
                continue
            p = os.path.join(root, n)
            if os.path.isfile(p):
                out.append((p, os.path.relpath(p, d).replace(os.sep, "/"), os.path.getsize(p)))
    out.sort(key=lambda x: x[1])
    return out


def content_disposition(name):
    ascii_name = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else "_" for c in name)
    return "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (ascii_name, urllib.parse.quote(name, safe=""))


def fmt_size(b):
    f = float(b)
    for u in ("B", "KB", "MB", "GB"):
        if f < 1024 or u == "GB":
            return "%d B" % b if u == "B" else "%.1f %s" % (f, u)
        f /= 1024


def html_esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


SHARE_PAGE_CSS = (
    "body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0b0f17;color:#e6ecf7;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:18px;box-sizing:border-box}"
    ".c{width:min(460px,100%);background:#121826;border:1px solid #24304a;border-radius:20px;padding:24px;text-align:center}"
    ".logo{width:52px;height:52px;border-radius:14px;margin:0 auto 10px;background:linear-gradient(135deg,#4f8cff,#7c5cff);display:grid;place-items:center;font-size:26px}"
    "h1{font-size:20px;margin:6px 0}.m{color:#8b98b3;font-size:14px;margin:4px 0 14px;word-break:break-word}"
    "a.b,button{display:block;width:100%;box-sizing:border-box;background:#4f8cff;color:#fff;border:0;border-radius:12px;padding:15px;font-size:17px;font-weight:600;text-decoration:none;cursor:pointer;margin-top:10px}"
    "pre{white-space:pre-wrap;word-break:break-word;text-align:left;background:#182033;border-radius:12px;padding:14px;font-size:15px;max-height:50vh;overflow:auto}"
    "ul{text-align:left;font-size:13px;color:#8b98b3;max-height:30vh;overflow:auto;padding-left:20px}")


def share_page(title, body):
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width, initial-scale=1"><title>' + html_esc(title) + ' - LanDrop</title><style>' +
            SHARE_PAGE_CSS + '</style></head><body><div class="c"><div class="logo">&#8644;</div>' + body +
            '</div></body></html>')


COPY_JS = ("var t=document.getElementById('t').textContent;if(navigator.clipboard){navigator.clipboard.writeText(t)"
           ".then(function(){event.target.textContent='Copied!'})}else{var r=document.createRange();"
           "r.selectNode(document.getElementById('t'));getSelection().removeAllRanges();getSelection().addRange(r);"
           "document.execCommand('copy');event.target.textContent='Copied!'}")


# --------------------------------------------------------------------------- #
# Core node state
# --------------------------------------------------------------------------- #

class LanDrop:
    def __init__(self, port, name, os_name, save_dir=None, cfg_dir=None):
        self.cfg_dir = os.path.abspath(os.path.expanduser(cfg_dir)) if cfg_dir else config_dir()
        self.settings, self.history = load_config(self.cfg_dir)
        if len(str(self.settings.get("device_id") or "")) < 8:
            self.settings["device_id"] = uuid.uuid4().hex
        self.id = self.settings["device_id"]
        self.port = port
        self.requested_port = port
        self.name_fixed = bool(name)
        self.name = name or self.settings.get("device_name") or platform.node() or socket.gethostname() or "My Computer"
        self.os = os_name
        self.ip = get_lan_ip()
        self.save_fixed = bool(save_dir)
        self.set_save_dir(save_dir or self.settings.get("save_dir") or os.path.join("~", "Downloads", "LanDrop"))

        self.lock = threading.RLock()
        self.peers = {}          # id -> peer dict
        self.incoming = {}       # offer_id -> offer dict (offers sent TO us)
        self.outgoing = {}       # transfer_id -> outgoing transfer state
        self.trusted = {}        # device id -> name (persisted as trusted_devices)
        for t in self.settings.get("trusted_devices") or []:
            if isinstance(t, dict) and t.get("id"):
                self.trusted[str(t["id"])] = str(t.get("name") or "")
        self.running = True
        self.devices = {}        # key -> device record (Connected & Attempted Devices panel)
        self.stage_hashes = {}   # staged file path -> sha256 computed while staging
        self.uploads = {}        # part key -> the upload handler currently writing that .part
        self.texts = []          # quick text / link drops (newest first)
        self.shares = {}         # token -> "Send to Phone" share
        self.tls = None          # (cert_path, key_path, fingerprint) while Local HTTPS is on
        self.tls_ctx = None
        if self.settings.get("https_enabled"):
            try:
                self.enable_tls()
            except Exception as e:
                print("[LanDrop] Warning: %s - Local HTTPS disabled." % e)
                self.settings["https_enabled"] = False
        self.persist()

    @property
    def auto_accept_trusted(self):
        return bool(self.settings.get("auto_accept_trusted"))

    # ---- settings ------------------------------------------------------ #
    def set_save_dir(self, d):
        d = os.path.abspath(os.path.expanduser(str(d)))
        os.makedirs(d, exist_ok=True)
        if not os.path.isdir(d):
            raise ValueError("%s is not a folder" % d)
        self.save_dir = d
        self.stage_root = os.path.join(d, ".landrop_staging")

    def persist(self):
        lock = getattr(self, "lock", None)
        try:
            if lock:
                lock.acquire()
            s = dict(self.settings)
            s["trusted_devices"] = [{"id": k, "name": v} for k, v in sorted(getattr(self, "trusted", {}).items())] \
                if hasattr(self, "trusted") else s.get("trusted_devices", [])
            save_config(self.cfg_dir, s, list(self.history))
        except OSError as e:
            print("[LanDrop] Warning: could not save settings to %s: %s" % (self.cfg_dir, e))
        finally:
            if lock:
                lock.release()

    def scheme(self):
        return "https" if self.settings.get("https_enabled") and self.tls_ctx is not None else "http"

    def enable_tls(self):
        cp, kp, fp = ensure_cert(self.cfg_dir, self.ip)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cp, kp)
        self.tls, self.tls_ctx = (cp, kp, fp), ctx

    def server_tls_context(self):
        return self.tls_ctx if self.scheme() == "https" else None

    def is_trusted(self, sid):
        return bool(sid) and str(sid) in self.trusted

    def pin_required(self):
        return bool(self.settings.get("pin_enabled") and self.settings.get("pin_code"))

    def settings_pub(self):
        with self.lock:
            return {
                "device_id": self.id, "device_name": self.name, "save_dir": self.save_dir,
                "trusted_devices": [{"id": k, "name": v} for k, v in sorted(self.trusted.items())],
                "trusted": sorted(self.trusted),
                "auto_accept_trusted": self.auto_accept_trusted,
                "pin_enabled": bool(self.settings.get("pin_enabled")), "pin_code": self.settings.get("pin_code") or "",
                "notifications_muted": bool(self.settings.get("notifications_muted")),
                "minimize_to_tray": bool(self.settings.get("minimize_to_tray")),
                "launch_at_login": bool(self.settings.get("launch_at_login")),
                "https_enabled": bool(self.settings.get("https_enabled")),
                "tls_fingerprint": self.tls[2] if self.tls else "",
                "config_dir": self.cfg_dir, "config_file": os.path.join(self.cfg_dir, "config.json"),
                "edition": EDITION, "native": EDITION == "native",
                "tray_available": bool(getattr(self, "tray_available", False)),
                "folder_picker": bool(getattr(self, "folder_picker", False)),
            }

    def apply_settings(self, body):
        """POST /api/settings: returns (http_status, response_dict)."""
        res_extra = {}
        with self.lock:
            def fail(code, msg):
                self.persist()
                return code, {"error": msg, "settings": self.settings_pub()}
            for k in ("auto_accept_trusted", "notifications_muted", "minimize_to_tray"):
                if k in body:
                    self.settings[k] = bool(body[k])
            if body.get("untrust"):
                self.trusted.pop(str(body["untrust"]), None)
            if body.get("trust"):
                v = body["trust"]
                tid, tname = (str(v.get("id") or ""), str(v.get("name") or "")) if isinstance(v, dict) else (str(v), "")
                if not tname:
                    p = self.peers.get(tid) or self.devices.get(tid)
                    if p:
                        tname = p.get("name", "")
                    else:
                        tname = next((o["sender_name"] for o in self.incoming.values() if o["sender_id"] == tid), "")
                if tid:
                    self.trusted[tid[:64]] = tname[:64]
            for k in ("name", "device_name"):
                v = str(body.get(k) or "").strip()
                if v:
                    self.name = v[:64]
                    self.settings["device_name"] = self.name
            if "pin_code" in body:
                code = str(body.get("pin_code") or "").strip()
                if code and not PIN_RE.match(code):
                    return fail(400, "PIN must be 4-12 letters or digits")
                self.settings["pin_code"] = code
            if "pin_enabled" in body:
                if body["pin_enabled"] and not self.settings.get("pin_code"):
                    return fail(400, "set a PIN code first")
                self.settings["pin_enabled"] = bool(body["pin_enabled"])
            if str(body.get("save_dir") or "").strip():
                try:
                    self.set_save_dir(str(body["save_dir"]).strip())
                except (OSError, ValueError) as e:
                    return fail(400, "cannot use that folder: %s" % e)
                self.settings["save_dir"] = self.save_dir
                self.save_fixed = False
            if "https_enabled" in body:
                on = bool(body["https_enabled"])
                if on:
                    try:
                        self.enable_tls()
                    except Exception as e:
                        self.settings["https_enabled"] = False
                        return fail(500, "could not create the local HTTPS certificate: %s" % e)
                self.settings["https_enabled"] = on
            if "launch_at_login" in body:
                try:
                    res_extra["autostart_path"] = set_autostart(bool(body["launch_at_login"]), self.cfg_dir)
                except Exception as e:
                    return fail(500, "could not change launch at login: %s" % e)
                self.settings["launch_at_login"] = bool(body["launch_at_login"])
            self.persist()
            s = self.settings_pub()
        res = {"ok": True, "settings": s, "auto_accept_trusted": s["auto_accept_trusted"], "trusted": s["trusted"]}
        res.update(res_extra)
        return 200, res

    # ---- notifications ---------------------------------------------------- #
    def notify(self, title, msg):
        if self.settings.get("notifications_muted") or os.environ.get("LANDROP_NO_NOTIFY"):
            return
        logp = os.environ.get("LANDROP_NOTIFY_LOG")
        if logp:
            try:
                with open(logp, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"title": title, "message": msg, "time": time.time()}) + "\n")
            except OSError:
                pass
            return
        try:
            if NOTIFY_HOOK and NOTIFY_HOOK(title, msg):
                return
        except Exception:
            pass
        threading.Thread(target=_os_notify, args=(title, msg), daemon=True).start()

    # ---- peers ----------------------------------------------------------- #
    def peer_list(self):
        now = time.time()
        with self.lock:
            for k in [k for k, p in self.peers.items() if now - p["last_seen"] > PEER_TTL]:
                del self.peers[k]
            return [dict(p, last_seen=round(now - p["last_seen"], 1), trusted=p["id"] in self.trusted)
                    for p in sorted(self.peers.values(), key=lambda x: x["name"].lower())]

    # ---- connected / attempted devices ------------------------------------ #
    def device_key_for(self, sender_id, ip):
        sid = str(sender_id or "")
        if sid and not sid.startswith("browser-"):
            return sid
        return "browser:" + str(ip)

    def touch_device(self, key, name=None, ip=None, os_name=None, port=None, kind="peer",
                     event=None, detail="", online=True):
        now = time.time()
        with self.lock:
            d = self.devices.get(key)
            if d is None:
                d = {"key": key, "id": key if kind == "peer" else "", "name": name or "Unknown device",
                     "ip": ip or "", "os": os_name or "Unknown", "port": port or 0, "kind": kind,
                     "first_seen": now, "last_seen": 0.0, "event": None}
                self.devices[key] = d
            if name:
                d["name"] = name
            if ip:
                d["ip"] = ip
            if os_name:
                d["os"] = os_name
            if port:
                d["port"] = port
            if online:
                d["last_seen"] = now
            if event:
                d["event"] = {"kind": event, "at": now, "detail": detail}
            return d

    def set_event(self, key, kind, detail=""):
        with self.lock:
            d = self.devices.get(key)
            if d is not None:
                d["event"] = {"kind": kind, "at": time.time(), "detail": detail}

    def clear_event(self, key):
        with self.lock:
            d = self.devices.get(key)
            if d is not None:
                d["event"] = None

    def device_list(self):
        """Snapshot used by /api/state: every connected / discovered / attempted device."""
        now = time.time()
        out = []
        with self.lock:
            for key in list(self.devices):
                d = self.devices[key]
                acts = []
                pending = False
                for t in self.outgoing.values():
                    if t.get("peer_key") == key and t["status"] in ("offering", "waiting", "transferring"):
                        f = next((f for f in t["files"] if f["sent"] < f["size"]), None) or \
                            (t["files"][-1] if t["files"] else None)
                        acts.append({"direction": "sending", "file": f["name"] if f else "",
                                     "files": len(t["files"]), "bytes": t["sent"], "total": t["total"],
                                     "progress": int(100 * t["sent"] / t["total"]) if t["total"] else 0,
                                     "state": t["status"]})
                for o in self.incoming.values():
                    if o.get("device_key") != key:
                        continue
                    if o["status"] == "accepted":
                        f = next((f for f in o["files"] if not f["done"]), None) or \
                            (o["files"][-1] if o["files"] else None)
                        acts.append({"direction": "receiving", "file": f["name"] if f else "",
                                     "files": len(o["files"]), "bytes": o["received"], "total": o["total"],
                                     "progress": int(100 * o["received"] / o["total"]) if o["total"] else 0,
                                     "state": "transferring" if o["received"] else "accepted"})
                    elif o["status"] == "pending":
                        pending = True
                ev = d["event"] if d["event"] and now - d["event"]["at"] < EVENT_TTL else None
                online = now - d["last_seen"] <= PEER_TTL
                detail = ""
                if acts:
                    status = "Sending" if acts[0]["direction"] == "sending" else "Receiving"
                    direction = acts[0]["direction"] if len(acts) == 1 or \
                        all(a["direction"] == acts[0]["direction"] for a in acts) else "both"
                elif pending:
                    status, direction, detail = "Attempted", "", "Waiting for you to Accept or Decline"
                elif ev:
                    status = "Declined" if ev["kind"] == "declined" else "Attempted"
                    direction, detail = "", ev["detail"]
                elif online:
                    status, direction = "Connected", ""
                else:
                    if now - d["last_seen"] > 3600:
                        del self.devices[key]
                    continue
                out.append({"key": key, "id": d["id"], "name": d["name"], "ip": d["ip"], "port": d["port"],
                            "os": d["os"], "kind": d["kind"], "status": status, "direction": direction,
                            "detail": detail, "online": online, "last_seen": round(d["last_seen"], 3),
                            "seen_ago": round(now - d["last_seen"], 1) if d["last_seen"] else None,
                            "event_at": round(d["event"]["at"], 3) if d["event"] else None,
                            "trusted": bool(d["id"]) and d["id"] in self.trusted,
                            "activity": acts[0] if acts else None, "activities": acts})
        order = {"Sending": 0, "Receiving": 0, "Attempted": 1, "Declined": 2, "Connected": 3}
        out.sort(key=lambda x: (order.get(x["status"], 9), x["name"].lower()))
        return out

    def note_peer(self, data, src_ip):
        pid = str(data.get("id", ""))
        if not pid or pid == self.id:
            return
        if data.get("type") == "bye":
            with self.lock:
                self.peers.pop(pid, None)
                d = self.devices.get(pid)
                if d is not None:
                    d["last_seen"] = 0.0
            return
        try:
            port = int(data.get("port"))
        except (TypeError, ValueError):
            return
        if not (0 < port < 65536):
            return
        # The packet's source address is the most reliable route back to the peer.
        ip = src_ip
        if ip.startswith("127.") and data.get("ip") and str(data["ip"]).startswith("127."):
            ip = "127.0.0.1"
        with self.lock:
            self.peers[pid] = {
                "id": pid,
                "name": str(data.get("name") or "Unknown")[:64],
                "os": str(data.get("os") or "Unknown")[:32],
                "ip": ip,
                "port": port,
                "scheme": "https" if data.get("scheme") == "https" else "http",
                "tls_fp": str(data.get("tls_fp") or "")[:64].lower(),
                "version": str(data.get("v") or "")[:16],
                "last_seen": time.time(),
            }
        self.touch_device(pid, name=str(data.get("name") or "Unknown")[:64], ip=ip,
                          os_name=str(data.get("os") or "Unknown")[:32], port=port, kind="peer")

    # ---- offers (receiver side) ------------------------------------------ #
    def add_incoming_offer(self, body, src_ip):
        files = body.get("files")
        if not isinstance(files, list) or not files:
            raise ValueError("offer must list at least one file")
        sender_id = str(body.get("sender_id") or "")[:64]
        if len(files) > MAX_FILES_PER_OFFER:
            raise ValueError("too many files in one transfer (%d, max %d) - send them in smaller batches"
                             % (len(files), MAX_FILES_PER_OFFER))
        clean = []
        for f in files:
            if not isinstance(f, dict):
                raise ValueError("bad file entry")
            size = int(f.get("size") or 0)
            if size < 0:
                raise ValueError("bad size")
            exp = f.get("sha256")
            exp = exp.lower() if isinstance(exp, str) and SHA_RE.match(exp) else None
            entry = {"name": sanitize_filename(f.get("name", "file")), "size": size, "received": 0,
                     "saved_as": None, "sha256": None, "expected_sha256": exp, "verify": None, "done": False,
                     "rel_path": "", "dirs": []}
            rp = f.get("path")
            if isinstance(rp, str) and rp:
                try:
                    dirs, fname = sanitize_rel_path(rp)
                except ValueError:
                    raise ValueError("rejected unsafe folder path %r" % rp[:80])
                entry["dirs"], entry["name"] = dirs, fname
                entry["rel_path"] = "/".join(dirs + [fname])
            entry["part_key"] = part_key_for(sender_id, exp, entry["rel_path"] or entry["name"], size)
            clean.append(entry)
        offer_id = secrets.token_urlsafe(16)
        offer = {
            "offer_id": offer_id,
            "sender_id": sender_id,
            "sender_name": str(body.get("sender_name") or "Unknown device")[:64],
            "sender_os": str(body.get("sender_os") or "Unknown")[:32],
            "sender_ip": src_ip,
            "files": clean,
            "total": sum(f["size"] for f in clean),
            "received": 0,
            "status": "pending",
            "created": time.time(),
            "started": None,
            "finished": None,
            "auto": False,
            "trusted": False,
            "locks": set(),
            "rate": RateMeter(),
            "scan": 0,
        }
        dkey = self.device_key_for(sender_id, src_ip)
        offer["device_key"] = dkey
        is_browser = dkey.startswith("browser:")
        self.touch_device(dkey, name=offer["sender_name"], ip=src_ip, os_name=offer["sender_os"],
                          kind="browser" if is_browser else "peer")
        with self.lock:
            offer["trusted"] = self.is_trusted(sender_id)
            if self.auto_accept_trusted and offer["trusted"]:
                offer["status"] = "accepted"
                offer["auto"] = True
                self.devices[dkey]["event"] = None
            self.incoming[offer_id] = offer
        if offer["auto"]:
            self.notify("LanDrop", "Receiving %d file(s) from %s (trusted)" % (len(clean), offer["sender_name"]))
        else:
            self.notify("LanDrop - incoming files", "%s wants to send you %d file(s). Open LanDrop to Accept or Decline."
                        % (offer["sender_name"], len(clean)))
        return offer

    def expire_offers(self):
        now = time.time()
        with self.lock:
            for o in self.incoming.values():
                if o["status"] == "pending" and now - o["created"] > OFFER_TIMEOUT:
                    o["status"] = "expired"
                    self.set_event(o.get("device_key"), "attempted", "Offer expired without a response")
            # Forget finished offers after an hour to bound memory.
            for k in [k for k, o in self.incoming.items()
                      if o["status"] in ("completed", "declined", "expired", "failed", "cancelled")
                      and now - (o["finished"] or o["created"]) > 3600]:
                del self.incoming[k]

    def public_offer(self, o):
        elapsed = 0.0
        if o["started"]:
            elapsed = (o["finished"] or time.time()) - o["started"]
        # average over bytes that really crossed the wire (resumed bytes were already on disk)
        speed = round(max(0, o["received"] - o.get("resumed", 0)) / elapsed, 1) if elapsed > 0 else 0
        eta = None
        idle = None
        if o["status"] == "accepted":
            r = o["rate"].value()                       # live rate only: 0 while nothing is arriving
            speed = round(r, 1)
            if o["received"] and r > 0:
                eta = eta_for(o["received"], o["total"], speed)
            if o["locks"] and o.get("last_data"):
                idle = round(time.time() - o["last_data"], 1)
        files = o["files"]
        shown = [dict({"name": f["name"], "size": f["size"], "received": f["received"],
                       "saved_as": f["saved_as"], "sha256": f["sha256"], "done": f["done"],
                       "verify": f.get("verify")}, **({"path": f["rel_path"]} if f.get("rel_path") else {}))
                 for f in files[:STATE_FILE_CAP if o["status"] == "pending" else STATE_ACTIVE_CAP]]
        done_n = 0
        tops, top_seen, folders = [], set(), set()
        for f in files:
            if f["done"]:
                done_n += 1
            rp = f.get("rel_path")
            if rp and "/" in rp:
                folders.add(rp.split("/")[0])
            if f["done"] and f["saved_as"] and len(tops) < 20:
                t = f["saved_as"].split("/")[0] if rp and "/" in f["saved_as"] else f["saved_as"]
                if t not in top_seen:
                    top_seen.add(t)
                    tops.append(t)
        return {
            "offer_id": o["offer_id"],
            "sender_id": o["sender_id"],
            "sender_name": o["sender_name"],
            "sender_os": o["sender_os"],
            "sender_ip": o["sender_ip"],
            "files": shown,
            "file_count": len(files),
            "files_done": done_n,
            "files_truncated": len(files) > len(shown),
            "folder_count": len(folders),
            "top_paths": tops,
            "verified": verdict([f.get("verify") for f in files]),
            "total": o["total"],
            "received": o["received"],
            "status": o["status"],
            "auto": o["auto"],
            "trusted": o.get("trusted", False),
            "resumable": any(f.get("part_key") for f in files),
            "speed": speed,
            "speed_mbps": mbps(speed),
            "eta": eta,
            "idle": idle,
            "error": o.get("error"),
            "age": round(time.time() - o["created"], 1),
        }

    def add_history(self, entry):
        entry["time"] = time.time()
        for k in ("files", "sha256"):
            v = entry.get(k)
            if isinstance(v, list):
                if k == "files":
                    entry.setdefault("file_count", len(v))
                if len(v) > HISTORY_FILE_CAP:
                    entry[k] = v[:HISTORY_FILE_CAP]
        self.history.insert(0, entry)
        del self.history[100:]
        self.persist()

    def finish_incoming_if_done(self, o):
        with self.lock:
            fl, i = o["files"], o.get("scan", 0)
            while i < len(fl) and fl[i]["done"]:
                i += 1
            o["scan"] = i
            if o["status"] == "accepted" and i >= len(fl):
                o["status"] = "completed"
                o["finished"] = time.time()
                self.add_history({
                    "direction": "received", "peer": o["sender_name"], "peer_os": o["sender_os"],
                    "files": [f["saved_as"] for f in o["files"]], "bytes": o["received"],
                    "status": "completed",
                    "verified": verdict([f.get("verify") for f in o["files"]]),
                    "sha256": [f["sha256"] for f in o["files"]],
                    "seconds": round(o["finished"] - (o["started"] or o["finished"]), 2),
                })
                self.clear_event(o.get("device_key"))
                done = True
            else:
                done = False
        if done:
            self.notify("LanDrop - files received", "Received %d file(s) from %s" % (len(o["files"]), o["sender_name"]))

    def claim_upload(self, key, sock, offer_id, idx):
        """Register the handler that is about to write this .part. An older handler for the same .part is an
        abandoned connection (the sender only retries after its connection died): close it and wait until it
        has let go of the file - on Windows an open handle blocks the final rename."""
        self.evict_upload(key)
        ent = {"sock": sock, "offer_id": offer_id, "idx": idx, "evicted": False, "released": threading.Event()}
        with self.lock:
            self.uploads[key] = ent
        return ent

    def release_upload(self, key, ent):
        with self.lock:
            if self.uploads.get(key) is ent:
                del self.uploads[key]
        ent["released"].set()

    def evict_upload(self, key, wait=UPLOAD_EVICT_WAIT):
        with self.lock:
            ent = self.uploads.get(key) if key else None
        if ent is None:
            return False
        ent["evicted"] = True
        try:
            ent["sock"].shutdown(socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass
        ent["released"].wait(wait)
        print("[LanDrop] Closed a stalled upload so the transfer can resume")
        return True

    def part_path(self, key):
        return os.path.join(self.save_dir, ".landrop-%s.part" % key)

    def cancel_incoming(self, oid, why):
        with self.lock:
            o = self.incoming.get(oid)
            if not o:
                return False
            if o["status"] not in ("pending", "accepted"):
                return True
            o["status"] = "cancelled"
            o["finished"] = time.time()
            for i, f in enumerate(o["files"]):
                if f.get("part_key") and i not in o["locks"] and not f["done"]:
                    for p in (self.part_path(f["part_key"]), self.part_path(f["part_key"]) + ".json"):
                        try:
                            os.remove(p)
                        except OSError:
                            pass
            self.set_event(o.get("device_key"), "attempted", why)
            self.add_history({"direction": "received", "peer": o["sender_name"], "peer_os": o["sender_os"],
                              "files": [f["name"] for f in o["files"]], "bytes": o["received"],
                              "status": "cancelled", "seconds": 0, "error": why})
        print("[LanDrop] Incoming transfer from %s cancelled (%s)" % (o["sender_name"], why))
        return True

    def cleanup_parts(self, everything=False):
        """Remove resumable .part files (+ .json sidecars); everything=False keeps parts newer than PART_TTL."""
        with self.lock:
            busy = {f.get("part_key") for o in self.incoming.values() for i, f in enumerate(o["files"])
                    if i in o["locks"] and f.get("part_key")}
            d = self.save_dir
        removed = 0
        try:
            names = os.listdir(d)
        except OSError:
            return 0
        for n in names:
            if not n.startswith(".landrop-") or not (n.endswith(".part") or n.endswith(".part.json")):
                continue
            key = n[len(".landrop-"):].replace(".part.json", "").replace(".part", "")
            if key in busy:
                continue
            p = os.path.join(d, n)
            try:
                if everything or time.time() - os.path.getmtime(p) > PART_TTL:
                    os.remove(p)
                    if n.endswith(".part"):
                        removed += 1
            except OSError:
                pass
        return removed

    # ---- shares ("Send to Phone") ----------------------------------------- #
    def share_url(self, token):
        return "%s://%s:%d/share/%s" % (self.scheme(), self.ip, self.port, token)

    @staticmethod
    def share_status(s, now=None):
        now = now or time.time()
        if s["revoked"]:
            return "revoked"
        if s["used"]:
            return "used"
        if now > s["expires"]:
            return "expired"
        return "active"

    def public_share(self, s, now=None):
        now = now or time.time()
        st = self.share_status(s, now)
        p = {"token": s["token"], "kind": s["kind"], "name": s["name"], "size": s["size"], "files": len(s["files"]),
             "url": self.share_url(s["token"]), "status": st, "one_time": s["one_time"],
             "downloads": s["downloads"], "expires_in": round(s["expires"] - now, 1) if st == "active" else 0,
             "created": s["created"], "paths": [f[1] for f in s["files"][:20]]}
        if s["kind"] == "text":
            p["preview"] = s["text"][:120]
        return p

    def end_share(self, s):
        if not s.get("ended"):
            s["ended"] = time.time()
        if s.get("dir"):
            shutil.rmtree(s["dir"], ignore_errors=True)
            s["dir"] = None

    def sweep_shares(self):
        now = time.time()
        with self.lock:
            for k in list(self.shares):
                s = self.shares[k]
                if self.share_status(s, now) != "active":
                    self.end_share(s)
                    if now - s["ended"] > 600:
                        del self.shares[k]

    def add_text(self, entry):
        entry.update({"id": secrets.token_hex(6), "time": time.time(), "is_link": is_link(entry.get("text"))})
        with self.lock:
            self.texts.insert(0, entry)
            del self.texts[50:]
        return entry["id"]


def _os_notify(title, msg):
    try:
        if sys.platform == "darwin":
            q = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
            subprocess.run(["osascript", "-e", 'display notification "%s" with title "%s"' % (q(msg), q(title))],
                           timeout=10, capture_output=True)
        elif sys.platform.startswith("win"):
            q = lambda s: s.replace("'", "''")
            ps = ("Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; "
                  "$n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Information; "
                  "$n.Visible = $true; $n.ShowBalloonTip(5000, '%s', '%s', 'Info'); Start-Sleep -Seconds 6; $n.Dispose()"
                  % (q(title), q(msg)))
            subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps], timeout=20,
                           capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        elif shutil.which("notify-send"):
            subprocess.run(["notify-send", "-a", "LanDrop", title, msg], timeout=10, capture_output=True)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# UDP discovery
# --------------------------------------------------------------------------- #

def discovery_loop(node):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    bound = True
    try:
        sock.bind(("", DISCOVERY_PORT))
    except OSError as e:
        bound = False
        print("[LanDrop] Warning: could not listen on UDP %d (%s). "
              "Auto-discovery may not work; use manual IP:Port." % (DISCOVERY_PORT, e))
    sock.settimeout(0.5)

    def beacon_payload(kind="hello"):
        m = {"landrop": PROTO_VERSION, "type": kind, "id": node.id, "name": node.name, "os": node.os,
             "ip": node.ip, "port": node.port, "scheme": node.scheme(), "v": APP_VERSION}
        if node.scheme() == "https" and node.tls:
            m["tls_fp"] = node.tls[2]
        return json.dumps(m).encode("utf-8")

    def send_beacon(kind="hello"):
        if node.ip.startswith("127."):
            node.ip = get_lan_ip()
        data = beacon_payload(kind)
        targets = {("255.255.255.255", DISCOVERY_PORT), ("127.0.0.1", DISCOVERY_PORT)}
        parts = node.ip.split(".")
        if len(parts) == 4:
            targets.add((".".join(parts[:3] + ["255"]), DISCOVERY_PORT))
        for t in targets:
            try:
                sock.sendto(data, t)
            except OSError:
                pass

    last_beacon = 0.0
    while node.running:
        now = time.time()
        if now - last_beacon >= BEACON_INTERVAL:
            send_beacon()
            last_beacon = now
        if not bound:
            time.sleep(0.5)
            continue
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            continue
        try:
            msg = json.loads(data.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(msg, dict) or "landrop" not in msg:
            continue
        node.note_peer(msg, addr[0])
        # Unicast a reply to a newcomer's hello so discovery is quick.
        if msg.get("type") == "hello" and msg.get("id") != node.id:
            try:
                sock.sendto(beacon_payload("reply"), addr)
            except OSError:
                pass
    try:
        send_beacon("bye")   # tell peers we are leaving so their device list updates at once
    except Exception:
        pass
    try:
        sock.close()
    except OSError:
        pass


def maintenance_loop(node):
    """Expire phone shares; remove stale resumable .part files (default after 24 h)."""
    n = node.cleanup_parts(False)
    if n:
        print("[LanDrop] Removed %d stale partial file(s)." % n)
    last = time.time()
    while node.running:
        for _ in range(30):
            if not node.running:
                return
            time.sleep(0.5)
        node.sweep_shares()
        if time.time() - last > 3600:
            node.cleanup_parts(False)
            last = time.time()


# --------------------------------------------------------------------------- #
# Outgoing transfers (sender side)
# --------------------------------------------------------------------------- #

def _peer_headers(t):
    return {"X-LanDrop-Pin": t["pin"]} if t.get("pin") else {}


def upload_one(node, t, pa, offer_id, idx, path, sha, offset):
    size = os.path.getsize(path)
    if offset > size:
        offset = 0
    with node.lock:
        t["sent"] += offset - t["files"][idx]["sent"]
        t["files"][idx]["sent"] = offset
        t["resumed"] = t.get("resumed", 0) + offset
        t["rate"].reset(t["sent"])
    conn = peer_conn(pa, 60)
    sent_now = 0
    try:
        try:
            conn.putrequest("POST", "/api/upload/%s/%d" % (urllib.parse.quote(offer_id), idx))
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(size - offset))
            conn.putheader("X-Filename", urllib.parse.quote(os.path.basename(path)))
            conn.putheader("X-SHA256", sha)
            if offset:
                conn.putheader("X-Resume-Offset", str(offset))
            for k, v in _peer_headers(t).items():
                conn.putheader(k, v)
            conn.endheaders()
            if conn.sock is not None:
                enable_keepalive(conn.sock)
            with open(path, "rb") as f:
                f.seek(offset)
                while True:
                    if t.get("cancel"):
                        raise Cancelled()
                    if DROP_AFTER and sent_now >= DROP_AFTER and not _drop_state["done"]:
                        _drop_state["done"] = True
                        raise ConnectionResetError("simulated network drop")
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    conn.send(chunk)
                    sent_now += len(chunk)
                    with node.lock:
                        t["files"][idx]["sent"] += len(chunk)
                        t["sent"] += len(chunk)
                        t["rate"].add(t["sent"])
                    if THROTTLE_KBPS:
                        time.sleep(len(chunk) / (THROTTLE_KBPS * 1024.0))
            r = conn.getresponse()
            raw = r.read()
        except Cancelled:
            raise
        except (OSError, http.client.HTTPException) as e:
            if t.get("cancel"):
                raise Cancelled()
            raise ConnectionError(str(e) or e.__class__.__name__)
        try:
            info = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            info = {}
        if r.status == 422 or info.get("verify") == "mismatch":
            t["files"][idx]["verify"] = "mismatch"
            raise StopUpload("SHA-256 mismatch: receiver rejected %s" % os.path.basename(path))
        if r.status == 409:
            raise ConnectionError("receiver asked to resync (%s)" % info.get("error"))
        if r.status == 410:
            raise _ReceiverCancelled()
        if r.status == 401:
            raise StopUpload("PIN required: the receiver has a LanDrop PIN - enter it and send again")
        if r.status != 200:
            msg = "upload failed (HTTP %s): %s" % (r.status, raw[:200].decode("utf-8", "replace"))
            if r.status in (403, 404):
                raise StopUpload(msg)
            raise ConnectionError(msg)
        if str(info.get("sha256", "")).lower() != sha:
            t["files"][idx]["verify"] = "mismatch"
            raise StopUpload("SHA-256 mismatch: receiver reported a different hash for %s" % os.path.basename(path))
        t["files"][idx]["verify"] = "verified"
    finally:
        conn.close()


class _ReceiverCancelled(Exception):
    pass


def upload_with_resume(node, t, pa, offer_id, idx, path, sha):
    """Upload one file, retrying after network drops. Each attempt first asks the receiver how many
    bytes it already holds (GET /api/resume/...) and continues from there; v1.0 receivers answer 404
    and simply get the whole file again. The receiver verifies the full-file SHA-256 at the end."""
    last = None
    for attempt in range(UPLOAD_ATTEMPTS):
        if t.get("cancel"):
            raise Cancelled()
        if attempt:
            time.sleep(min(0.5 * (2 ** (attempt - 1)), 10.0))
        offset = 0
        try:
            st, info = http_json_pa(pa, "GET", "/api/resume/%s/%d" % (urllib.parse.quote(offer_id), idx), timeout=10)
        except Exception as e:
            last = e
            continue
        if st == 409:
            if info.get("busy"):
                last = "receiver still busy with the previous attempt"
                continue
            if info.get("status") == "cancelled":
                raise _ReceiverCancelled()
            raise StopUpload("receiver stopped the transfer (offer %s)" % info.get("status"))
        if st == 200:
            if info.get("done"):
                t["files"][idx]["verify"] = "verified"
                return
            if info.get("resumable"):
                try:
                    offset = int(info.get("offset") or 0)
                except (TypeError, ValueError):
                    offset = 0
        try:
            upload_one(node, t, pa, offer_id, idx, path, sha, offset)
            if offset:
                print("[LanDrop] Resumed %s at byte %d" % (os.path.basename(path), offset))
            return
        except ConnectionError as e:
            last = e
            with node.lock:
                t["resumes"] = t.get("resumes", 0) + 1
            print("[LanDrop] Upload of %s interrupted (%s) - resuming" % (os.path.basename(path), e))
    raise RuntimeError("upload failed after retries: %s" % last)


def outgoing_worker(node, t, file_paths):
    pa = {"ip": t["peer_ip"], "port": t["peer_port"], "scheme": t.get("scheme") or "http", "fp": t.get("tls_fp") or ""}
    pkey = t.get("peer_key")
    hashes = []
    stage_dir = t.get("stage_dir")
    try:
        # SHA-256 of each file: normally computed while the file was staged; computed now otherwise.
        hashes = [node.stage_hashes.get(p) or sha256_file(p) for p in file_paths]
        files_meta = []
        for p, h in zip(file_paths, hashes):
            m = {"name": os.path.basename(p), "size": os.path.getsize(p), "sha256": h}
            if stage_dir:
                rel = os.path.relpath(p, stage_dir)
                if os.sep in rel:
                    m["path"] = rel.replace(os.sep, "/")
            files_meta.append(m)
        with node.lock:
            t["files"] = [dict({"name": f["name"], "size": f["size"], "sent": 0, "sha256": f["sha256"],
                                "verify": None}, **({"path": f["path"]} if f.get("path") else {})) for f in files_meta]
            t["total"] = sum(f["size"] for f in files_meta)
        status, resp = http_json_pa(pa, "POST", "/api/offer", {
            "sender_id": node.id, "sender_name": node.name, "sender_os": node.os,
            "files": files_meta}, headers=_peer_headers(t))
        if status == 401:
            raise RuntimeError("PIN required: the receiver has a LanDrop PIN - enter it and send again")
        if status != 200 or "offer_id" not in resp:
            raise RuntimeError(resp.get("error") or "peer refused the offer (HTTP %s)" % status)
        offer_id = resp["offer_id"]
        t["offer_id"] = offer_id
        if resp.get("status") != "accepted":
            t["status"] = "waiting"

        deadline = time.time() + OFFER_TIMEOUT
        while resp.get("status") != "accepted":
            if t.get("cancel"):
                raise Cancelled()
            status, resp = http_json_pa(pa, "GET", "/api/offer/" + urllib.parse.quote(offer_id))
            st = resp.get("status")
            if st == "accepted":
                break
            if st in ("declined", "expired", "cancelled") or status == 404:
                t["status"] = st if st in ("declined", "cancelled") else "expired"
                raise _Done()
            if time.time() > deadline:
                t["status"] = "expired"
                raise _Done()
            time.sleep(0.4)

        t["status"] = "transferring"
        t["started"] = time.time()
        for idx, path in enumerate(file_paths):
            upload_with_resume(node, t, pa, offer_id, idx, path, hashes[idx])
        t["status"] = "completed"
        node.clear_event(pkey)
        print("[LanDrop] Sent %d file(s) to %s (SHA-256 verified)" % (len(file_paths), t["peer_name"]))
        node.notify("LanDrop - sent", "Sent %d file(s) to %s" % (len(file_paths), t["peer_name"]))
    except Cancelled:
        t["status"] = "cancelled"
        if t.get("offer_id"):
            try:
                http_json_pa(pa, "POST", "/api/offer/%s/cancel" % urllib.parse.quote(t["offer_id"]),
                             {"reason": "sender cancelled"}, timeout=5)
            except Exception:
                pass
        print("[LanDrop] Transfer to %s cancelled" % t["peer_name"])
    except _ReceiverCancelled:
        t["status"] = "cancelled"
        t["error"] = "cancelled by the receiver"
        node.set_event(pkey, "attempted", "%s cancelled the transfer" % t["peer_name"])
        print("[LanDrop] Transfer to %s cancelled by the receiver" % t["peer_name"])
    except _Done:
        print("[LanDrop] Transfer to %s was %s" % (t["peer_name"], t["status"]))
        if t["status"] == "declined":
            node.set_event(pkey, "declined", "%s declined your files" % t["peer_name"])
        elif t["status"] == "cancelled":
            node.set_event(pkey, "attempted", "%s cancelled the transfer" % t["peer_name"])
        else:
            node.set_event(pkey, "attempted", "Offer to %s expired" % t["peer_name"])
    except Exception as e:
        if t["status"] not in ("declined", "expired", "cancelled"):
            t["status"] = "failed"
        t["error"] = str(e)
        if "SHA-256 mismatch" in str(e) or "PIN" in str(e):
            node.set_event(pkey, "attempted", str(e))
        print("[LanDrop] Transfer to %s failed: %s" % (t["peer_name"], e))
    finally:
        t["finished"] = time.time()
        with node.lock:
            entry = {
                "direction": "sent", "peer": t["peer_name"], "peer_os": t.get("peer_os", ""),
                "files": [f.get("path") or f["name"] for f in t["files"]], "bytes": t["sent"],
                "status": t["status"],
                "verified": verdict([f.get("verify") for f in t["files"]]) if t["files"] else "unchecked",
                "sha256": hashes,
                "seconds": round(t["finished"] - t["started"], 2) if t.get("started") else 0,
            }
            if t.get("error"):
                entry["error"] = t["error"]
            node.add_history(entry)
        # Clean up temporary staged uploads created by the browser UI.
        for p in file_paths:
            node.stage_hashes.pop(p, None)
        if stage_dir:
            shutil.rmtree(stage_dir, ignore_errors=True)


def public_outgoing(t):
    elapsed = 0.0
    if t.get("started"):
        elapsed = (t.get("finished") or time.time()) - t["started"]
    speed = round(max(0, t["sent"] - t.get("resumed", 0)) / elapsed, 1) if elapsed > 0 else 0
    eta = None
    if t["status"] == "transferring":
        r = t["rate"].value()
        if r > 0:
            speed = round(r, 1)
        eta = eta_for(t["sent"], t["total"], speed)
    return {
        "transfer_id": t["transfer_id"], "peer_name": t["peer_name"], "peer_os": t.get("peer_os", ""),
        "peer_ip": t["peer_ip"], "peer_port": t["peer_port"], "status": t["status"],
        "files": [dict(f) for f in t["files"][:STATE_ACTIVE_CAP]], "file_count": len(t["files"]),
        "files_truncated": len(t["files"]) > STATE_ACTIVE_CAP,
        "verified": "verified" if t["files"] and all(f.get("verify") == "verified" for f in t["files"]) else "",
        "total": t["total"], "sent": t["sent"],
        "speed": speed, "speed_mbps": mbps(speed), "eta": eta, "resumes": t.get("resumes", 0),
        "scheme": t.get("scheme") or "http",
        "error": t.get("error"), "created": t["created"],
    }


# --------------------------------------------------------------------------- #
# HTTP handler
# --------------------------------------------------------------------------- #

# These act on this computer (its files, settings and outgoing sends): local clients only.
LOCAL_ONLY = {"/api/stage", "/api/send", "/api/probe", "/api/settings", "/api/reveal", "/api/open-folder",
              "/api/cancel", "/api/share", "/api/share/revoke", "/api/text/send", "/api/cleanup-parts"}


class _WFileWriter:
    """Unseekable write-only stream for zipfile (streams a .zip straight to the socket)."""

    def __init__(self, wfile):
        self.wfile = wfile

    def write(self, b):
        self.wfile.write(b)
        return len(b)

    def flush(self):
        self.wfile.flush()


class Handler(BaseHTTPRequestHandler):
    server_version = "LanDrop/" + APP_VERSION
    protocol_version = "HTTP/1.1"
    node = None  # set on the bound subclass

    def log_message(self, fmt, *args):
        if os.environ.get("LANDROP_VERBOSE"):
            sys.stderr.write("[http] " + (fmt % args) + "\n")

    # ---- responses ------------------------------------------------------- #
    def send_json(self, obj, status=200):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (ConnectionError, BrokenPipeError):
            pass

    def send_html(self, text, status=200):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def content_length(self):
        try:
            return int(self.headers.get("Content-Length"))
        except (TypeError, ValueError):
            return None

    def read_json(self, limit=MAX_JSON):
        length = self.content_length()
        if not length or length <= 0 or length > limit:
            raise ValueError("invalid JSON body length")
        self._body_consumed = True
        data = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("invalid JSON body")
        return data

    def drain(self):
        """Discard an unread request body so keep-alive connections stay in sync."""
        if getattr(self, "_body_consumed", False):
            return
        self._body_consumed = True
        remaining = self.content_length() or 0
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(CHUNK, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            self.close_connection = True

    def is_local(self):
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1") or \
            self.client_address[0] == self.node.ip

    def is_tls(self):
        return ssl is not None and isinstance(self.connection, ssl.SSLSocket)

    def note_browser(self):
        """A phone/tablet/browser opened the page or polls state: show it as a connected device."""
        if self.is_local():
            return
        ip = self.client_address[0]
        self.node.touch_device("browser:" + ip, name=guess_device(self.headers.get("User-Agent")),
                               ip=ip, os_name="Browser", kind="browser")

    def pin_ok(self, sender_id, query=None):
        node = self.node
        if not node.pin_required() or node.is_trusted(sender_id):
            return True
        got = self.headers.get("X-LanDrop-Pin") or ""
        if not got and query:
            got = (query.get("pin") or [""])[0]
        return hmac.compare_digest(got.strip().encode("utf-8"), str(node.settings.get("pin_code")).encode("utf-8"))

    def send_pin_required(self):
        return self.send_json({"error": "PIN required - enter this computer's LanDrop PIN", "pin_required": True}, 401)

    def wants_https_redirect(self):
        return self.node.scheme() == "https" and not self.is_tls() and not self.is_local()

    def redirect_https(self):
        host = self.headers.get("Host") or "%s:%d" % (self.node.ip, self.node.port)
        self.send_response(302)
        self.send_header("Location", "https://" + host + self.path)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ---- GET ------------------------------------------------------------- #
    def do_HEAD(self):
        return self.do_GET()

    def do_GET(self):
        node = self.node
        url = urllib.parse.urlsplit(self.path)
        path = url.path
        if path in ("/", "/index.html"):
            if self.wants_https_redirect():
                return self.redirect_https()
            self.note_browser()
            return self.send_html(INDEX_HTML)
        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/api/state":
            self.note_browser()
            local = self.is_local()
            node.expire_offers()
            with node.lock:
                incoming = [node.public_offer(o) for o in node.incoming.values()] if local else []
                outgoing = [public_outgoing(t) for t in node.outgoing.values()] if local else []
                history = list(node.history) if local else []
                trusted = sorted(node.trusted)
                texts = [dict(t) for t in node.texts] if local else []
                now = time.time()
                shares = sorted((node.public_share(s, now) for s in node.shares.values()),
                                key=lambda s: -s["created"]) if local else []
                scheme = node.scheme()
            incoming.sort(key=lambda o: -o["age"])
            outgoing.sort(key=lambda t: -t["created"])
            return self.send_json({
                "self": {"id": node.id, "name": node.name, "os": node.os, "ip": node.ip,
                         "port": node.port, "url": "%s://%s:%d" % (scheme, node.ip, node.port),
                         "save_dir": node.save_dir if local else "", "local": local,
                         "default_port": DEFAULT_HTTP_PORT,
                         "port_fallback": node.port != DEFAULT_HTTP_PORT,
                         "requested_port": node.requested_port, "discovery_port": DISCOVERY_PORT,
                         "scheme": scheme, "https": scheme == "https",
                         "tls_fp": node.tls[2] if node.tls else "", "version": APP_VERSION,
                         "pin_required": node.pin_required(), "features": FEATURES, "edition": EDITION},
                "peers": node.peer_list(),
                "devices": node.device_list() if local else [],
                "incoming": incoming,
                "outgoing": outgoing,
                "history": history,
                "auto_accept_trusted": node.auto_accept_trusted,
                "trusted": trusted,
                "settings": node.settings_pub() if local else {},
                "texts": texts,
                "shares": shares,
            })
        if path == "/api/settings":
            if not self.is_local():
                return self.send_json({"error": "settings are only available on this computer"}, 403)
            return self.send_json(node.settings_pub())
        m = re.match(r"^/share/([A-Za-z0-9_-]{8,64})(/download)?/?$", path)
        if m:
            if self.wants_https_redirect():
                return self.redirect_https()
            return self.serve_share(m.group(1), bool(m.group(2)))
        m = re.match(r"^/api/resume/([^/]+)/(\d+)$", path)
        if m:
            return self.handle_resume_query(urllib.parse.unquote(m.group(1)), int(m.group(2)))
        m = re.match(r"^/api/offer/([^/]+)$", path)
        if m:
            oid = urllib.parse.unquote(m.group(1))
            node.expire_offers()
            with node.lock:
                o = node.incoming.get(oid)
                if not o:
                    return self.send_json({"error": "unknown offer"}, 404)
                return self.send_json({"offer_id": oid, "status": o["status"]})
        if path == "/api/ping":
            return self.send_json({"landrop": PROTO_VERSION, "id": node.id, "name": node.name,
                                   "os": node.os, "version": APP_VERSION, "scheme": node.scheme(),
                                   "pin_required": node.pin_required(), "features": FEATURES})
        return self.send_json({"error": "not found"}, 404)

    # ---- POST ------------------------------------------------------------ #
    def do_POST(self):
        node = self.node
        self._body_consumed = False
        url = urllib.parse.urlsplit(self.path)
        path = url.path
        query = urllib.parse.parse_qs(url.query)
        if path in LOCAL_ONLY and not self.is_local():
            self.drain()
            return self.send_json({"error": "only available on this computer"}, 403)
        try:
            if path == "/api/offer":
                body = self.read_json(MAX_OFFER_JSON)
                sid = str(body.get("sender_id") or "")[:64]
                if not self.pin_ok(sid, query):
                    ip = self.client_address[0]
                    key = node.device_key_for(sid, ip)
                    node.touch_device(key, name=str(body.get("sender_name") or "")[:64] or None, ip=ip,
                                      os_name=str(body.get("sender_os") or "")[:32] or None,
                                      kind="browser" if key.startswith("browser:") else "peer",
                                      event="attempted", detail="Rejected: wrong or missing PIN")
                    return self.send_pin_required()
                offer = node.add_incoming_offer(body, self.client_address[0])
                print("[LanDrop] Incoming offer from %s (%s): %d file(s)%s" %
                      (offer["sender_name"], offer["sender_ip"], len(offer["files"]),
                       " [auto-accepted]" if offer["auto"] else ""))
                return self.send_json({"offer_id": offer["offer_id"], "status": offer["status"], "resume": True})

            if path == "/api/text":
                return self.handle_text_incoming(self.read_json(), query)

            m = re.match(r"^/api/offer/([^/]+)/(accept|decline|cancel)$", path)
            if m:
                oid = urllib.parse.unquote(m.group(1))
                if m.group(2) == "cancel":
                    self.drain()
                    with node.lock:
                        o = node.incoming.get(oid)
                    if not o:
                        return self.send_json({"error": "unknown offer"}, 404)
                    node.cancel_incoming(oid, "%s cancelled the transfer" % o["sender_name"])
                    return self.send_json({"ok": True, "status": "cancelled"})
                return self.handle_decision(oid, m.group(2))

            m = re.match(r"^/api/upload/([^/]+)(?:/(\d+))?$", path)
            if m:
                return self.handle_upload(urllib.parse.unquote(m.group(1)),
                                          int(m.group(2)) if m.group(2) is not None else None, query)

            if path == "/api/stage":
                return self.handle_stage(query)
            if path == "/api/send":
                return self.handle_send(self.read_json())
            if path == "/api/probe":
                return self.handle_probe(self.read_json())

            if path == "/api/settings":
                code, res = node.apply_settings(self.read_json())
                return self.send_json(res, code)

            if path == "/api/reveal":
                self.drain()
                ok = open_folder(node.save_dir)
                return self.send_json({"ok": ok, "save_dir": node.save_dir})

            if path == "/api/open-folder":
                body = self.read_json() if (self.content_length() or 0) > 0 else {}
                try:
                    target = resolve_in_save_dir(node.save_dir, body.get("path") or "")
                except PermissionError:
                    return self.send_json({"error": "path is outside the save folder"}, 403)
                except (FileNotFoundError, OSError):
                    return self.send_json({"error": "file not found in the save folder"}, 404)
                cmd = reveal_command(target, os.path.isdir(target))
                ok = True
                if not os.environ.get("LANDROP_OPEN_DRYRUN"):
                    try:
                        if sys.platform.startswith("win") and len(cmd) == 2 and cmd[0] == "explorer" \
                                and cmd[1].startswith("/select,"):
                            subprocess.Popen('explorer /select,"%s"' % target)
                        else:
                            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    except OSError:
                        ok = False
                return self.send_json({"ok": ok, "path": target, "command": cmd})

            if path == "/api/cleanup-parts":
                self.drain()
                return self.send_json({"ok": True, "removed": node.cleanup_parts(True)})

            if path == "/api/cancel":
                body = self.read_json()
                if body.get("offer_id"):
                    return self.send_json({"ok": node.cancel_incoming(str(body["offer_id"]),
                                                                      "You cancelled this transfer")})
                with node.lock:
                    t = node.outgoing.get(str(body.get("transfer_id")))
                    if t:
                        t["cancel"] = True
                return self.send_json({"ok": bool(t)})

            if path == "/api/share":
                return self.handle_share_create(self.read_json())
            if path == "/api/share/revoke":
                body = self.read_json()
                with node.lock:
                    s = node.shares.get(str(body.get("token")))
                    if s:
                        s["revoked"] = True
                        node.end_share(s)
                if not s:
                    return self.send_json({"error": "unknown share"}, 404)
                return self.send_json({"ok": True, "status": "revoked"})
            if path == "/api/text/send":
                return self.handle_text_send(self.read_json())
        except ValueError as e:
            self.drain()
            return self.send_json({"error": str(e)}, 400)
        except (ConnectionError, BrokenPipeError):
            self.close_connection = True
            return
        except Exception as e:
            self.drain()
            return self.send_json({"error": "server error: %s" % e}, 500)
        self.drain()
        return self.send_json({"error": "not found"}, 404)

    def handle_decision(self, oid, action):
        node = self.node
        body = {}
        if (self.content_length() or 0) > 0:
            body = self.read_json()
        with node.lock:
            o = node.incoming.get(oid)
            if not o:
                return self.send_json({"error": "unknown offer"}, 404)
            if o["status"] != "pending":
                return self.send_json({"error": "offer is already %s" % o["status"],
                                       "status": o["status"]}, 409)
            if action == "accept":
                o["status"] = "accepted"
                node.clear_event(o.get("device_key"))
                if body.get("trust") and o["sender_id"]:
                    node.trusted[o["sender_id"]] = o["sender_name"]
                    o["trusted"] = True
                    node.persist()
            else:
                o["status"] = "declined"
                o["finished"] = time.time()
                node.set_event(o.get("device_key"), "declined", "You declined this offer")
                node.add_history({
                    "direction": "received", "peer": o["sender_name"], "peer_os": o["sender_os"],
                    "files": [f["name"] for f in o["files"]], "bytes": 0,
                    "status": "declined", "seconds": 0})
            status = o["status"]
        print("[LanDrop] Offer from %s %s" % (o["sender_name"], status))
        return self.send_json({"offer_id": oid, "status": status})

    # ---- resume + upload (receiver) --------------------------------------- #
    def handle_resume_query(self, oid, idx):
        node = self.node
        # The sender only asks after its connection died, so a handler still holding this .part is a
        # zombie (silent socket): close it instead of answering "busy" until the sender gives up.
        o0 = node.incoming.get(oid)
        if o0 and isinstance(idx, int) and 0 <= idx < len(o0["files"]):
            node.evict_upload(o0["files"][idx].get("part_key"))
        with node.lock:
            o = node.incoming.get(oid)
            if not o:
                return self.send_json({"error": "unknown offer"}, 404)
            if idx >= len(o["files"]):
                return self.send_json({"error": "bad file index"}, 400)
            if o["status"] != "accepted":
                return self.send_json({"error": "offer is %s" % o["status"], "status": o["status"]}, 409)
            f = o["files"][idx]
            if idx in o["locks"]:
                return self.send_json({"error": "upload in progress", "busy": True, "status": o["status"]}, 409)
            if f["done"]:
                return self.send_json({"offset": f["size"], "done": True, "resumable": bool(f.get("part_key")),
                                       "status": o["status"]})
            off = 0
            if f.get("part_key"):
                try:
                    sz = os.path.getsize(node.part_path(f["part_key"]))
                    off = sz if sz <= f["size"] else 0
                except OSError:
                    off = 0
            return self.send_json({"offset": off, "done": False, "resumable": bool(f.get("part_key")),
                                   "status": o["status"]})

    def handle_upload(self, offer_id, index, query=None):
        node = self.node
        node.expire_offers()
        with node.lock:
            o = node.incoming.get(offer_id)
            status = o["status"] if o else None
        if o is None:
            self.close_connection = True
            return self.send_json({"error": "unknown offer"}, 404)
        if status != "accepted":
            self.close_connection = True
            return self.send_json({"error": "offer is %s; upload not allowed" % status,
                                   "status": status}, 403)
        if not o.get("trusted") and not self.pin_ok(o["sender_id"], query):
            self.close_connection = True
            return self.send_pin_required()

        try:
            self.connection.settimeout(UPLOAD_IDLE_TIMEOUT)     # a silent socket must not hold the file forever
        except (OSError, ValueError):
            pass
        ctype = self.headers.get("Content-Type") or ""
        if ctype.lower().startswith("multipart/form-data"):
            return self.handle_multipart_upload(o, ctype)

        length = self.content_length()
        if length is None or length < 0:
            self.close_connection = True
            return self.send_json({"error": "Content-Length required"}, 411)
        self._body_consumed = True
        try:
            offset = int(self.headers.get("X-Resume-Offset") or ((query or {}).get("offset") or ["0"])[0] or 0)
        except ValueError:
            offset = -1

        if isinstance(index, int) and 0 <= index < len(o["files"]):
            node.evict_upload(o["files"][index].get("part_key"))
        busy = False
        with node.lock:
            if index is None:
                index = next((i for i, f in enumerate(o["files"])
                              if not f["done"] and i not in o["locks"]), None)
            if index is None or index >= len(o["files"]) or o["files"][index]["done"]:
                ok = False
            elif index in o["locks"]:
                ok, busy = False, True
            else:
                ok = True
                o["locks"].add(index)
        if busy:
            self.close_connection = True
            return self.send_json({"error": "file is already being uploaded", "busy": True}, 409)
        if not ok:
            self.close_connection = True
            return self.send_json({"error": "bad or already-received file index"}, 400)

        fmeta = o["files"][index]
        if offset < 0 or offset > fmeta["size"] or (offset and not fmeta.get("part_key")) or \
                (offset and length != fmeta["size"] - offset):
            with node.lock:
                o["locks"].discard(index)
            self.close_connection = True
            return self.send_json({"error": "resume offset does not match the partial file", "offset": 0}, 409)
        hdr = self.headers.get("X-Filename")
        name = sanitize_filename(urllib.parse.unquote(hdr)) if hdr and not fmeta.get("rel_path") else fmeta["name"]
        expected = (self.headers.get("X-SHA256") or "").strip().lower()
        expected = expected if SHA_RE.match(expected) else None
        with node.lock:
            if o["started"] is None:
                o["started"] = time.time()
        ent = None
        if fmeta.get("part_key"):
            ent = node.claim_upload(fmeta["part_key"], self.connection, offer_id, index)
        try:
            self.stream_to_disk(o, fmeta, name, self.body_reader(length), expected, offset,
                                resumable=bool(fmeta.get("part_key")), upload=ent)
            with node.lock:
                o["error"] = None
        except ShaMismatch as e:
            with node.lock:
                o["locks"].discard(index)
            self.fail_mismatch(o, fmeta, e)
            self.close_connection = True
            return self.send_json({"error": str(e), "verify": "mismatch", "sha256": e.actual}, 422)
        except Cancelled:
            with node.lock:
                o["locks"].discard(index)
            self.close_connection = True
            return self.send_json({"error": "transfer cancelled", "status": "cancelled"}, 410)
        except OffsetMismatch as e:
            with node.lock:
                o["locks"].discard(index)
            self.close_connection = True
            try:
                cur = os.path.getsize(node.part_path(fmeta["part_key"]))
            except OSError:
                cur = 0
            return self.send_json({"error": str(e), "offset": cur}, 409)
        except FinalizeError as e:
            with node.lock:
                o["locks"].discard(index)
                o["error"] = str(e)
            print("[LanDrop] %s" % e)
            self.close_connection = True
            return self.send_json({"error": str(e), "offset": fmeta["size"]}, 503)
        except Exception as e:
            with node.lock:
                o["locks"].discard(index)
                if not fmeta.get("part_key"):
                    set_received(o, fmeta, 0)
                elif not (ent and ent["evicted"]):
                    o["error"] = "upload interrupted: %s" % (e or e.__class__.__name__)
            self.close_connection = True
            return self.send_json({"error": "upload failed: %s" % e}, 400)
        finally:
            if ent is not None:
                node.release_upload(fmeta["part_key"], ent)
            try:
                self.connection.settimeout(None)
            except (OSError, ValueError):
                pass
        with node.lock:
            o["locks"].discard(index)
        node.finish_incoming_if_done(o)
        return self.send_json({"ok": True, "saved_as": fmeta["saved_as"],
                               "sha256": fmeta["sha256"], "verify": fmeta["verify"], "resumed_from": offset})

    def fail_mismatch(self, o, fmeta, e):
        node = self.node
        with node.lock:
            fmeta["verify"] = "mismatch"
            fmeta["sha256"] = e.actual
            set_received(o, fmeta, 0)
            o["status"] = "failed"
            o["finished"] = time.time()
            node.add_history({
                "direction": "received", "peer": o["sender_name"], "peer_os": o["sender_os"],
                "files": [f["name"] for f in o["files"]], "bytes": 0, "status": "failed",
                "verified": "mismatch", "sha256": [e.actual], "seconds": 0,
                "error": str(e)})
        node.set_event(o.get("device_key"), "attempted", "SHA-256 mismatch - file rejected")
        print("[LanDrop] REJECTED %s from %s: %s" % (fmeta["name"], o["sender_name"], e))

    def body_reader(self, length):
        """Yield chunks of exactly 'length' bytes from the request body."""
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(CHUNK, remaining))
            if not chunk:
                raise ConnectionError("connection closed during upload")
            remaining -= len(chunk)
            yield chunk

    def stream_to_disk(self, o, fmeta, name, chunks, expected=None, offset=0, resumable=False, upload=None):
        """Write chunks to a .part file, then move it to a unique final name (inside the file's
        sub-folder for folder transfers). Resumable uploads (peer sender + known SHA-256) use a
        deterministic .part that survives a network drop; offset > 0 appends to it. The full-file
        SHA-256 is always verified at the end."""
        node = self.node
        save_dir = node.save_dir
        h = hashlib.sha256()
        if resumable:
            part = node.part_path(fmeta["part_key"])
            if offset:
                try:
                    if os.path.getsize(part) != offset:
                        raise OffsetMismatch("resume offset does not match the partial file")
                except OSError:
                    raise OffsetMismatch("resume offset does not match the partial file")
                with open(part, "rb") as f:
                    for b in iter(lambda: f.read(CHUNK), b""):
                        h.update(b)
                mode = "ab"
            else:
                mode = "wb"
            try:
                with open(part + ".json", "w", encoding="utf-8") as f:
                    json.dump({"name": fmeta["name"], "path": fmeta.get("rel_path", ""), "size": fmeta["size"],
                               "sha256": fmeta.get("expected_sha256"), "sender_id": o["sender_id"],
                               "sender_name": o["sender_name"], "updated": time.time()}, f)
            except OSError:
                pass
        else:
            part = os.path.join(save_dir, ".landrop-%s.part" % secrets.token_hex(6))
            mode = "wb"

        def remove_part():
            for p in ([part, part + ".json"] if resumable else [part]):
                try:
                    os.remove(p)
                except OSError:
                    pass
        got = 0
        with node.lock:
            set_received(o, fmeta, offset)
            o["resumed"] = o.get("resumed", 0) + offset
            o["last_data"] = time.time()
            o["rate"].reset(o["received"])
        try:
            with open(part, mode) as out:
                for chunk in chunks:
                    out.write(chunk)
                    h.update(chunk)
                    got += len(chunk)
                    with node.lock:
                        set_received(o, fmeta, offset + got)
                        o["rate"].add(o["received"])
                        o["last_data"] = time.time()
                        cancelled = o["status"] == "cancelled"
                    if cancelled:
                        raise Cancelled()
                    if upload is not None and upload["evicted"]:
                        raise ConnectionError("superseded by a newer upload of the same file")
        except Cancelled:
            remove_part()
            raise
        except Exception:
            if not resumable:
                remove_part()
            raise
        digest = h.hexdigest()
        expected = expected or fmeta.get("expected_sha256")
        if expected and expected.lower() != digest:
            remove_part()
            raise ShaMismatch(expected.lower(), digest)
        d = save_dir
        if fmeta.get("dirs"):
            d = os.path.join(save_dir, *fmeta["dirs"])
            os.makedirs(d, exist_ok=True)
        # Reserve a unique final name atomically (O_EXCL), then replace it.
        while True:
            final = unique_path(d, name)
            try:
                fd = os.open(final, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
                os.close(fd)
            except FileExistsError:
                continue
            try:
                replace_with_retry(part, final)
            except OSError as e:
                try:                                   # never leave an empty "name (2).mp4" behind
                    if os.path.getsize(final) == 0:
                        os.remove(final)
                except OSError:
                    pass
                raise FinalizeError("could not save %s: %s (the received data is kept; the sender will retry)" %
                                    (name, e))
            break
        if resumable:
            try:
                os.remove(part + ".json")
            except OSError:
                pass
        rel = os.path.relpath(final, save_dir).replace(os.sep, "/")
        with node.lock:
            fmeta["saved_as"] = rel
            fmeta["sha256"] = digest
            fmeta["verify"] = "verified" if expected else "unchecked"
            set_received(o, fmeta, offset + got)
            fmeta["done"] = True
        print("[LanDrop] Received %s (%d bytes) from %s [%s%s]" %
              (rel, offset + got, o["sender_name"],
               "SHA-256 verified" if expected else "SHA-256 computed, sender gave none",
               ", resumed at byte %d" % offset if offset else ""))
        return final

    def handle_multipart_upload(self, o, ctype):
        """Streaming multipart/form-data receiver: saves each file part, in order."""
        node = self.node
        m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', ctype)
        length = self.content_length()
        if not m or length is None:
            self.close_connection = True
            return self.send_json({"error": "bad multipart request"}, 400)
        self._body_consumed = True
        boundary = b"--" + (m.group(1) or m.group(2)).strip().encode("latin-1")
        delim = b"\r\n" + boundary
        src = self.body_reader(length)
        buf = bytearray()
        eof = [False]

        def fill():
            if eof[0]:
                return False
            try:
                buf.extend(next(src))
                return True
            except StopIteration:
                eof[0] = True
                return False

        def readline():
            while b"\r\n" not in buf:
                if not fill():
                    line = bytes(buf)
                    buf.clear()
                    return line
            i = buf.index(b"\r\n")
            line = bytes(buf[:i])
            del buf[:i + 2]
            return line

        saved = []
        try:
            line = readline()
            while not line.startswith(boundary):
                if eof[0] and not buf:
                    raise ValueError("malformed multipart body")
                line = readline()
            while True:
                if line[len(boundary):].startswith(b"--"):
                    break
                headers = {}
                while True:
                    h = readline()
                    if not h:
                        break
                    k, _, v = h.decode("utf-8", "replace").partition(":")
                    headers[k.strip().lower()] = v.strip()
                disp = headers.get("content-disposition", "")
                fm = re.search(r"filename\*=(?:UTF-8'')?([^;]+)", disp, re.I) or \
                    re.search(r'filename="([^"]*)"', disp) or re.search(r"filename=([^;]+)", disp)
                fname = sanitize_filename(urllib.parse.unquote(fm.group(1).strip().strip('"'))) \
                    if fm else None
                ended = [None]

                def part_chunks():
                    while True:
                        i = bytes(buf).find(delim)
                        if i != -1:
                            if i > 0:
                                yield bytes(buf[:i])
                            del buf[:i + len(delim)]
                            ended[0] = True
                            return
                        keep = len(delim) - 1
                        if len(buf) > keep:
                            out = bytes(buf[:len(buf) - keep])
                            del buf[:len(buf) - keep]
                            yield out
                        if not fill():
                            # No closing boundary; treat rest as data.
                            if buf:
                                yield bytes(buf)
                                buf.clear()
                            ended[0] = False
                            return

                if fname is not None:
                    with node.lock:
                        idx = next((i for i, f in enumerate(o["files"])
                                    if not f["done"] and i not in o["locks"]), None)
                        if idx is not None:
                            o["locks"].add(idx)
                        if o["started"] is None:
                            o["started"] = time.time()
                    if idx is None:
                        raise ValueError("more files than offered")
                    fmeta = o["files"][idx]
                    try:
                        final = self.stream_to_disk(o, fmeta, fmeta["name"] if fmeta.get("rel_path") else
                                                    (fname or fmeta["name"]), part_chunks())
                    except ShaMismatch as e:
                        self.fail_mismatch(o, fmeta, e)
                        raise
                    finally:
                        with node.lock:
                            o["locks"].discard(idx)
                    saved.append(os.path.basename(final))
                else:
                    for _ in part_chunks():
                        pass
                if not ended[0]:
                    break
                # After the delimiter comes "--" (final) or optional whitespace + CRLF.
                rest = readline()
                line = boundary + rest
        except Exception as e:
            self.close_connection = True
            return self.send_json({"error": "multipart upload failed: %s" % e}, 400)
        node.finish_incoming_if_done(o)
        return self.send_json({"ok": True, "saved": saved})

    # ---- staging (sender browser -> local node) --------------------------- #
    def handle_stage(self, query):
        node = self.node
        stage_id = (query.get("stage") or [""])[0]
        if not STAGE_RE.match(stage_id or ""):
            stage_id = secrets.token_hex(8)
        name = sanitize_filename((query.get("name") or ["file"])[0])
        dirs = []
        rp = (query.get("path") or [""])[0]
        if rp:
            try:
                dirs, name = sanitize_rel_path(rp)
            except ValueError:
                self.drain()
                self.close_connection = True
                return self.send_json({"error": "rejected unsafe folder path"}, 400)
        length = self.content_length()
        if length is None or length < 0:
            self.close_connection = True
            return self.send_json({"error": "Content-Length required"}, 411)
        self._body_consumed = True
        stage_dir = os.path.join(node.stage_root, stage_id, *dirs)
        os.makedirs(stage_dir, exist_ok=True)
        tmp = os.path.join(stage_dir, ".part-" + secrets.token_hex(6))
        remaining = length
        sh = hashlib.sha256()
        try:
            with open(tmp, "wb") as out:
                while remaining > 0:
                    chunk = self.rfile.read(min(CHUNK, remaining))
                    if not chunk:
                        raise ConnectionError("upload interrupted")
                    out.write(chunk)
                    sh.update(chunk)
                    remaining -= len(chunk)
        except (ConnectionError, OSError):
            try:
                os.remove(tmp)
            except OSError:
                pass
            self.close_connection = True
            return self.send_json({"error": "upload interrupted"}, 400)
        while True:
            dest = unique_path(stage_dir, name)
            try:
                fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
                os.close(fd)
            except FileExistsError:
                continue
            os.replace(tmp, dest)
            break
        node.stage_hashes[dest] = sh.hexdigest()
        return self.send_json({"ok": True, "stage": stage_id, "name": os.path.basename(dest),
                               "path": "/".join(dirs + [os.path.basename(dest)]),
                               "size": length, "sha256": sh.hexdigest()})

    def handle_send(self, body):
        node = self.node
        stage_id = str(body.get("stage") or "")
        if not STAGE_RE.match(stage_id):
            return self.send_json({"error": "bad stage id"}, 400)
        stage_dir = os.path.join(node.stage_root, stage_id)
        if not os.path.isdir(stage_dir):
            return self.send_json({"error": "no staged files"}, 400)
        paths = [f[0] for f in collect_files(stage_dir)]
        if not paths:
            return self.send_json({"error": "no staged files"}, 400)

        peer_os = ""
        if body.get("peer_id"):
            with node.lock:
                p = node.peers.get(str(body["peer_id"]))
            if not p:
                return self.send_json({"error": "peer is no longer available"}, 404)
            pa = {"ip": p["ip"], "port": p["port"], "scheme": p.get("scheme", "http"), "fp": p.get("tls_fp", "")}
            peer_name, peer_os = p["name"], p["os"]
            peer_key = p["id"]
        else:
            try:
                pa, info = probe_peer(str(body.get("address") or ""))
            except ValueError as e:
                return self.send_json({"error": str(e)}, 400)
            except OSError as e:
                return self.send_json({"error": str(e)}, 502)
            peer_name = info.get("name") or ("%s:%d" % (pa["ip"], pa["port"]))
            peer_os = info.get("os") or ""
            peer_key = str(info.get("id") or "addr:%s:%d" % (pa["ip"], pa["port"]))
            node.touch_device(peer_key, name=peer_name, ip=pa["ip"], os_name=peer_os or None, port=pa["port"])

        tid = start_outgoing(node, pa, peer_name, peer_os, paths, stage_dir, peer_key,
                             pin=str(body.get("pin") or "").strip())
        return self.send_json({"ok": True, "transfer_id": tid})

    def handle_probe(self, body):
        try:
            pa, info = probe_peer(str(body.get("address") or ""))
        except ValueError as e:
            return self.send_json({"error": str(e)}, 400)
        except OSError as e:
            return self.send_json({"error": str(e)}, 502)
        return self.send_json({"ok": True, "ip": pa["ip"], "port": pa["port"], "scheme": pa["scheme"],
                               "name": info.get("name"), "os": info.get("os"), "id": info.get("id")})

    # ---- quick text / links ----------------------------------------------- #
    def handle_text_incoming(self, body, query):
        node = self.node
        sid = str(body.get("sender_id") or "")[:64]
        text = body.get("text")
        if not isinstance(text, str) or not text.strip():
            return self.send_json({"error": "empty text"}, 400)
        if len(text.encode("utf-8")) > MAX_TEXT:
            return self.send_json({"error": "text is limited to 64 KB"}, 413)
        if not self.pin_ok(sid, query):
            return self.send_pin_required()
        ip = self.client_address[0]
        name = str(body.get("sender_name") or "")[:64] or guess_device(self.headers.get("User-Agent"))
        os_name = str(body.get("sender_os") or "")[:32] or "Browser"
        key = node.device_key_for(sid, ip)
        node.touch_device(key, name=name, ip=ip, os_name=os_name, kind="browser" if key.startswith("browser:") else "peer")
        tid = node.add_text({"direction": "received", "peer": name, "peer_os": os_name, "ip": ip, "sender_id": sid,
                             "text": text, "trusted": node.is_trusted(sid)})
        print("[LanDrop] Text received from %s (%d chars)" % (name, len(text)))
        node.notify("LanDrop - text from " + name, text.strip()[:80])
        return self.send_json({"ok": True, "id": tid})

    def handle_text_send(self, body):
        node = self.node
        text = body.get("text")
        if not isinstance(text, str) or not text.strip():
            return self.send_json({"error": "empty text"}, 400)
        if len(text.encode("utf-8")) > MAX_TEXT:
            return self.send_json({"error": "text is limited to 64 KB"}, 413)
        targets = []
        if body.get("all") or body.get("peer_id") == "all":
            targets = [({"ip": p["ip"], "port": p["port"], "scheme": p.get("scheme", "http"), "fp": p.get("tls_fp", "")},
                        p["name"]) for p in node.peer_list()]
            if not targets:
                return self.send_json({"error": "no LanDrop devices found"}, 404)
        elif body.get("peer_id"):
            with node.lock:
                p = node.peers.get(str(body["peer_id"]))
            if not p:
                return self.send_json({"error": "peer is no longer available"}, 404)
            targets = [({"ip": p["ip"], "port": p["port"], "scheme": p.get("scheme", "http"), "fp": p.get("tls_fp", "")},
                        p["name"])]
        else:
            try:
                pa, info = probe_peer(str(body.get("address") or ""))
            except (ValueError, OSError) as e:
                return self.send_json({"error": str(e)}, 502)
            targets = [(pa, info.get("name") or pa["ip"])]
        payload = {"sender_id": node.id, "sender_name": node.name, "sender_os": node.os, "text": text}
        pin = str(body.get("pin") or "").strip()
        results = []

        def one(pa, name):
            r = {"peer": name, "ok": False}
            try:
                st, resp = http_json_pa(pa, "POST", "/api/text", payload,
                                        headers={"X-LanDrop-Pin": pin} if pin else None, timeout=8)
                r["ok"] = st == 200
                if st != 200:
                    r["error"] = resp.get("error")
                    r["pin_required"] = st == 401
            except Exception as e:
                r["error"] = str(e)
            results.append(r)
        ths = [threading.Thread(target=one, args=t) for t in targets]
        for th in ths:
            th.start()
        for th in ths:
            th.join(15)
        node.add_text({"direction": "sent", "peer": ", ".join(n for _, n in targets), "peer_os": "", "ip": "",
                       "sender_id": "", "text": text, "trusted": False})
        ok_all = all(r["ok"] for r in results) and len(results) == len(targets)
        code = 200
        if not ok_all and len(results) == 1:
            code = 401 if results[0].get("pin_required") else 502
        return self.send_json({"ok": ok_all, "results": results,
                               "error": "" if ok_all else "some devices did not receive the text"}, code)

    # ---- "Send to Phone" shares ------------------------------------------- #
    def handle_share_create(self, body):
        node = self.node
        try:
            mins = int(body.get("expiry_minutes") or 30)
        except (TypeError, ValueError):
            mins = 30
        mins = max(1, min(1440, mins))
        now = time.time()
        s = {"token": secrets.token_urlsafe(24), "kind": "", "name": "", "dir": None, "files": [], "size": 0,
             "text": "", "created": now, "expires": now + mins * share_minute(), "one_time": bool(body.get("one_time")),
             "downloads": 0, "revoked": False, "used": False, "ended": None}
        text = body.get("text")
        if isinstance(text, str) and text.strip():
            if len(text.encode("utf-8")) > MAX_TEXT:
                return self.send_json({"error": "text is limited to 64 KB"}, 413)
            s.update(kind="text", text=text, name="Text", size=len(text.encode("utf-8")))
        else:
            stage_id = str(body.get("stage") or "")
            if not STAGE_RE.match(stage_id):
                return self.send_json({"error": "bad stage id"}, 400)
            src = os.path.join(node.stage_root, stage_id)
            dst = os.path.join(node.stage_root, "share-" + s["token"])
            try:
                os.rename(src, dst)
            except OSError:
                return self.send_json({"error": "no staged files"}, 400)
            files = collect_files(dst)
            if not files:
                shutil.rmtree(dst, ignore_errors=True)
                return self.send_json({"error": "no staged files"}, 400)
            for p, _, _ in files:
                node.stage_hashes.pop(p, None)
            s.update(dir=dst, files=files, size=sum(f[2] for f in files))
            if len(files) == 1 and "/" not in files[0][1]:
                s.update(kind="file", name=files[0][1])
            else:
                top = files[0][1].split("/", 1)[0]
                same = "/" in files[0][1] and all(f[1].startswith(top + "/") for f in files)
                s.update(kind="zip", name=(top + ".zip") if same else "LanDrop-%d-files.zip" % len(files))
                if body.get("name"):
                    nm = sanitize_filename(str(body["name"]))
                    s["name"] = nm if nm.lower().endswith(".zip") else nm + ".zip"
        with node.lock:
            node.shares[s["token"]] = s
            pub = node.public_share(s)
        print("[LanDrop] Share created: %s (%s, expires in %d min%s)" %
              (s["name"], s["kind"], mins, ", one-time" if s["one_time"] else ""))
        return self.send_json({"ok": True, "share": pub, "url": pub["url"], "token": s["token"]})

    def serve_share(self, token, download):
        node = self.node
        self.note_browser()
        now = time.time()
        head = self.command == "HEAD"
        with node.lock:
            s = node.shares.get(token)
            st = node.share_status(s, now) if s else "missing"
            if s and st == "active" and not head and (download or s["kind"] == "text"):
                s["downloads"] += 1
                if s["one_time"]:
                    s["used"] = True
            snap = dict(s) if s else None
        if not snap or st != "active":
            msg = {"missing": "This link does not exist.", "revoked": "This link was revoked.",
                   "expired": "This link has expired.", "used": "This one-time link was already used."}[st]
            return self.send_html(share_page("Link unavailable", '<h1>Link unavailable</h1><p class="m">%s</p>'
                                             '<p class="m">Ask for a new QR code in LanDrop.</p>' % msg), 410)
        if snap["kind"] == "text":
            link = ""
            if is_link(snap["text"]):
                link = '<a class="b" href="%s" rel="noreferrer">Open link</a>' % html_esc(snap["text"].strip())
            body = ('<h1>Text from LanDrop</h1><pre id="t">%s</pre>%s<button onclick="%s">Copy</button>'
                    % (html_esc(snap["text"]), link, html_esc(COPY_JS)))
            return self.send_html(share_page("Text", body))
        if not download:
            lst = ""
            if snap["kind"] == "zip":
                items = ["<li>%s</li>" % html_esc(f[1]) for f in snap["files"][:50]]
                if len(snap["files"]) > 50:
                    items.append("<li>&hellip; and %d more</li>" % (len(snap["files"]) - 50))
                lst = "<ul>" + "".join(items) + "</ul>"
            note = "Link expires in %d min" % max(1, int((snap["expires"] - now + 59) // 60))
            if snap["one_time"]:
                note += " &middot; one-time download"
            body = ('<h1>%s</h1><p class="m">%s &middot; %d file(s) from %s</p>%s'
                    '<a class="b" href="/share/%s/download">Download</a><p class="m" style="margin-top:14px">%s</p>'
                    % (html_esc(snap["name"]), fmt_size(snap["size"]), len(snap["files"]), html_esc(node.name), lst,
                       urllib.parse.quote(token), note))
            return self.send_html(share_page(snap["name"], body))

        def finish():
            if snap["one_time"]:
                with node.lock:
                    node.end_share(s)
        if snap["kind"] == "file":
            p, _, size = snap["files"][0]
            try:
                f = open(p, "rb")
            except OSError:
                return self.send_json({"error": "file is no longer available"}, 410)
            with f:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("Content-Disposition", content_disposition(snap["name"]))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if not head:
                    shutil.copyfileobj(f, self.wfile, CHUNK)
            if not head:
                finish()
            print("[LanDrop] Share downloaded: %s" % snap["name"])
            return
        # Folder / multi-file share: stream a .zip built on the fly (stored, no temp file).
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", content_disposition(snap["name"]))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if head:
            return
        with zipfile.ZipFile(_WFileWriter(self.wfile), "w", zipfile.ZIP_STORED) as zf:
            for p, rel, size in snap["files"]:
                try:
                    zi = zipfile.ZipInfo.from_file(p, arcname=rel)
                except OSError:
                    continue
                zi.compress_type = zipfile.ZIP_STORED
                with open(p, "rb") as src, zf.open(zi, "w", force_zip64=size > 0x7FFFFFFF) as dst:
                    shutil.copyfileobj(src, dst, CHUNK)
        try:
            self.wfile.flush()
        except OSError:
            pass
        finish()
        print("[LanDrop] Share downloaded: %s" % snap["name"])


def start_outgoing(node, pa, peer_name, peer_os, paths, stage_dir, peer_key=None, pin=""):
    tid = secrets.token_hex(8)
    t = {"transfer_id": tid, "peer_key": peer_key, "peer_name": peer_name, "peer_os": peer_os,
         "peer_ip": pa["ip"], "peer_port": pa["port"], "scheme": pa.get("scheme") or "http", "tls_fp": pa.get("fp") or "",
         "pin": pin, "status": "offering", "files": [], "total": 0, "sent": 0,
         "created": time.time(), "started": None, "finished": None, "resumes": 0, "rate": RateMeter(),
         "stage_dir": stage_dir, "error": None}
    with node.lock:
        node.outgoing[tid] = t
        finished = sorted((k for k, v in node.outgoing.items()
                           if v["status"] in ("completed", "declined", "failed", "expired", "cancelled")),
                          key=lambda k: node.outgoing[k]["created"])
        while len(node.outgoing) > 40 and finished:
            del node.outgoing[finished.pop(0)]
    threading.Thread(target=outgoing_worker, args=(node, t, paths), daemon=True).start()
    return tid


# --------------------------------------------------------------------------- #
# Embedded UI
# --------------------------------------------------------------------------- #

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LanDrop</title>
<style>
  :root { --bg:#0b0f17; --panel:#121826; --panel2:#182033; --line:#24304a; --text:#e6ecf7;
          --muted:#8b98b3; --accent:#4f8cff; --accent2:#7c5cff; --good:#2ecc8f; --bad:#ff5d6c; --warn:#ffb84d; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
         background:radial-gradient(1200px 600px at 20% -10%, #16213d 0%, var(--bg) 60%); color:var(--text); min-height:100vh; }
  header { display:flex; flex-wrap:wrap; gap:12px; align-items:center; justify-content:space-between;
           padding:18px 24px; border-bottom:1px solid var(--line); background:rgba(10,14,22,.7); position:sticky; top:0; z-index:5;}
  .brand { display:flex; align-items:center; gap:12px; font-weight:700; font-size:20px; }
  .logo { width:36px; height:36px; border-radius:10px; background:linear-gradient(135deg,var(--accent),var(--accent2));
          display:grid; place-items:center; font-size:18px; box-shadow:0 0 24px rgba(79,140,255,.45); }
  .me { color:var(--muted); font-size:13px; font-weight:500; }
  .hdr-right { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  .urlbox { display:flex; align-items:center; gap:8px; background:var(--panel); border:1px solid var(--line);
            padding:8px 12px; border-radius:12px; font-size:13px; flex-wrap:wrap; }
  .urlbox code { color:#9cc2ff; font-size:14px; word-break:break-all; }
  main { max-width:1180px; margin:0 auto; padding:22px; display:grid; grid-template-columns: 1.1fr .9fr; gap:18px; }
  @media (max-width: 860px) { main { grid-template-columns:1fr; } }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:16px; padding:18px; margin-bottom:18px; }
  main > section > .card:last-child { margin-bottom:0; }
  h2 { margin:0 0 12px; font-size:15px; letter-spacing:.04em; text-transform:uppercase; color:var(--muted); }
  #drop { border:2px dashed #314066; border-radius:14px; padding:22px; text-align:center; color:var(--muted);
          transition:.15s; background:var(--panel2); }
  #drop.hover { border-color:var(--accent); background:#1b2742; color:var(--text); }
  #drop strong { color:var(--text); }
  .pickrow { display:flex; gap:8px; justify-content:center; margin-top:10px; flex-wrap:wrap; }
  .filelist { margin-top:10px; font-size:13px; color:var(--muted); max-height:140px; overflow:auto; text-align:left; }
  .peers { display:grid; grid-template-columns:repeat(auto-fill,minmax(150px,1fr)); gap:12px; margin-top:14px; }
  .peer { background:var(--panel2); border:1px solid var(--line); border-radius:14px; padding:16px 10px; text-align:center;
          cursor:pointer; transition:.15s; position:relative; }
  .peer:hover, .peer.hover { transform:translateY(-2px); border-color:var(--accent); box-shadow:0 0 0 3px rgba(79,140,255,.2); }
  .peer .icon { font-size:38px; line-height:1; }
  .peer .pname { margin-top:8px; font-weight:600; word-break:break-word; }
  .peer .pmeta { font-size:12px; color:var(--muted); margin-top:2px; }
  .peer .star { position:absolute; top:8px; right:10px; color:var(--warn); font-size:14px; }
  .empty { color:var(--muted); font-size:14px; padding:14px; text-align:center; grid-column:1/-1; }
  .row { display:flex; gap:8px; margin-top:14px; flex-wrap:wrap; align-items:center; }
  input[type=text], input[type=password], select, textarea { flex:1; min-width:140px; background:#0d1320; border:1px solid var(--line); color:var(--text);
                     padding:10px 12px; border-radius:10px; font-size:14px; font-family:inherit; }
  textarea { width:100%; min-height:72px; resize:vertical; }
  select { flex:0 1 auto; }
  button { background:var(--accent); color:white; border:0; padding:10px 14px; border-radius:10px; cursor:pointer; font-weight:600; font-size:14px; }
  button.secondary { background:#26324c; }
  button.good { background:var(--good); color:#04150d; }
  button.bad { background:var(--bad); }
  button.small { padding:5px 10px; font-size:12px; border-radius:8px; }
  button:disabled { opacity:.5; cursor:default; }
  .item { background:var(--panel2); border:1px solid var(--line); border-radius:12px; padding:12px; margin-bottom:10px; font-size:14px; }
  .top { display:flex; justify-content:space-between; gap:8px; align-items:center; }
  .bar { height:8px; background:#0b1120; border-radius:6px; overflow:hidden; margin-top:8px; }
  .bar > div { height:100%; width:0; background:linear-gradient(90deg,var(--accent),var(--accent2)); transition:width .25s; }
  .meta { color:var(--muted); font-size:12px; margin-top:6px; display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap; align-items:center; }
  .acts { display:flex; gap:6px; flex-wrap:wrap; margin-top:8px; }
  .batchlist { max-height:160px; overflow:auto; font-size:12px; color:var(--muted); margin-top:6px; word-break:break-all; }
  .batchfiles summary { cursor:pointer; color:#9cc2ff; font-size:12px; margin-top:8px; }
  .tag { font-size:11px; padding:3px 8px; border-radius:999px; background:#26324c; text-transform:uppercase; letter-spacing:.04em; white-space:nowrap; }
  .tag.completed, .tag.active { background:rgba(46,204,143,.18); color:var(--good); }
  .tag.declined, .tag.failed, .tag.expired, .tag.revoked { background:rgba(255,93,108,.18); color:var(--bad); }
  .tag.cancelled, .tag.used { background:rgba(139,152,179,.2); color:#c3cbe0; }
  .tag.waiting, .tag.pending, .tag.offering { background:rgba(255,184,77,.18); color:var(--warn); }
  .tag.transferring, .tag.accepted { background:rgba(79,140,255,.2); color:#9cc2ff; }
  label.toggle { display:flex; align-items:center; gap:8px; font-size:13px; color:var(--muted); cursor:pointer; }
  .overlay { position:fixed; inset:0; background:rgba(4,6,12,.65); display:none; align-items:center; justify-content:center; z-index:20; padding:16px; }
  .overlay.show { display:flex; }
  .modal { width:min(440px,100%); background:var(--panel); border:1px solid #3a4d78; border-radius:20px; padding:24px; text-align:center; max-height:92vh; overflow:auto; }
  #overlay .modal { animation:pop .25s ease, glow 1.6s ease-in-out infinite alternate; }
  @keyframes pop { from { transform:scale(.9); opacity:0 } to { transform:scale(1); opacity:1 } }
  @keyframes glow { from { box-shadow:0 20px 80px rgba(0,0,0,.6), 0 0 0 4px rgba(79,140,255,.15);} to { box-shadow:0 20px 80px rgba(0,0,0,.6), 0 0 0 10px rgba(124,92,255,.28);} }
  .modal .big { font-size:54px; }
  .modal h3 { margin:10px 0 4px; }
  .modal ul { text-align:left; max-height:160px; overflow:auto; background:var(--panel2); border-radius:10px; padding:10px 10px 10px 28px; font-size:13px; }
  .modal .actions { display:flex; gap:10px; margin-top:16px; }
  .modal .actions button { flex:1; padding:12px; font-size:15px; }
  .qrbox { background:#fff; border-radius:14px; padding:10px; display:inline-block; margin:12px auto 6px; line-height:0; }
  .qrbox svg { width:min(260px,70vw); height:auto; }
  .qrurl { font-size:13px; color:#9cc2ff; word-break:break-all; margin:6px 0; }
  .share { display:flex; gap:12px; align-items:flex-start; }
  .share .mini { background:#fff; border-radius:8px; padding:4px; line-height:0; cursor:pointer; flex:none; }
  .share .mini svg { width:84px; height:84px; }
  .share .sgrow { flex:1; min-width:0; }
  .share .surl { font-size:12px; color:#9cc2ff; word-break:break-all; margin-top:4px; }
  .text-body { white-space:pre-wrap; word-break:break-word; margin-top:6px; font-size:14px; }
  .text-body a { color:#9cc2ff; }
  #toast { position:fixed; bottom:20px; left:50%; transform:translateX(-50%); background:#1d2740; border:1px solid var(--line);
           padding:10px 16px; border-radius:12px; display:none; z-index:40; font-size:14px; max-width:90vw; }
  .hint { font-size:12px; color:var(--muted); margin-top:8px; }
  /* ---- settings drawer ---- */
  #drawer { position:fixed; top:0; right:0; bottom:0; width:min(420px,100%); background:var(--panel); border-left:1px solid var(--line);
            transform:translateX(105%); transition:transform .2s ease; z-index:25; overflow:auto; padding:20px; box-shadow:-20px 0 60px rgba(0,0,0,.5); }
  #drawer.show { transform:none; }
  .set { border-bottom:1px solid var(--line); padding:12px 0; }
  .set:last-child { border-bottom:0; }
  .set .lbl { font-weight:600; font-size:14px; }
  .set .row { margin-top:8px; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:11px; color:var(--muted); word-break:break-all; }
  /* ---- Connected & Attempted Devices panel ---- */
  .devhead { display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:12px; }
  .devhead h2 { margin:0; }
  .legend { display:flex; gap:6px; flex-wrap:wrap; }
  .devs { display:grid; grid-template-columns:repeat(auto-fill,minmax(310px,1fr)); gap:10px; }
  .dev { background:var(--panel2); border:1px solid var(--line); border-left:4px solid var(--line); border-radius:12px; padding:11px 12px; font-size:13px; display:flex; flex-direction:column; gap:6px; }
  .dev .dtop { display:flex; align-items:center; gap:10px; }
  .dev .dicon { font-size:26px; line-height:1; }
  .dev .dname { font-weight:600; font-size:14px; word-break:break-word; }
  .dev .dmeta { color:var(--muted); font-size:12px; margin-top:1px; }
  .dev .dgrow { flex:1; min-width:0; }
  .dev .dact { color:var(--muted); font-size:12px; word-break:break-word; }
  .dev .bar { margin-top:2px; }
  .badge { font-size:11px; font-weight:700; padding:3px 9px; border-radius:999px; text-transform:uppercase; letter-spacing:.05em; white-space:nowrap; border:1px solid transparent; }
  .badge.sending   { background:rgba(34,211,238,.16); color:#22d3ee; border-color:rgba(34,211,238,.45); }
  .badge.receiving { background:rgba(167,139,250,.16); color:#b8a5ff; border-color:rgba(167,139,250,.45); }
  .badge.connected { background:rgba(46,204,143,.16); color:var(--good); border-color:rgba(46,204,143,.45); }
  .badge.attempted { background:rgba(255,184,77,.16); color:var(--warn); border-color:rgba(255,184,77,.45); }
  .badge.declined  { background:rgba(255,93,108,.16); color:var(--bad); border-color:rgba(255,93,108,.45); }
  .badge.trusted   { background:rgba(255,184,77,.12); color:var(--warn); border-color:rgba(255,184,77,.35); }
  .dev.s-sending { border-left-color:#22d3ee; } .dev.s-receiving { border-left-color:#a78bfa; }
  .dev.s-connected { border-left-color:var(--good); } .dev.s-attempted { border-left-color:var(--warn); } .dev.s-declined { border-left-color:var(--bad); }
  .sha { font-size:11px; padding:2px 7px; border-radius:999px; white-space:nowrap; }
  .sha.verified { background:rgba(46,204,143,.16); color:var(--good); }
  .sha.mismatch { background:rgba(255,93,108,.2); color:var(--bad); font-weight:700; }
  .sha.unchecked { background:#26324c; color:var(--muted); }
  input, textarea { -webkit-user-select:text; user-select:text; }  /* keep typing working in native webviews that disable text selection */
  .notice { background:rgba(34,211,238,.1); border:1px solid rgba(34,211,238,.35); color:#9be7f5; border-radius:10px; padding:8px 12px; font-size:12px; margin-top:8px; display:none; }
  .localonly { }
</style>
</head>
<body>
<header>
  <div class="brand"><div class="logo">&#8644;</div><div>LanDrop<div class="me" id="me">Starting&hellip;</div></div></div>
  <div class="hdr-right">
    <div class="urlbox" title="Open this address on a phone, tablet or any browser on the same WiFi to send files to this computer">
      <span>&#128241; Phone/browser drop:</span> <code id="myurl">&hellip;</code>
      <button class="secondary small" id="copyurl">Copy</button>
      <button class="small" id="showqr" title="Show a QR code your phone camera can scan">QR</button>
    </div>
    <button class="secondary localonly" id="opensettings" title="Settings">&#9881; Settings</button>
  </div>
</header>
<main>
  <section class="card localonly" id="devcard" style="grid-column:1/-1">
    <div class="devhead">
      <h2 id="devtitle">Connected &amp; Attempted Devices <span id="devcount" style="color:#9cc2ff"></span></h2>
      <div class="legend"><span class="badge sending">Sending</span><span class="badge receiving">Receiving</span><span class="badge connected">Connected</span><span class="badge attempted">Attempted</span><span class="badge declined">Declined</span></div>
    </div>
    <div class="devs" id="devices"><div class="empty">No other devices yet &mdash; open LanDrop on another computer or a phone browser on this WiFi.</div></div>
    <div class="notice" id="portnote"></div>
  </section>
  <section>
    <div class="card">
      <h2 id="sendtitle">Send files &amp; folders</h2>
      <div id="drop"><strong>Drop files or folders here</strong><br><span id="dropsub">then pick a device below</span>
        <div class="pickrow"><button class="secondary small" id="pickfiles">Choose files</button><button class="secondary small" id="pickfolder">Choose folder</button></div>
        <div class="filelist" id="filelist"></div></div>
      <input type="file" id="picker" multiple style="display:none">
      <input type="file" id="folderpicker" webkitdirectory directory multiple style="display:none">
      <div class="row" id="guestrow" style="display:none">
        <button id="sendhere" style="flex:1">Send selected files to <span id="hostname">this computer</span></button>
      </div>
      <div class="peers localonly" id="peers"><div class="empty">Searching for nearby LanDrop devices&hellip;</div></div>
      <div class="row localonly" id="manualrow">
        <input type="text" id="manual" placeholder="Manual: IP:Port (e.g. 192.168.1.23:45846)">
        <button class="secondary" id="manualsend">Send to address</button>
      </div>
      <div class="row localonly">
        <input type="password" id="sendpin" placeholder="Receiver PIN (only if the other device asks for one)" autocomplete="off" maxlength="12">
      </div>
      <div class="hint" id="manualhint">Use the manual address if devices don't appear automatically (e.g. a firewall blocks UDP discovery).</div>
    </div>

    <div class="card localonly" id="phonecard">
      <h2>Send to Phone</h2>
      <div class="hint" style="margin-top:0">Turns the selected files or folder into a private link + QR code. Scan it with any phone on this WiFi to download &mdash; no app needed. Folders download as a .zip.</div>
      <div class="row">
        <select id="shareexpiry" title="Link expiry"><option value="10">Expires in 10 min</option><option value="30" selected>Expires in 30 min</option><option value="60">Expires in 1 hour</option></select>
        <label class="toggle"><input type="checkbox" id="shareonce"> One-time download</label>
        <button id="sharebtn">Create phone link</button>
      </div>
      <div id="shares" style="margin-top:12px"></div>
    </div>

    <div class="card" id="textcard">
      <h2 id="texttitle">Quick Text / Link</h2>
      <textarea id="textin" placeholder="Type or paste text, a link, a code, an address&hellip;" maxlength="65536"></textarea>
      <div class="row">
        <select id="texttarget" class="localonly"></select>
        <button id="textsend">Send text</button>
      </div>
      <div id="texts" style="margin-top:12px"></div>
    </div>
  </section>

  <section>
    <div class="card">
      <div class="top" style="flex-wrap:wrap">
        <h2 style="margin:0">Transfers</h2>
        <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap" class="localonly">
          <label class="toggle" id="autolabel"><input type="checkbox" id="autoaccept"> Auto-accept from trusted devices</label>
          <button class="secondary small" id="reveal">Open Save Folder</button>
        </div>
      </div>
      <div class="hint" id="savedir"></div>
      <div id="batch" style="margin-top:12px"></div>
      <div id="transfers" style="margin-top:12px"><div class="empty">No active transfers</div></div>
    </div>
    <div class="card localonly" id="historycard">
      <h2>History</h2>
      <div id="history"><div class="empty">Nothing yet</div></div>
    </div>
  </section>
</main>

<div id="overlay" class="overlay"><div class="modal">
  <div class="big" id="m-icon">&#128187;</div>
  <h3 id="m-title">Incoming files</h3>
  <div class="me" id="m-sub"></div>
  <ul id="m-files"></ul>
  <label class="toggle" style="justify-content:center;margin-top:8px"><input type="checkbox" id="m-trust"> Trust this device (auto-accept next time)</label>
  <div class="actions"><button class="bad" id="m-decline">Decline</button><button class="good" id="m-accept">Accept</button></div>
</div></div>

<div id="qrmodal" class="overlay"><div class="modal">
  <h3 id="qr-title">Quick-Connect</h3>
  <div class="me" id="qr-sub">Scan with your phone camera (same WiFi)</div>
  <div class="qrbox" id="qr-box"></div>
  <div class="qrurl" id="qr-url"></div>
  <div class="actions"><button class="secondary" id="qr-copy">Copy link</button><button id="qr-close">Done</button></div>
</div></div>

<div id="pinmodal" class="overlay"><div class="modal">
  <div class="big">&#128274;</div>
  <h3>PIN required</h3>
  <div class="me" id="pin-sub">Enter the PIN shown in LanDrop's settings on the receiving computer.</div>
  <div class="row"><input type="password" id="pin-in" maxlength="12" autocomplete="off" placeholder="PIN"></div>
  <div class="actions"><button class="secondary" id="pin-cancel">Cancel</button><button id="pin-ok">Continue</button></div>
</div></div>

<aside id="drawer" class="localonly">
  <div class="top"><h2 style="margin:0">Settings</h2><button class="secondary small" id="closesettings">Close</button></div>
  <div class="set"><div class="lbl">Device name</div>
    <div class="row"><input type="text" id="s-name" maxlength="64"><button class="small" id="s-name-save">Save</button></div></div>
  <div class="set"><div class="lbl">Save received files to</div>
    <div class="row"><input type="text" id="s-dir"><button class="secondary small" id="s-dir-pick" style="display:none">Browse&hellip;</button><button class="small" id="s-dir-save">Save</button></div>
    <div class="acts"><button class="secondary small" id="s-dir-open">Open folder</button></div></div>
  <div class="set"><div class="lbl">Trusted devices</div>
    <label class="toggle" style="margin-top:8px"><input type="checkbox" id="s-auto"> Auto-accept files from trusted devices</label>
    <div id="s-trusted" class="hint"></div></div>
  <div class="set"><div class="lbl">Receive PIN</div>
    <div class="hint">When on, other devices and phones must enter this PIN before they can send you files or text.</div>
    <div class="row"><input type="text" id="s-pin" maxlength="12" placeholder="4-12 letters or digits" autocomplete="off"><button class="small" id="s-pin-save">Save PIN</button></div>
    <label class="toggle" style="margin-top:8px"><input type="checkbox" id="s-pin-on"> Require PIN</label></div>
  <div class="set"><div class="lbl">Notifications</div>
    <label class="toggle" style="margin-top:8px"><input type="checkbox" id="s-mute"> Mute notifications &amp; sounds</label></div>
  <div class="set" id="s-native"><div class="lbl">Desktop app</div>
    <label class="toggle" style="margin-top:8px" id="s-tray-row"><input type="checkbox" id="s-tray"> Closing the window keeps LanDrop running in the menu bar / tray</label>
    <label class="toggle" style="margin-top:8px"><input type="checkbox" id="s-login"> Launch at login</label></div>
  <div class="set"><div class="lbl">Local HTTPS (optional)</div>
    <div class="hint">Encrypts transfers on your network with a self-signed certificate. Phones will show a one-time certificate warning. Off by default.</div>
    <label class="toggle" style="margin-top:8px"><input type="checkbox" id="s-https"> Enable local HTTPS</label>
    <div class="mono" id="s-fp"></div></div>
  <div class="set"><div class="lbl">Partial downloads</div>
    <div class="hint">Interrupted transfers keep a hidden .part file so they can resume. They are removed automatically after 24 hours.</div>
    <div class="acts"><button class="secondary small" id="s-cleanup">Clean up partial files now</button></div></div>
  <div class="set"><div class="lbl">About</div><div class="mono" id="s-about"></div></div>
</aside>
<div id="toast"></div>
<script>
(function(){
  "use strict";
  var $ = function(id){ return document.getElementById(id); };
  // ---------- tiny offline QR code generator (byte mode, ECC M, versions 1-40) -> inline SVG ----------
  var QR = (function(){
    var ECC = [[-1,7,10,15,20,26,18,20,24,30,18,20,24,26,30,22,24,28,30,28,28,28,28,30,30,26,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
               [-1,10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28],
               [-1,13,22,18,26,18,24,18,22,20,24,28,26,24,20,30,24,28,28,26,30,28,30,30,30,30,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
               [-1,17,28,22,16,22,28,26,26,24,28,24,28,22,24,24,30,28,28,26,28,30,24,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30]];
    var BLK = [[-1,1,1,1,1,1,2,2,2,2,4,4,4,4,4,6,6,6,6,7,8,8,9,9,10,12,12,12,13,14,15,16,17,18,19,19,20,21,22,24,25],
               [-1,1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49],
               [-1,1,1,2,2,4,4,6,6,8,8,8,10,12,16,12,17,16,18,21,20,23,23,25,27,29,34,34,35,38,40,43,45,48,51,53,56,59,62,65,68],
               [-1,1,1,2,4,4,4,5,6,8,8,11,11,16,16,18,16,19,21,25,25,25,34,30,32,35,37,40,42,45,48,51,54,57,60,63,66,70,74,77,81]];
    var FMT = [1, 0, 3, 2]; // L M Q H
    function numRaw(v){ var r = (16 * v + 128) * v + 64; if (v >= 2) { var na = Math.floor(v / 7) + 2; r -= (25 * na - 10) * na - 55; if (v >= 7) r -= 36; } return r; }
    function numData(v, e){ return Math.floor(numRaw(v) / 8) - ECC[e][v] * BLK[e][v]; }
    function mul(x, y){ var z = 0; for (var i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11D); z ^= ((y >>> i) & 1) * x; } return z; }
    function divisor(d){ var r = []; for (var i = 0; i < d - 1; i++) r.push(0); r.push(1); var root = 1;
      for (i = 0; i < d; i++) { for (var j = 0; j < r.length; j++) { r[j] = mul(r[j], root); if (j + 1 < r.length) r[j] ^= r[j + 1]; } root = mul(root, 2); } return r; }
    function remainder(data, div){ var r = div.map(function(){ return 0; });
      data.forEach(function(b){ var f = b ^ r.shift(); r.push(0); div.forEach(function(c, i){ r[i] ^= mul(c, f); }); }); return r; }
    function utf8(s){ var out = [], b = unescape(encodeURIComponent(s)); for (var i = 0; i < b.length; i++) out.push(b.charCodeAt(i)); return out; }
    function encode(text, ecl){
      var e = ecl == null ? 1 : ecl, bytes = utf8(text), v, cap;
      for (v = 1; v <= 40; v++) { cap = numData(v, e) * 8; if (4 + (v < 10 ? 8 : 16) + bytes.length * 8 <= cap) break; }
      if (v > 40) throw new Error("text too long for a QR code");
      var bits = [];
      function put(val, n){ for (var i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); }
      put(4, 4); put(bytes.length, v < 10 ? 8 : 16); bytes.forEach(function(b){ put(b, 8); });
      put(0, Math.min(4, cap - bits.length)); put(0, (8 - bits.length % 8) % 8);
      for (var pad = 0xEC; bits.length < cap; pad ^= 0xEC ^ 0x11) put(pad, 8);
      var data = []; for (var i = 0; i < bits.length; i += 8) { var x = 0; for (var k = 0; k < 8; k++) x = (x << 1) | bits[i + k]; data.push(x); }
      // split into blocks + Reed-Solomon, then interleave
      var nb = BLK[e][v], el = ECC[e][v], raw = Math.floor(numRaw(v) / 8), nShort = nb - raw % nb, shortLen = Math.floor(raw / nb);
      var blocks = [], dv = divisor(el), off = 0;
      for (i = 0; i < nb; i++) { var dat = data.slice(off, off + shortLen - el + (i < nShort ? 0 : 1)); off += dat.length;
        var ec = remainder(dat, dv); if (i < nShort) dat.push(0); blocks.push(dat.concat(ec)); }
      var cw = [];
      for (i = 0; i < blocks[0].length; i++) for (var j = 0; j < blocks.length; j++) if (i !== shortLen - el || j >= nShort) cw.push(blocks[j][i]);
      // build the matrix
      var size = v * 4 + 17, mod = [], fn = [];
      for (i = 0; i < size; i++) { mod.push(new Array(size).fill(false)); fn.push(new Array(size).fill(false)); }
      function setF(x, y, d){ mod[y][x] = d; fn[y][x] = true; }
      for (i = 0; i < size; i++) { setF(6, i, i % 2 === 0); setF(i, 6, i % 2 === 0); }
      function finder(cx, cy){ for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) { var d = Math.max(Math.abs(dx), Math.abs(dy)), x = cx + dx, y = cy + dy;
        if (x >= 0 && x < size && y >= 0 && y < size) setF(x, y, d !== 2 && d !== 4); } }
      finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
      var al = [];
      if (v > 1) { var na = Math.floor(v / 7) + 2, step = v === 32 ? 26 : Math.ceil((v * 4 + 4) / (na * 2 - 2)) * 2; al = [6];
        for (var pos = size - 7; al.length < na; pos -= step) al.splice(1, 0, pos); }
      al.forEach(function(ax, ii){ al.forEach(function(ay, jj){
        if ((ii === 0 && jj === 0) || (ii === 0 && jj === al.length - 1) || (ii === al.length - 1 && jj === 0)) return;
        for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++) setF(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1); }); });
      function formatBits(mask){ var d = (FMT[e] << 3) | mask, r = d; for (var q = 0; q < 10; q++) r = (r << 1) ^ ((r >>> 9) * 0x537);
        var b = ((d << 10) | r) ^ 0x5412, bit = function(n){ return ((b >>> n) & 1) !== 0; };
        for (q = 0; q <= 5; q++) setF(8, q, bit(q));
        setF(8, 7, bit(6)); setF(8, 8, bit(7)); setF(7, 8, bit(8));
        for (q = 9; q < 15; q++) setF(14 - q, 8, bit(q));
        for (q = 0; q < 8; q++) setF(size - 1 - q, 8, bit(q));
        for (q = 8; q < 15; q++) setF(8, size - 15 + q, bit(q));
        setF(8, size - 8, true); }
      formatBits(0);
      if (v >= 7) { var r = v; for (i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1F25); var vb = (v << 12) | r;
        for (i = 0; i < 18; i++) { var c = ((vb >>> i) & 1) !== 0, a = size - 11 + i % 3, bb = Math.floor(i / 3); setF(a, bb, c); setF(bb, a, c); } }
      // place data bits in the zig-zag order
      var bi = 0;
      for (var right = size - 1; right >= 1; right -= 2) { if (right === 6) right = 5;
        for (var vert = 0; vert < size; vert++) for (j = 0; j < 2; j++) { var xx = right - j, up = ((right + 1) & 2) === 0, yy = up ? size - 1 - vert : vert;
          if (!fn[yy][xx] && bi < cw.length * 8) { mod[yy][xx] = ((cw[bi >>> 3] >>> (7 - (bi & 7))) & 1) !== 0; bi++; } } }
      var masks = [function(x, y){ return (x + y) % 2 === 0; }, function(x, y){ return y % 2 === 0; }, function(x){ return x % 3 === 0; },
        function(x, y){ return (x + y) % 3 === 0; }, function(x, y){ return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; },
        function(x, y){ return x * y % 2 + x * y % 3 === 0; }, function(x, y){ return (x * y % 2 + x * y % 3) % 2 === 0; },
        function(x, y){ return ((x + y) % 2 + x * y % 3) % 2 === 0; }];
      function applyMask(m){ for (var y = 0; y < size; y++) for (var x = 0; x < size; x++) if (!fn[y][x] && masks[m](x, y)) mod[y][x] = !mod[y][x]; }
      function penalty(){ var p = 0, x, y, run, dark = 0;
        function lines(get){ for (var a = 0; a < size; a++) { run = 1; for (var b = 1; b < size; b++) { if (get(a, b) === get(a, b - 1)) { run++; if (run === 5) p += 3; else if (run > 5) p++; } else run = 1; }
          for (b = 0; b + 6 < size; b++) { if (get(a, b) && !get(a, b + 1) && get(a, b + 2) && get(a, b + 3) && get(a, b + 4) && !get(a, b + 5) && get(a, b + 6)) {
            var lb = true, la = true; for (var k = 1; k <= 4; k++) { if (b - k >= 0 && get(a, b - k)) lb = false; if (b + 6 + k < size && get(a, b + 6 + k)) la = false; }
            if (lb || la) p += 40; } } } }
        lines(function(a, b){ return mod[a][b]; }); lines(function(a, b){ return mod[b][a]; });
        for (y = 0; y < size - 1; y++) for (x = 0; x < size - 1; x++) { var cc = mod[y][x]; if (cc === mod[y][x + 1] && cc === mod[y + 1][x] && cc === mod[y + 1][x + 1]) p += 3; }
        for (y = 0; y < size; y++) for (x = 0; x < size; x++) if (mod[y][x]) dark++;
        p += Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10; return p; }
      var best = 0, bestP = Infinity;
      for (var m = 0; m < 8; m++) { applyMask(m); formatBits(m); var pp = penalty(); if (pp < bestP) { bestP = pp; best = m; } applyMask(m); }
      applyMask(best); formatBits(best);
      return {size: size, version: v, mask: best, modules: mod};
    }
    function svg(text, px){
      var q = encode(text, 1), n = q.size + 8, d = "";
      for (var y = 0; y < q.size; y++) for (var x = 0; x < q.size; x++) if (q.modules[y][x]) d += "M" + (x + 4) + " " + (y + 4) + "h1v1h-1z";
      return '<svg viewBox="0 0 ' + n + ' ' + n + '" width="' + (px || 220) + '" height="' + (px || 220) +
        '" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="100%" height="100%" fill="#fff"/><path d="' + d + '" fill="#000"/></svg>';
    }
    return {encode: encode, svg: svg};
  })();
  var state = null, selected = [], currentOffer = null, seenOffers = {}, seenTexts = {}, seenDone = {}, sending = false, guestActive = false, firstLoad = true;
  var isLocal = ["localhost","127.0.0.1","::1","[::1]"].indexOf(location.hostname) >= 0;
  var stageSeed = Math.random().toString(36).slice(2) + Date.now().toString(36);
  var guestPin = "";
  var browserId = (function(){ try { var k = "landrop_sender_id", v = localStorage.getItem(k);
      if (!v) { v = "browser-" + Math.random().toString(36).slice(2) + Date.now().toString(36); localStorage.setItem(k, v); } return v; }
    catch (e) { return "browser-" + stageSeed; } })();

  function fmtBytes(n){ n = n || 0; if (n < 1024) return n + " B"; var u = ["KB","MB","GB","TB"], i = -1; do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1); return n.toFixed(n >= 100 ? 0 : 1) + " " + u[i]; }
  function fmtSpeed(bps){ return ((bps || 0) / (1024 * 1024)).toFixed(2) + " MB/s"; }
  function fmtEta(sec){ if (sec == null || !isFinite(sec)) return ""; sec = Math.max(0, Math.round(sec)); if (sec < 60) return sec + "s left";
    if (sec < 3600) return Math.floor(sec / 60) + "m " + (sec % 60) + "s left"; return Math.floor(sec / 3600) + "h " + Math.floor((sec % 3600) / 60) + "m left"; }
  function fmtLeft(sec){ sec = Math.max(0, Math.round(sec || 0)); if (sec < 60) return sec + "s"; if (sec < 3600) return Math.floor(sec / 60) + "m " + (sec % 60) + "s"; return Math.floor(sec / 3600) + "h " + Math.floor((sec % 3600) / 60) + "m"; }
  function osIcon(os){ os = (os || "").toLowerCase(); if (os.indexOf("win") >= 0) return "&#129695;"; if (os.indexOf("mac") >= 0 || os.indexOf("darwin") >= 0) return "&#128187;"; if (os.indexOf("linux") >= 0) return "&#128039;"; if (os.indexOf("phone") >= 0 || os.indexOf("ios") >= 0 || os.indexOf("android") >= 0 || os.indexOf("browser") >= 0) return "&#128241;"; return "&#128421;"; }
  function esc(s){ return String(s == null ? "" : s).replace(/[&<>"']/g, function(c){ return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]; }); }
  function linkify(t){ return esc(t).replace(/\bhttps?:\/\/[^\s<>"']+/gi, function(u){ return '<a href="' + u + '" target="_blank" rel="noopener noreferrer">' + u + '</a>'; }); }
  var toastTimer; function toast(msg){ var t = $("toast"); t.textContent = msg; t.style.display = "block"; clearTimeout(toastTimer); toastTimer = setTimeout(function(){ t.style.display = "none"; }, 3500); }
  function muted(){ return !!(state && state.settings && state.settings.notifications_muted); }
  function copyText(t, label){
    function fallback(){ var ta = document.createElement("textarea"); ta.value = t; document.body.appendChild(ta); ta.select();
      var ok = false; try { ok = document.execCommand("copy"); } catch (e) {} document.body.removeChild(ta); toast(ok ? (label || "Copied") : t); }
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(t).then(function(){ toast(label || "Copied"); }, fallback); else fallback();
  }

  // ---------- chime + web notifications (respect the Mute setting) ----------
  function chime(){
    if (muted()) return;
    try {
      var ctx = new (window.AudioContext || window.webkitAudioContext)();
      [880, 1318.5].forEach(function(f, i){ var o = ctx.createOscillator(), g = ctx.createGain(); o.frequency.value = f; o.type = "sine";
        var t0 = ctx.currentTime + i * 0.15; g.gain.setValueAtTime(0.0001, t0); g.gain.exponentialRampToValueAtTime(0.25, t0 + 0.02);
        g.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.4); o.connect(g); g.connect(ctx.destination); o.start(t0); o.stop(t0 + 0.45); });
    } catch(e) {}
    if (navigator.vibrate) try { navigator.vibrate([120, 60, 120]); } catch(e) {}
  }
  function webNotify(title, body){
    if (muted()) return;
    var old = document.title; document.title = "\uD83D\uDCE9 " + title + " - LanDrop"; setTimeout(function(){ document.title = old; }, 4000);
    // the native desktop app shows OS notifications itself; only use Web Notifications in a normal browser tab
    if (state && state.settings && state.settings.native) return;
    try { if (window.Notification && Notification.permission === "granted" && document.hidden) new Notification(title, {body: body || ""}); } catch (e) {}
  }
  function askNotifyPermission(){ try { if (window.Notification && Notification.permission === "default") Notification.requestPermission(); } catch (e) {} }
  document.addEventListener("click", function once(){ document.removeEventListener("click", once); if (isLocal) askNotifyPermission(); });

  function api(path, opts){ return fetch(path, opts).then(function(r){ return r.json().catch(function(){ return {}; }).then(function(j){
      if (!r.ok) { var e = new Error(j.error || ("HTTP " + r.status)); e.status = r.status; e.body = j; throw e; } return j; }); }); }
  function postJSON(path, obj, headers){ var h = {"Content-Type": "application/json"}; for (var k in (headers || {})) h[k] = headers[k];
    return api(path, {method: "POST", headers: h, body: JSON.stringify(obj || {})}); }
  function pinHeaders(){ return guestPin ? {"X-LanDrop-Pin": guestPin} : {}; }

  // ---------- Quick-Connect QR ----------
  var qrCache = {};
  function qrSVG(text, px){ var k = px + "|" + text; if (!qrCache[k]) { try { qrCache[k] = QR.svg(text, px); } catch (e) { qrCache[k] = ""; } } return qrCache[k]; }
  function openQR(url, title, sub){
    $("qr-title").textContent = title || "Quick-Connect";
    $("qr-sub").textContent = sub || "Scan with your phone camera on the same WiFi to send files to this computer";
    $("qr-box").innerHTML = qrSVG(url, 260); $("qr-url").textContent = url; $("qr-copy").dataset.url = url;
    $("qrmodal").classList.add("show");
  }
  function showQuickConnect(){
    function go(){ openQR(state.self.url, "Quick-Connect", "Scan with your phone camera on the same WiFi to send files to " + state.self.name); }
    if (state) go(); else refresh().then(function(){ if (state) go(); });
  }
  $("showqr").onclick = showQuickConnect;
  $("qr-close").onclick = function(){ $("qrmodal").classList.remove("show"); };
  $("qr-copy").onclick = function(){ copyText($("qr-copy").dataset.url || "", "Link copied"); };
  $("qrmodal").addEventListener("click", function(e){ if (e.target === $("qrmodal")) $("qrmodal").classList.remove("show"); });
  window.LanDrop = {showQR: showQuickConnect, refresh: function(){ return refresh(); }};

  // ---------- PIN prompt (phones / browsers sending to a PIN-protected computer) ----------
  var pinResolve = null;
  function askPin(msg){
    return new Promise(function(res){ pinResolve = res; $("pin-sub").textContent = msg || "Enter the PIN shown in LanDrop's settings on the receiving computer.";
      $("pin-in").value = ""; $("pinmodal").classList.add("show"); setTimeout(function(){ $("pin-in").focus(); }, 50); });
  }
  function pinDone(v){ $("pinmodal").classList.remove("show"); var r = pinResolve; pinResolve = null; if (r) r(v); }
  $("pin-ok").onclick = function(){ pinDone($("pin-in").value.trim()); };
  $("pin-cancel").onclick = function(){ pinDone(null); };
  $("pin-in").addEventListener("keydown", function(e){ if (e.key === "Enter") $("pin-ok").click(); });
  function withPin(fn){
    return fn().catch(function(e){
      if (e.status !== 401) throw e;
      return askPin(guestPin ? "That PIN was not accepted. Try again." : null).then(function(p){
        if (p == null || p === "") throw new Error("PIN required");
        guestPin = p; return withPin(fn);
      });
    });
  }

  // ---------- file + folder selection ----------
  // each entry: {file: File, path: "Folder/sub/name.ext" or "" for a loose file}

  // ==== LANDROP-PURE-BEGIN (no DOM access in this block: tests/test_landrop.py runs it under Node) ====
  function fmtCount(n){ return String(Math.round(n || 0)).replace(/\B(?=(\d{3})+(?!\d))/g, ","); }
  function cleanRel(p){ p = String(p || "").replace(/\\/g, "/").replace(/^\/+/, ""); var parts = p.split("/").filter(function(x){ return x && x !== "." && x !== ".."; }); return parts.join("/"); }
  // "a.txt, b.txt, c.txt and 1,997 more" - never joins thousands of names
  function nameSummary(names, total, max){
    max = max || 3; names = names || []; if (total == null) total = names.length;
    var shown = names.slice(0, max).join(", "), more = total - Math.min(names.length, max);
    return more > 0 ? shown + (shown ? " and " : "") + fmtCount(more) + " more" : shown;
  }
  // sliding-window speed meter: add(seconds, bytes, files) -> rates() = {bps, fps}
  function makeMeter(windowSec){
    windowSec = windowSec || 6; var samples = [];
    return {
      add: function(t, bytes, files){ samples.push([t, bytes, files]); while (samples.length > 2 && (t - samples[0][0] > windowSec || samples.length > 400)) samples.shift(); },
      rates: function(){
        if (samples.length < 2) return {bps: 0, fps: 0};
        var a = samples[0], b = samples[samples.length - 1], dt = b[0] - a[0];
        if (dt <= 0) return {bps: 0, fps: 0};
        return {bps: Math.max(0, (b[1] - a[1]) / dt), fps: Math.max(0, (b[2] - a[2]) / dt)};
      }
    };
  }
  // seconds left: the slower of "bytes left at the byte speed" and "files left at the file rate"
  // (thousands of tiny files are limited by the per-file rate, not by bandwidth); null = unknown
  function batchEta(r, bytesLeft, filesLeft){
    if (filesLeft <= 0 && bytesLeft <= 0) return 0;
    var e = null;
    if (r.bps > 0 && bytesLeft > 0) e = bytesLeft / r.bps;
    if (r.fps > 0 && filesLeft > 0) { var f = filesLeft / r.fps; e = e == null ? f : Math.max(e, f); }
    return e;
  }
  // Runs worker(i, attempt) for i in [0, count) with at most "concurrency" in flight, retries failed items
  // (opts.retries times, opts.retryDelay(n) ms apart), stops everything on a fatal error (opts.isFatal) or
  // cancel(), and hands control back to the browser every opts.yieldEvery completions so the page never freezes.
  function runBatch(opts){
    var count = opts.count, conc = Math.max(1, opts.concurrency || 3), retries = opts.retries == null ? 3 : opts.retries;
    var yieldEvery = opts.yieldEvery || 25;
    var next = 0, active = 0, done = 0, finished = false, cancelled = false, fatal = null, failed = [], sinceYield = 0, paused = false, resolveFn;
    function retryDelay(n){ return opts.retryDelay ? opts.retryDelay(n) : 600 * Math.pow(2, n); }
    function tick(){ if (opts.onTick) { try { opts.onTick({done: done, active: active, failed: failed.length}); } catch (e) {} } }
    function end(){ if (finished) return; finished = true; resolveFn({done: done, failed: failed, cancelled: cancelled, fatal: fatal, count: count}); }
    function pump(){
      if (finished) return;
      if (cancelled || fatal) { if (active === 0) end(); return; }
      if (paused) return;
      while (active < conc && next < count) { var i = next++; active++; attempt(i, 0); }
      if (active === 0 && next >= count) end();
    }
    function settle(){ active--; tick(); if (++sinceYield >= yieldEvery) { sinceYield = 0; paused = true; setTimeout(function(){ paused = false; pump(); }, 0); } else pump(); }
    function attempt(i, n){
      var p;
      try { p = Promise.resolve(opts.worker(i, n)); } catch (e) { p = Promise.reject(e); }
      p.then(function(){ done++; settle(); }, function(err){
        if (cancelled) { settle(); return; }
        if (opts.isFatal && opts.isFatal(err)) { if (!fatal) fatal = err; settle(); return; }
        if (n < retries) { setTimeout(function(){ if (cancelled || fatal) settle(); else attempt(i, n + 1); }, retryDelay(n)); return; }
        failed.push({index: i, error: err}); settle();
      });
    }
    var promise = new Promise(function(res){ resolveFn = res; });
    setTimeout(pump, 0);
    return {promise: promise, cancel: function(){ cancelled = true; pump(); }, stats: function(){ return {done: done, active: active, next: next, failed: failed.length}; }};
  }
  // ==== LANDROP-PURE-END ====

  function addEntry(f, rel){ rel = cleanRel(rel); if (rel.indexOf("/") < 0) rel = ""; selected.push({file: f, path: rel}); }
  // The browser hands over the whole list at once; copy it (the input is cleared right after) and add it in
  // slices so a folder with thousands of files never blocks the page.
  function addFiles(list){
    clearTimeout(pickBusy);
    var arr = Array.prototype.slice.call(list || []);
    if (!arr.length) { renderFiles(); return Promise.resolve(); }
    var i = 0;
    return new Promise(function(res){
      (function step(){
        var end = Math.min(arr.length, i + 500);
        for (; i < end; i++) addEntry(arr[i], arr[i].webkitRelativePath || "");
        if (i < arr.length) { $("filelist").textContent = "Reading files\u2026 " + fmtCount(i) + " / " + fmtCount(arr.length); setTimeout(step, 0); return; }
        renderFiles(); res();
      })();
    });
  }
  var pickBusy = 0;
  function pickWait(){
    $("filelist").textContent = "Waiting for the browser to hand over the files\u2026 (a big folder can take a minute)";
    clearTimeout(pickBusy); pickBusy = setTimeout(renderFiles, 90000);
  }
  function readAllEntries(reader){
    return new Promise(function(res){ var all = [];
      (function more(){ reader.readEntries(function(batch){ if (!batch.length) return res(all); all = all.concat(Array.prototype.slice.call(batch)); more(); }, function(){ res(all); }); })(); });
  }
  var walked = 0;
  function walkEntry(entry){
    if (!entry) return Promise.resolve();
    if (entry.isFile) return new Promise(function(res){ entry.file(function(f){ addEntry(f, entry.fullPath || f.name);
      if (++walked % 100 === 0) $("filelist").textContent = "Reading folder\u2026 " + fmtCount(walked) + " files"; res(); }, function(){ res(); }); });
    if (entry.isDirectory) return readAllEntries(entry.createReader()).then(function(kids){
      return kids.reduce(function(p, k){ return p.then(function(){ return walkEntry(k); }); }, Promise.resolve()); });
    return Promise.resolve();
  }
  function addFromDataTransfer(dt){
    var items = dt.items, entries = [];
    if (items && items.length && items[0].webkitGetAsEntry) {
      for (var i = 0; i < items.length; i++) { var en = items[i].kind === "file" ? items[i].webkitGetAsEntry() : null; if (en) entries.push(en); }
    }
    if (!entries.length) { return addFiles(dt.files); }
    walked = 0;
    return entries.reduce(function(p, en){ return p.then(function(){ return walkEntry(en); }); }, Promise.resolve()).then(renderFiles);
  }
  var drop = $("drop");
  $("pickfiles").onclick = function(e){ e.stopPropagation(); pickWait(); $("picker").click(); };
  $("pickfolder").onclick = function(e){ e.stopPropagation(); pickWait(); $("folderpicker").click(); };
  ["picker", "folderpicker"].forEach(function(id){
    $(id).addEventListener("change", function(e){ addFiles(e.target.files); e.target.value = ""; });
    $(id).addEventListener("cancel", function(){ clearTimeout(pickBusy); renderFiles(); });
  });
  ["dragenter", "dragover"].forEach(function(ev){ drop.addEventListener(ev, function(e){ e.preventDefault(); drop.classList.add("hover"); }); });
  ["dragleave", "drop"].forEach(function(ev){ drop.addEventListener(ev, function(e){ e.preventDefault(); drop.classList.remove("hover"); }); });
  drop.addEventListener("drop", function(e){ addFromDataTransfer(e.dataTransfer); });
  window.addEventListener("dragover", function(e){ e.preventDefault(); });
  window.addEventListener("drop", function(e){ e.preventDefault(); });
  function renderFiles(){
    if (!selected.length) { $("filelist").innerHTML = ""; return; }
    var folders = {}, loose = [], bytes = 0;
    selected.forEach(function(s){ bytes += s.file.size; if (s.path) { var top = s.path.split("/")[0]; folders[top] = folders[top] || {n: 0, b: 0}; folders[top].n++; folders[top].b += s.file.size; } else loose.push(s.file); });
    var lines = Object.keys(folders).slice(0, 50).map(function(k){ return "&#128193; " + esc(k) + "/ (" + fmtCount(folders[k].n) + " files, " + fmtBytes(folders[k].b) + ")"; });
    loose.slice(0, 50).forEach(function(f){ lines.push(esc(f.name) + " (" + fmtBytes(f.size) + ")"); });
    if (loose.length > 50) lines.push("&hellip; and " + fmtCount(loose.length - 50) + " more files");
    $("filelist").innerHTML = '<b style="color:var(--text)">' + fmtCount(selected.length) + ' file(s) &middot; ' + fmtBytes(bytes) + ' selected</b><br>' + lines.join("<br>") + '<br><a href="#" id="clearfiles" style="color:#9cc2ff">clear selection</a>';
    $("clearfiles").onclick = function(e){ e.preventDefault(); e.stopPropagation(); selected = []; renderFiles(); };
  }

  // ---------- one aggregate progress card for a whole batch (never one row per file) ----------
  var batchBox = $("batch"), batchCur = null, batchSeq = 0, batchLast = 0, batchTimer = 0;
  function batchOpen(o){
    var names = o.names || [], lst = names.slice(0, 20).map(function(n){ return "<div>" + esc(n) + "</div>"; }).join("");
    if (o.count > names.length) lst += "<div>&hellip; and " + fmtCount(o.count - names.length) + " more</div>";
    batchSeq++; batchCur = {id: batchSeq, cancel: o.onCancel, pending: null};
    batchBox.innerHTML = '<div class="item"><div class="top"><b id="b-title"></b><span class="tag" id="b-tag"></span></div>' +
      '<div class="bar"><div id="b-bar"></div></div><div class="meta"><span id="b-l"></span><span id="b-r"></span></div>' +
      '<div class="meta"><span id="b-now" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:100%"></span></div>' +
      '<details class="batchfiles"><summary>Show files</summary><div class="batchlist">' + lst + '</div></details>' +
      '<div class="acts"><button class="bad small" id="b-cancel">Cancel</button><button class="secondary small" id="b-dismiss" style="display:none">Dismiss</button></div></div>';
    $("b-cancel").onclick = function(){ this.disabled = true; if (batchCur && batchCur.cancel) batchCur.cancel(); };
    $("b-dismiss").onclick = batchClose;
    return batchCur;
  }
  function batchApply(v){
    if (!batchCur) return;
    batchLast = Date.now(); batchCur.pending = null;
    $("b-title").textContent = v.title; $("b-tag").textContent = v.status; $("b-tag").className = "tag " + v.status;
    $("b-bar").style.width = Math.max(0, Math.min(100, v.pct || 0)) + "%";
    $("b-l").textContent = v.left || ""; $("b-r").textContent = v.right || ""; $("b-now").textContent = v.now || "";
    if (v.final) { $("b-cancel").style.display = "none"; $("b-dismiss").style.display = "inline-block"; }
  }
  // updates are throttled to ~4 per second so thousands of tiny files cannot flood the page with redraws
  function batchUpdate(h, v, force){
    if (!batchCur || batchCur.id !== h.id) return;
    if (force || Date.now() - batchLast >= 250) { clearTimeout(batchTimer); batchTimer = 0; return batchApply(v); }
    batchCur.pending = v;
    if (!batchTimer) batchTimer = setTimeout(function(){ batchTimer = 0; if (batchCur && batchCur.pending) batchApply(batchCur.pending); }, 260);
  }
  function batchClose(){ clearTimeout(batchTimer); batchTimer = 0; batchCur = null; batchBox.innerHTML = ""; }

  // XMLHttpRequest POST with upload progress; rejects with err.status (HTTP error), err.network or err.aborted
  function xhrSend(url, body, headers, hooks){
    return new Promise(function(res, rej){
      var x = new XMLHttpRequest(); x.open("POST", url);
      for (var k in headers) x.setRequestHeader(k, headers[k]);
      if (hooks.onXhr) hooks.onXhr(x);
      x.upload.onprogress = function(e){ if (hooks.onProgress && e.lengthComputable) hooks.onProgress(e.loaded); };
      x.onload = function(){
        if (x.status >= 200 && x.status < 300) return res(x);
        var msg = "upload failed (" + x.status + ")";
        if (x.status === 410) msg = "cancelled by the receiver"; else if (x.status === 403) msg = "the computer is not accepting this transfer";
        else { try { var j = JSON.parse(x.responseText); if (j && j.error) msg = j.error; } catch (e) {} }
        var er = new Error(msg); er.status = x.status; rej(er);
      };
      x.onerror = function(){ var er = new Error("network error"); er.network = true; rej(er); };
      x.ontimeout = x.onerror;
      x.onabort = function(){ var er = new Error("cancelled"); er.aborted = true; rej(er); };
      x.send(body);
    });
  }

  // Copies the chosen files into this computer's staging area (3 at a time, one aggregate progress card).
  function stageFiles(files){
    var sid = (stageSeed + Math.random().toString(36).slice(2, 8)).replace(/[^a-z0-9]/gi, "").slice(0, 40);
    var count = files.length, total = 0, doneN = 0, doneBytes = 0, inflight = {}, xhrs = {}, cancelled = false, runner = null, names = [];
    for (var k = 0; k < count; k++) { total += files[k].file.size; if (k < 20) names.push(files[k].path || files[k].file.name); }
    var showCard = count > 3 || total > 20 * 1024 * 1024, h = null, meter = makeMeter(6), lastSample = 0;
    function view(status, force, final){
      if (!h) return;
      var sent = doneBytes; for (var q in inflight) sent += inflight[q];
      var t = Date.now() / 1000; if (force || t - lastSample >= 0.25) { lastSample = t; meter.add(t, sent, doneN); }
      var r = meter.rates(), eta = final ? null : batchEta(r, total - sent, count - doneN);
      batchUpdate(h, {title: "Preparing " + fmtCount(count) + " file(s)", status: status, pct: final && status === "completed" ? 100 : (total ? sent / total * 100 : doneN / count * 100),
        left: fmtCount(doneN) + " / " + fmtCount(count) + " files \u00b7 " + fmtBytes(sent) + " / " + fmtBytes(total),
        right: final ? "" : (r.bps ? fmtSpeed(r.bps) : "") + (eta != null ? " \u00b7 " + fmtEta(eta) : ""), final: final}, force || final);
    }
    if (showCard) h = batchOpen({names: names, count: count, onCancel: function(){ cancelled = true; if (runner) runner.cancel(); for (var q in xhrs) { try { xhrs[q].abort(); } catch (e) {} } }});
    view("preparing", true);
    runner = runBatch({count: count, concurrency: 3, retries: 1, retryDelay: function(){ return 300; },
      worker: function(i){
        var s = files[i];
        var q = "/api/stage?stage=" + encodeURIComponent(sid) + "&name=" + encodeURIComponent(s.file.name) + (s.path ? "&path=" + encodeURIComponent(s.path) : "");
        inflight[i] = 0;
        return xhrSend(q, s.file, {}, {onXhr: function(x){ xhrs[i] = x; }, onProgress: function(n){ inflight[i] = n; view("preparing"); }})
          .then(function(){ doneN++; doneBytes += s.file.size; delete inflight[i]; delete xhrs[i]; },
                function(e){ delete inflight[i]; delete xhrs[i]; e.fileName = s.path || s.file.name; throw e; });
      },
      onTick: function(){ view("preparing"); } });
    return runner.promise.then(function(r){
      if (r.cancelled) { view("cancelled", true, true); var c = new Error("cancelled"); c.cancelled = true; throw c; }
      if (r.fatal || r.failed.length) { var bad = r.fatal || r.failed[0].error; view("failed", true, true); throw new Error("Could not prepare " + (bad.fileName || "a file") + (bad.message ? " (" + bad.message + ")" : "")); }
      view("completed", true, true); if (h) setTimeout(function(){ if (batchCur && batchCur.id === h.id) batchClose(); }, 1200);
      return sid;
    });
  }

  // ---------- sending from this computer to a peer ----------
  function stageAndSend(target){
    if (!isLocal) return guestSend();
    if (sending) return toast("Please wait for the current send to start");
    if (!selected.length) { toast("Choose or drop files/folders first, then click a device"); return; }
    sending = true;
    var files = selected.slice(), pin = $("sendpin").value.trim();
    toast("Preparing " + fmtCount(files.length) + " file(s)\u2026");
    stageFiles(files).then(function(sid){ target.stage = sid; if (pin) target.pin = pin; return postJSON("/api/send", target); })
      .then(function(){ selected = []; renderFiles(); toast("Offer sent \u2014 waiting for the other device to accept"); })
      .catch(function(e){ toast(e.cancelled ? "Cancelled" : "Send failed: " + e.message); })
      .then(function(){ sending = false; refresh(); });
  }

  // ---------- guest mode: a phone/browser sends files TO this computer ----------
  function guessDevice(){ var ua = navigator.userAgent; if (/iPhone/.test(ua)) return "iPhone"; if (/iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return "iPad";
    if (/Android/.test(ua)) return "Android device"; if (/Macintosh/.test(ua)) return "Mac (browser)"; if (/Windows/.test(ua)) return "Windows (browser)"; return "Browser"; }
  // One offer for the whole batch, then the files go up 3 at a time (each its own small request) with
  // retries, one aggregate progress card (count, bytes, speed, ETA) and a Cancel that stops the whole batch.
  function guestSend(){
    if (sending) return;
    if (!selected.length) { toast("Choose files first"); return; }
    sending = true;
    var files = selected.slice(), count = files.length, host = state ? state.self.name : "this computer";
    var total = 0, names = [], offerFiles = new Array(count);
    for (var k = 0; k < count; k++) {
      var f = files[k]; total += f.file.size; if (k < 20) names.push(f.path || f.file.name);
      var m = {name: f.file.name, size: f.file.size}; if (f.path) m.path = f.path; offerFiles[k] = m;
    }
    var what = count === 1 ? "1 file" : fmtCount(count) + " files";
    var offerId = null, cancelled = false, runner = null, doneN = 0, doneBytes = 0, inflight = {}, xhrs = {}, nowName = "", lastSample = 0, meter = makeMeter(6);
    var outcome = {status: "failed", note: ""};
    var h = batchOpen({names: names, count: count, onCancel: function(){
      cancelled = true; if (runner) runner.cancel(); for (var q in xhrs) { try { xhrs[q].abort(); } catch (e) {} } view("cancelled", "Cancelling\u2026", true); } });
    function view(status, note, force, final){
      var sent = doneBytes; for (var q in inflight) sent += inflight[q];
      var t = Date.now() / 1000;
      if (status === "transferring" && (force || t - lastSample >= 0.25)) { lastSample = t; meter.add(t, sent, doneN); }
      var r = meter.rates(), eta = status === "transferring" ? batchEta(r, total - sent, count - doneN) : null;
      batchUpdate(h, {title: "Sending " + what + " to " + host, status: status,
        pct: status === "completed" ? 100 : (total ? sent / total * 100 : doneN / count * 100),
        left: fmtCount(doneN) + " / " + fmtCount(count) + " files \u00b7 " + fmtBytes(sent) + " / " + fmtBytes(total),
        right: status === "transferring" ? (r.bps ? fmtSpeed(r.bps) : "") + (eta != null ? " \u00b7 " + fmtEta(eta) : "") : "",
        now: note || (status === "transferring" ? nowName : ""), final: final}, force || final);
    }
    var hdrs = {"Content-Type": "application/octet-stream"};
    function waitLoop(){
      if (cancelled) return Promise.resolve(false);
      return fetch("/api/offer/" + encodeURIComponent(offerId)).then(function(r){ return r.json(); }).then(function(s){
        if (s.status === "accepted") return true;
        if (s.status === "declined" || s.status === "expired" || s.status === "cancelled" || !s.status) { outcome = {status: s.status || "failed", note: s.status === "declined" ? host + " declined" : ""}; return false; }
        return new Promise(function(res){ setTimeout(res, 700); }).then(waitLoop);
      });
    }
    view("preparing", "Contacting " + host + "\u2026", true);
    withPin(function(){ return postJSON("/api/offer", {sender_id: browserId, sender_name: guessDevice(), sender_os: "Browser", files: offerFiles}, pinHeaders()); }).then(function(o){
      offerId = o.offer_id; selected = []; renderFiles(); guestActive = true;
      toast("Waiting for " + host + " to accept\u2026");
      view("waiting", "Waiting for " + host + " to accept " + what + "\u2026", true);
      return waitLoop();
    }).then(function(ok){
      if (!ok) return;
      if (guestPin) hdrs["X-LanDrop-Pin"] = guestPin;
      view("transferring", "", true);
      runner = runBatch({count: count, concurrency: 3, retries: 3,
        isFatal: function(e){ return e.status === 401 || e.status === 403 || e.status === 404 || e.status === 410; },
        worker: function(i){
          var s = files[i], hd = {}; for (var hk in hdrs) hd[hk] = hdrs[hk];
          hd["X-Filename"] = encodeURIComponent(s.file.name); nowName = s.path || s.file.name; inflight[i] = 0;
          return xhrSend("/api/upload/" + encodeURIComponent(offerId) + "/" + i, s.file, hd, {onXhr: function(x){ xhrs[i] = x; }, onProgress: function(n){ inflight[i] = n; view("transferring", ""); }})
            .then(function(){ doneN++; doneBytes += s.file.size; delete inflight[i]; delete xhrs[i]; },
                  function(e){ delete inflight[i]; delete xhrs[i]; e.fileName = s.path || s.file.name; throw e; });
        },
        onTick: function(){ view("transferring", ""); } });
      return runner.promise.then(function(r){
        if (r.cancelled) outcome = {status: "cancelled", note: ""};
        else if (r.fatal) outcome = {status: "failed", note: r.fatal.message};
        else if (r.failed.length) outcome = {status: "failed", note: fmtCount(r.failed.length) + " file(s) could not be sent, e.g. " + (r.failed[0].error.fileName || "") + " (" + r.failed[0].error.message + ")"};
        else outcome = {status: "completed", note: ""};
      });
    }).catch(function(e){ outcome = {status: cancelled ? "cancelled" : "failed", note: e.message}; })
    .then(function(){
      if (cancelled) outcome.status = "cancelled";
      // tell the computer the batch is over so it does not show a transfer that never finishes
      if (offerId && (outcome.status === "cancelled" || outcome.status === "failed")) postJSON("/api/offer/" + encodeURIComponent(offerId) + "/cancel", {}).catch(function(){});
      view(outcome.status, outcome.note, true, true);
      toast(outcome.status === "completed" ? "Sent!" : outcome.status === "cancelled" ? "Cancelled" : "Failed: " + (outcome.note || outcome.status));
      guestActive = false; sending = false;
    });
  }
  $("sendhere").onclick = guestSend;

  $("manualsend").onclick = function(){
    var addr = $("manual").value.trim(); if (!addr) return toast("Enter IP:Port");
    stageAndSend({address: addr});
  };
  $("manual").addEventListener("keydown", function(e){ if (e.key === "Enter") $("manualsend").click(); });

  // ---------- Send to Phone (share links) ----------
  $("sharebtn").onclick = function(){
    if (!selected.length) return toast("Choose or drop files/folders first");
    if (sending) return;
    sending = true;
    var files = selected.slice();
    toast("Preparing phone link\u2026");
    stageFiles(files).then(function(sid){
      return postJSON("/api/share", {stage: sid, expiry_minutes: parseInt($("shareexpiry").value, 10) || 30, one_time: $("shareonce").checked});
    }).then(function(r){ selected = []; renderFiles(); openQR(r.url, "Send to Phone", "Scan to download " + (r.share ? r.share.name : "") + " on your phone"); })
      .catch(function(e){ toast("Could not create link: " + e.message); }).then(function(){ sending = false; refresh(); });
  };
  function renderShares(){
    var sh = (state.shares || []);
    if (!setHTML($("shares"), sh.map(function(s){
      var live = s.status === "active";
      var what = s.kind === "text" ? "Text: " + (s.preview || "") : (s.kind === "zip" ? "&#128193; " : "") + esc(s.name) + " &middot; " + fmtBytes(s.size) + (s.files > 1 ? " &middot; " + s.files + " files" : "");
      return '<div class="item share"><div class="mini" data-url="' + esc(s.url) + '" title="Show large QR">' + (live ? qrSVG(s.url, 84) : "") + '</div><div class="sgrow">' +
        '<div class="top"><b style="word-break:break-word">' + (s.kind === "text" ? esc(what) : what) + '</b><span class="tag ' + esc(s.status) + '">' + esc(s.status) + '</span></div>' +
        '<div class="surl">' + esc(s.url) + '</div>' +
        '<div class="meta"><span>' + (live ? "Expires in " + fmtLeft(s.expires_in) : "Ended") + (s.one_time ? " &middot; one-time" : "") + ' &middot; ' + s.downloads + ' download(s)</span></div>' +
        (live ? '<div class="acts"><button class="secondary small" data-copy="' + esc(s.url) + '">Copy link</button><button class="bad small" data-revoke="' + esc(s.token) + '">Revoke</button></div>' : '') +
        '</div></div>';
    }).join(""))) return;
    Array.prototype.forEach.call($("shares").querySelectorAll("[data-revoke]"), function(b){ b.onclick = function(){
      postJSON("/api/share/revoke", {token: b.dataset.revoke}).then(function(){ toast("Link revoked"); }).catch(function(e){ toast(e.message); }).then(refresh); }; });
    Array.prototype.forEach.call($("shares").querySelectorAll("[data-copy]"), function(b){ b.onclick = function(){ copyText(b.dataset.copy, "Link copied"); }; });
    Array.prototype.forEach.call($("shares").querySelectorAll(".mini[data-url]"), function(b){ b.onclick = function(){ if (b.innerHTML) openQR(b.dataset.url, "Send to Phone", "Scan to download on your phone"); }; });
  }

  // ---------- Quick Text / Link ----------
  function renderTextTargets(){
    var sel = $("texttarget"); if (!isLocal) return;
    var cur = sel.value, peers = state.peers || [];
    var opts = peers.map(function(p){ return '<option value="peer:' + esc(p.id) + '">' + esc(p.name) + '</option>'; });
    if (peers.length > 1) opts.push('<option value="all">All devices (' + peers.length + ')</option>');
    opts.push('<option value="phone">Phone (QR link)</option>');
    var html = opts.join(""); if (sel.dataset.html !== html) { sel.innerHTML = html; sel.dataset.html = html; }
    if (cur && Array.prototype.some.call(sel.options, function(o){ return o.value === cur; })) sel.value = cur;
  }
  $("textsend").onclick = function(){
    var text = $("textin").value; if (!text.trim()) return toast("Type some text first");
    var done = function(msg){ $("textin").value = ""; toast(msg); refresh(); };
    if (!isLocal) {
      return withPin(function(){ return postJSON("/api/text", {sender_id: browserId, sender_name: guessDevice(), sender_os: "Browser", text: text}, pinHeaders()); })
        .then(function(){ done("Text sent to " + (state ? state.self.name : "the computer")); }).catch(function(e){ toast("Failed: " + e.message); });
    }
    var t = $("texttarget").value, pin = $("sendpin").value.trim();
    if (t === "phone") {
      return postJSON("/api/share", {text: text, expiry_minutes: parseInt($("shareexpiry").value, 10) || 30, one_time: $("shareonce").checked})
        .then(function(r){ $("textin").value = ""; refresh(); openQR(r.url, "Text to Phone", "Scan to open this text on your phone"); }).catch(function(e){ toast(e.message); });
    }
    if (!t) return toast("No devices found yet");
    var body = {text: text}; if (pin) body.pin = pin;
    if (t === "all") body.all = true; else body.peer_id = t.slice(5);
    postJSON("/api/text/send", body).then(function(r){ done("Text sent"); })
      .catch(function(e){ toast(e.status === 401 ? "That device needs a PIN \u2014 enter it in the Receiver PIN box" : "Failed: " + e.message); refresh(); });
  };
  function renderTexts(){
    var tx = state.texts || [];
    if (!setHTML($("texts"), tx.map(function(x){
      return '<div class="item"><div class="top"><span>' + (x.direction === "sent" ? "&#11014; To " : "&#11015; From ") + esc(x.peer) + '</span><span class="meta" style="margin:0">' + new Date(x.time * 1000).toLocaleTimeString() + '</span></div>' +
        '<div class="text-body">' + linkify(x.text) + '</div><div class="acts"><button class="secondary small" data-copytext="' + esc(x.id) + '">Copy</button>' +
        (x.is_link && /^https?:\/\//i.test(x.text.trim()) ? '<a href="' + esc(x.text.trim()) + '" target="_blank" rel="noopener noreferrer"><button class="small">Open link</button></a>' : '') + '</div></div>';
    }).join(""))) return;
    Array.prototype.forEach.call($("texts").querySelectorAll("[data-copytext]"), function(b){ b.onclick = function(){
      var it = tx.filter(function(x){ return x.id === b.dataset.copytext; })[0]; if (it) copyText(it.text, "Text copied"); }; });
  }

  function setHTML(el, html){ if (el.dataset.last === html) return false; el.dataset.last = html; el.innerHTML = html; return true; }

  // ---------- incoming offers (receiver modal) ----------
  function respond(action){
    if (!currentOffer) return;
    var oid = currentOffer.offer_id, trust = $("m-trust").checked;
    $("overlay").classList.remove("show"); currentOffer = null;
    postJSON("/api/offer/" + encodeURIComponent(oid) + "/" + action, {trust: trust}).catch(function(e){ toast(e.message); }).then(refresh);
  }
  $("m-accept").onclick = function(){ respond("accept"); };
  $("m-decline").onclick = function(){ respond("decline"); };

  function saveSettings(obj, okMsg){
    return postJSON("/api/settings", obj).then(function(r){ if (r.settings && state) state.settings = r.settings; if (okMsg) toast(okMsg); fillSettings(); refresh(); return r; })
      .catch(function(e){ toast(e.message); if (e.body && e.body.settings && state) { state.settings = e.body.settings; fillSettings(); } });
  }
  $("autoaccept").onchange = function(){ saveSettings({auto_accept_trusted: $("autoaccept").checked}); };
  $("reveal").onclick = function(){ postJSON("/api/reveal").then(function(r){ toast("Saved files: " + r.save_dir); }).catch(function(e){ toast(e.message); }); };
  $("copyurl").onclick = function(){ copyText($("myurl").textContent, "Copied " + $("myurl").textContent); };
  function openInFolder(rel){ postJSON("/api/open-folder", {path: rel || ""}).catch(function(e){ toast(e.message); }); }
  function cancelTransfer(body){ postJSON("/api/cancel", body).then(function(){ toast("Cancelled"); }).catch(function(e){ toast(e.message); }).then(refresh); }

  // ---------- render ----------
  function renderPeers(){
    var box = $("peers");
    if (!isLocal) { box.innerHTML = ""; return; }
    var peers = state.peers || [];
    var html = !peers.length ? '<div class="empty">Searching for nearby LanDrop devices&hellip;<br><span style="font-size:12px">Open LanDrop on your other computer, on the same WiFi/LAN.</span></div>' :
      peers.map(function(p){ return '<div class="peer" data-id="' + esc(p.id) + '">' + (p.trusted ? '<span class="star" title="Trusted">&#9733;</span>' : '') + '<div class="icon">' + osIcon(p.os) + '</div><div class="pname">' + esc(p.name) + '</div><div class="pmeta">' + esc(p.os) + ' &middot; ' + esc(p.ip) + ':' + p.port + (p.scheme === "https" ? ' &middot; &#128274;' : '') + '</div></div>'; }).join("");
    if (!setHTML(box, html)) return;
    Array.prototype.forEach.call(box.querySelectorAll(".peer"), function(el){
      el.onclick = function(){ stageAndSend({peer_id: el.dataset.id}); };
      ["dragenter", "dragover"].forEach(function(ev){ el.addEventListener(ev, function(e){ e.preventDefault(); e.stopPropagation(); el.classList.add("hover"); }); });
      el.addEventListener("dragleave", function(){ el.classList.remove("hover"); });
      el.addEventListener("drop", function(e){ e.preventDefault(); e.stopPropagation(); el.classList.remove("hover");
        addFromDataTransfer(e.dataTransfer).then(function(){ if (selected.length) stageAndSend({peer_id: el.dataset.id}); }); });
    });
  }

  function shaBadge(v){
    if (v === "verified") return '<span class="sha verified" title="Sender and receiver SHA-256 match">Verified (SHA-256)</span>';
    if (v === "mismatch") return '<span class="sha mismatch" title="File was rejected: hashes differ">SHA-256 MISMATCH</span>';
    return '<span class="sha unchecked" title="Sender provided no SHA-256 (e.g. a phone browser)">SHA-256 computed, not sender-verified</span>';
  }
  function ago(sec){ if (sec == null) return "never"; sec = Math.round(sec); if (sec < 3) return "just now"; if (sec < 90) return sec + "s ago"; return Math.round(sec / 60) + "m ago"; }
  function renderDevices(){
    if (!isLocal) return;
    var ds = state.devices || [];
    $("devcount").textContent = ds.length ? "(" + ds.length + ")" : "";
    var s = state.self;
    var note = $("portnote");
    if (s && s.port_fallback) { note.style.display = "block"; note.textContent = "Port " + s.default_port + " was busy (another LanDrop is probably running), so this one is using port " + s.port + ". Other devices find it automatically over UDP " + s.discovery_port + "."; }
    else note.style.display = "none";
    var html = !ds.length ? '<div class="empty">No other devices yet &mdash; open LanDrop on another computer or a phone browser on this WiFi.</div>' : ds.map(function(d){
      var st = (d.status || "").toLowerCase(), a = d.activity, act = "";
      if (a) {
        var verb = a.direction === "sending" ? "Sending" : "Receiving";
        var what = a.state === "waiting" || a.state === "offering" ? "waiting for the other side to accept" : (a.state === "accepted" && !a.bytes ? "accepted, waiting for data" : fmtBytes(a.bytes) + " / " + fmtBytes(a.total));
        act = '<div class="dact">' + verb + ' ' + esc(a.file || "") + (a.files > 1 ? ' (+' + (a.files - 1) + ' more)' : '') + ' &middot; ' + what + '</div><div class="bar"><div style="width:' + (a.progress || 0) + '%"></div></div>';
      } else if (d.detail) act = '<div class="dact">' + esc(d.detail) + '</div>';
      var where = esc(d.ip) + (d.port ? ':' + d.port : '');
      var trustBtn = d.id ? '<div class="acts"><button class="secondary small" data-trust="' + esc(d.id) + '" data-name="' + esc(d.name) + '" data-on="' + (d.trusted ? 1 : 0) + '">' + (d.trusted ? "Untrust" : "Trust this device") + '</button></div>' : '';
      return '<div class="dev s-' + st + '" data-status="' + esc(d.status) + '"><div class="dtop"><div class="dicon">' + osIcon(d.os) + '</div><div class="dgrow"><div class="dname">' + esc(d.name) + '</div><div class="dmeta">' + where + ' &middot; ' + esc(d.os) + ' &middot; seen ' + ago(d.seen_ago) + '</div></div>' +
        (d.trusted ? '<span class="badge trusted" title="Trusted device">&#9733; Trusted</span>' : '') + '<span class="badge ' + st + '">' + esc(d.status) + '</span></div>' + act + trustBtn + '</div>';
    }).join("");
    if (!setHTML($("devices"), html)) return;
    Array.prototype.forEach.call($("devices").querySelectorAll("[data-trust]"), function(b){ b.onclick = function(){
      if (b.dataset.on === "1") saveSettings({untrust: b.dataset.trust}, "Device untrusted");
      else saveSettings({trust: {id: b.dataset.trust, name: b.dataset.name}}, "Device trusted");
    }; });
  }

  function card(title, status, files, pct, speed, eta, note, actions){
    return '<div class="item"><div class="top"><b>' + esc(title) + '</b><span class="tag ' + esc(status) + '">' + esc(status) + '</span></div>' +
      '<div class="meta"><span>' + esc(files) + '</span></div><div class="bar"><div style="width:' + pct + '%"></div></div>' +
      '<div class="meta"><span>' + pct + '% &middot; ' + esc(note) + '</span><span>' + (speed ? fmtSpeed(speed) + (eta != null ? ' &middot; ' + fmtEta(eta) : '') : "") + '</span></div>' +
      (actions ? '<div class="acts">' + actions + '</div>' : '') + '</div>';
  }
  function topPath(f){ var p = f.saved_as || ""; if (f.path && p.indexOf("/") > 0) return p.split("/")[0]; return p; }
  function renderTransfers(){
    if (!isLocal) { if (!guestActive && !$("transfers").innerHTML.trim()) $("transfers").innerHTML = '<div class="empty">No active transfers</div>'; return; }
    var items = [];
    (state.incoming || []).forEach(function(o){
      if (o.status === "pending" || o.status === "declined" || o.status === "expired") return;
      var done = o.status === "completed", active = o.status === "accepted";
      if ((done || o.status === "failed" || o.status === "cancelled") && o.age > 3600) return;
      var pct = o.total ? Math.round(o.received / o.total * 100) : (done ? 100 : 0);
      var fc = o.file_count || o.files.length;
      var names = nameSummary(o.files.map(function(f){ return f.saved_as || f.path || f.name; }), fc);
      var note = fmtBytes(o.received) + " / " + fmtBytes(o.total);
      if (fc > 1) note = fmtCount(o.files_done != null ? o.files_done : o.files.filter(function(f){ return f.done; }).length) + "/" + fmtCount(fc) + " files · " + note;
      if (done) note += " \u00b7 " + (o.verified === "verified" ? "Verified (SHA-256)" : o.verified === "mismatch" ? "SHA-256 MISMATCH" : "SHA-256 computed");
      if (active && o.received === 0) note = "Accepted \u2014 waiting for sender\u2026";
      if (active && o.idle != null && o.idle > 10) note += " \u00b7 stalled \u2014 no data for " + Math.round(o.idle) + "s, waiting for the sender to reconnect";
      if (active && o.error) note += " \u00b7 " + o.error;
      if (o.auto) note += " \u00b7 auto-accepted (trusted)";
      var acts = "";
      if (active) acts = '<button class="bad small" data-cancel-offer="' + esc(o.offer_id) + '">Cancel</button>';
      if (done) { var tops = {}; (o.top_paths || o.files.map(topPath)).forEach(function(t){ if (t) tops[t] = 1; });
        var tl = Object.keys(tops); acts = tl.length ? '<button class="secondary small" data-open="' + esc(tl[0]) + '">Show in Folder</button>' : ""; }
      var status = done ? "completed" : (active ? "transferring" : o.status);
      items.push({t: o.age, html: card((done ? "Received from " : "Receiving from ") + o.sender_name, status, names, pct, active ? o.speed : 0, o.eta, note, acts)});
    });
    (state.outgoing || []).forEach(function(t){
      var pct = t.total ? Math.round(t.sent / t.total * 100) : (t.status === "completed" ? 100 : 0);
      var note = fmtBytes(t.sent) + " / " + fmtBytes(t.total);
      if (t.status === "waiting" || t.status === "offering") note = "Waiting for " + t.peer_name + " to accept\u2026";
      if (t.status === "completed") note += " \u00b7 " + (t.verified === "verified" || (t.verified == null && t.files.length && t.files.every(function(f){ return f.verify === "verified"; })) ? "Verified (SHA-256)" : "sent");
      if (t.status === "declined") note = t.peer_name + " declined";
      if (t.resumes && t.status === "transferring") note += " \u00b7 resumed " + t.resumes + "x";
      if (t.error) note = t.error;
      var live = t.status === "offering" || t.status === "waiting" || t.status === "transferring";
      var acts = live ? '<button class="bad small" data-cancel-transfer="' + esc(t.transfer_id) + '">Cancel</button>' : "";
      items.push({t: (Date.now() / 1000) - t.created, html: card("Sending to " + t.peer_name, t.status, nameSummary(t.files.map(function(f){ return f.path || f.name; }), t.file_count || t.files.length), pct, t.status === "transferring" ? t.speed : 0, t.eta, note, acts)});
    });
    items.sort(function(a, b){ return a.t - b.t; });
    var html = items.length ? items.map(function(x){ return x.html; }).join("") : '<div class="empty">No active transfers</div>';
    if (!setHTML($("transfers"), html)) return;
    Array.prototype.forEach.call($("transfers").querySelectorAll("[data-cancel-offer]"), function(b){ b.onclick = function(){ cancelTransfer({offer_id: b.dataset.cancelOffer}); }; });
    Array.prototype.forEach.call($("transfers").querySelectorAll("[data-cancel-transfer]"), function(b){ b.onclick = function(){ cancelTransfer({transfer_id: b.dataset.cancelTransfer}); }; });
    Array.prototype.forEach.call($("transfers").querySelectorAll("[data-open]"), function(b){ b.onclick = function(){ openInFolder(b.dataset.open); }; });
  }
  function renderHistory(){
    if (!isLocal) return;
    var h = state.history || [];
    setHTML($("history"), h.length ? h.map(function(x){ return '<div class="item"><div class="top"><span>' + (x.direction === "sent" ? "&#11014; Sent to " : "&#11015; From ") + esc(x.peer) + '</span><span style="display:flex;gap:6px;align-items:center">' + ((x.status === "completed" || x.verified === "mismatch") ? shaBadge(x.verified) : "") + '<span class="tag ' + esc(x.status) + '">' + esc(x.status) + '</span></span></div>' +
      '<div class="meta"><span>' + esc(nameSummary(x.files || [], x.file_count || (x.files || []).length)) + ' &middot; ' + fmtBytes(x.bytes || 0) + (x.error ? ' &middot; ' + esc(x.error) : '') + '</span><span>' + new Date(x.time * 1000).toLocaleString() + '</span></div></div>'; }).join("") : '<div class="empty">Nothing yet</div>');
  }

  // ---------- settings drawer ----------
  function fillSettings(){
    var s = state && state.settings; if (!s || !s.device_id) return;
    $("s-name").value = s.device_name || ""; $("s-dir").value = s.save_dir || "";
    $("s-auto").checked = !!s.auto_accept_trusted; $("autoaccept").checked = !!s.auto_accept_trusted;
    $("s-pin").value = s.pin_code || ""; $("s-pin-on").checked = !!s.pin_enabled;
    $("s-mute").checked = !!s.notifications_muted; $("s-tray").checked = !!s.minimize_to_tray; $("s-login").checked = !!s.launch_at_login;
    $("s-https").checked = !!s.https_enabled;
    $("s-fp").textContent = s.https_enabled && s.tls_fingerprint ? "Certificate SHA-256: " + s.tls_fingerprint : "";
    $("s-tray-row").style.display = s.native && s.tray_available ? "flex" : "none";
    $("s-dir-pick").style.display = s.folder_picker && window.pywebview && window.pywebview.api && window.pywebview.api.pick_folder ? "inline-block" : "none";
    var td = s.trusted_devices || [];
    $("s-trusted").innerHTML = td.length ? td.map(function(d){ return '<div class="row" style="margin-top:6px"><span style="flex:1">&#9733; ' + esc(d.name || d.id) + '</span><button class="secondary small" data-untrust="' + esc(d.id) + '">Remove</button></div>'; }).join("") : "No trusted devices yet. Tick \u201cTrust this device\u201d when accepting files, or use Trust on a device card.";
    Array.prototype.forEach.call($("s-trusted").querySelectorAll("[data-untrust]"), function(b){ b.onclick = function(){ saveSettings({untrust: b.dataset.untrust}, "Removed"); }; });
    $("s-about").textContent = "LanDrop v" + (state.self.version || "") + " \u00b7 " + (s.edition || "") + " edition\nSettings: " + (s.config_file || "") + "\nDevice ID: " + s.device_id;
  }
  $("opensettings").onclick = function(){ fillSettings(); $("drawer").classList.add("show"); };
  $("closesettings").onclick = function(){ $("drawer").classList.remove("show"); };
  $("s-name-save").onclick = function(){ saveSettings({device_name: $("s-name").value.trim()}, "Name saved"); };
  $("s-dir-save").onclick = function(){ saveSettings({save_dir: $("s-dir").value.trim()}, "Save folder updated"); };
  $("s-dir-open").onclick = function(){ openInFolder(""); };
  $("s-dir-pick").onclick = function(){
    try { window.pywebview.api.pick_folder().then(function(p){ if (p) { $("s-dir").value = p; saveSettings({save_dir: p}, "Save folder updated"); } }); } catch (e) { toast("Folder picker unavailable"); }
  };
  $("s-auto").onchange = function(){ saveSettings({auto_accept_trusted: $("s-auto").checked}); };
  $("s-pin-save").onclick = function(){ saveSettings({pin_code: $("s-pin").value.trim()}, "PIN saved"); };
  $("s-pin-on").onchange = function(){ var on = $("s-pin-on").checked, body = {pin_enabled: on}; if (on && $("s-pin").value.trim()) body.pin_code = $("s-pin").value.trim();
    saveSettings(body, on ? "PIN required for incoming files" : "PIN turned off"); };
  $("s-mute").onchange = function(){ saveSettings({notifications_muted: $("s-mute").checked}); };
  $("s-tray").onchange = function(){ saveSettings({minimize_to_tray: $("s-tray").checked}); };
  $("s-login").onchange = function(){ saveSettings({launch_at_login: $("s-login").checked}, $("s-login").checked ? "LanDrop will start when you log in" : "Launch at login turned off"); };
  $("s-https").onchange = function(){ saveSettings({https_enabled: $("s-https").checked}, $("s-https").checked ? "Local HTTPS on \u2014 phones should use the new https:// link" : "Local HTTPS off"); };
  $("s-cleanup").onclick = function(){ postJSON("/api/cleanup-parts").then(function(r){ toast("Removed " + (r.removed || 0) + " partial file(s)"); }).catch(function(e){ toast(e.message); }); };

  // ---------- notifications for new events ----------
  function notifyNew(){
    (state.texts || []).forEach(function(x){
      if (seenTexts[x.id]) return; seenTexts[x.id] = true;
      if (!firstLoad && x.direction === "received") { chime(); webNotify("Text from " + x.peer, x.text.slice(0, 120)); }
    });
    (state.incoming || []).forEach(function(o){
      if (o.status !== "completed" || seenDone[o.offer_id]) return; seenDone[o.offer_id] = true;
      if (!firstLoad) webNotify("Received " + fmtCount(o.file_count || o.files.length) + " file(s)", "From " + o.sender_name);
    });
  }

  var refreshBusy = 0, lastRefresh = 0;
  function refresh(){
    // never stack requests (a slow/huge reply must not snowball), and poll a phone gently while it uploads
    var now = Date.now();
    if (refreshBusy && now - refreshBusy < 6000) return Promise.resolve();
    if (guestActive && now - lastRefresh < 2500) return Promise.resolve();
    refreshBusy = lastRefresh = now;
    return api("/api/state").then(function(st){
      state = st;
      var s = state.self;
      $("me").textContent = s.name + " \u00b7 " + s.os + " \u00b7 " + s.ip + ":" + s.port + (s.https ? " \u00b7 HTTPS" : "");
      $("myurl").textContent = s.url;
      $("savedir").textContent = isLocal ? "Saving received files to: " + s.save_dir : "";
      $("hostname").textContent = s.name;
      if (!isLocal) {
        Array.prototype.forEach.call(document.querySelectorAll(".localonly"), function(el){ el.style.display = "none"; });
        $("guestrow").style.display = "flex";
        $("manualhint").textContent = "Files you send will appear on " + s.name + " after it accepts." + (s.pin_required ? " This computer asks for a PIN." : "");
        $("sendtitle").textContent = "Send files to " + s.name;
        $("texttitle").textContent = "Send text / link to " + s.name;
        $("dropsub").textContent = "then tap the Send button below";
      } else {
        $("autoaccept").checked = !!state.auto_accept_trusted;
        renderDevices(); renderPeers(); renderShares(); renderTextTargets(); renderHistory();
        var pend = (state.incoming || []).filter(function(o){ return o.status === "pending"; }).sort(function(a, b){ return b.age - a.age; });
        if (!currentOffer && pend.length) {
          currentOffer = pend[0];
          $("m-icon").innerHTML = osIcon(currentOffer.sender_os);
          var folders = {}; currentOffer.files.forEach(function(f){ if (f.path) folders[f.path.split("/")[0]] = 1; });
          var nf = currentOffer.folder_count != null ? currentOffer.folder_count : Object.keys(folders).length, fc = currentOffer.file_count || currentOffer.files.length;
          $("m-title").textContent = currentOffer.sender_name + " wants to send you " + fmtCount(fc) + " file(s)" + (nf ? " in " + nf + " folder(s)" : "");
          $("m-sub").textContent = currentOffer.sender_os + " \u00b7 " + currentOffer.sender_ip + " \u00b7 " + fmtBytes(currentOffer.total);
          $("m-files").innerHTML = currentOffer.files.map(function(f){ return "<li>" + esc(f.path || f.name) + " (" + fmtBytes(f.size) + ")</li>"; }).join("") + (fc > currentOffer.files.length ? "<li>&hellip; and " + fmtCount(fc - currentOffer.files.length) + " more</li>" : "");
          $("m-trust").checked = false;
          $("overlay").classList.add("show");
          if (!seenOffers[currentOffer.offer_id]) { seenOffers[currentOffer.offer_id] = true; chime(); webNotify("Incoming files", currentOffer.sender_name + " wants to send you " + fmtCount(fc) + " file(s)"); }
        } else if (currentOffer && !pend.some(function(o){ return o.offer_id === currentOffer.offer_id; })) {
          $("overlay").classList.remove("show"); currentOffer = null;
        }
        notifyNew();
        if (firstLoad) fillSettings();
      }
      renderTransfers(); renderTexts();
      firstLoad = false;
    }).catch(function(){}).then(function(){ refreshBusy = 0; });
  }
  refresh(); setInterval(refresh, 800);
})();
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# Server lifecycle (used by the CLI below and by landrop_native.py)
# --------------------------------------------------------------------------- #

class LanDropHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets a second socket steal an already-bound port, which would
    # defeat the port fallback (e.g. next to the standalone LanDrop.exe), so only use it elsewhere.
    allow_reuse_address = not sys.platform.startswith("win")
    tls_context_getter = None

    def finish_request(self, request, client_address):
        """One port, both protocols: a TLS ClientHello (0x16) gets HTTPS while Local HTTPS is on;
        everything else (browsers, v1.0 peers) stays plain HTTP."""
        enable_keepalive(request)
        ctx = self.tls_context_getter() if self.tls_context_getter else None
        tls_sock = None
        if ctx is not None:
            try:
                request.settimeout(15)
                first = request.recv(1, socket.MSG_PEEK)
                request.settimeout(None)
            except OSError:
                return
            if first == b"\x16":
                try:
                    tls_sock = ctx.wrap_socket(request, server_side=True)
                except (OSError, ValueError):
                    return
                request = tls_sock
        try:
            self.RequestHandlerClass(request, client_address, self)
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass


def bind_http_server(handler, start_port, tries=MAX_PORT_TRIES):
    """Bind start_port, or the next free port (start_port+1, +2, ...) if it is in use."""
    if start_port == 0:
        return LanDropHTTPServer(("0.0.0.0", 0), handler)
    last = None
    for port in range(start_port, min(start_port + tries, 65536)):
        try:
            return LanDropHTTPServer(("0.0.0.0", port), handler)
        except OSError as e:
            last = e
            if e.errno in (errno.EADDRINUSE, errno.EACCES, 10048, 10013, 48, 98):
                continue
            raise
    raise OSError("no free port in %d-%d: %s" % (start_port, start_port + tries - 1, last))


class LanDropServer:
    """Runs the HTTP server + UDP discovery in background daemon threads; stop() shuts both down."""

    def __init__(self, port=DEFAULT_HTTP_PORT, name=None, os_name=None, save_dir=None, cfg_dir=None):
        self.node = LanDrop(port, name, os_name or detect_os(), save_dir, cfg_dir)
        self.httpd = None
        self.threads = []
        self._stopped = threading.Event()

    @property
    def port(self):
        return self.node.port

    @property
    def local_url(self):
        return "http://127.0.0.1:%d" % self.node.port

    def start(self):
        node = self.node
        handler = type("BoundHandler", (Handler,), {"node": node})
        self.httpd = bind_http_server(handler, node.requested_port)
        self.httpd.tls_context_getter = node.server_tls_context
        node.port = self.httpd.server_address[1]
        if node.requested_port and node.port != node.requested_port:
            print("[LanDrop] Port %d is busy (another LanDrop running?) - using port %d instead; "
                  "it is announced to other devices over UDP %d." %
                  (node.requested_port, node.port, DISCOVERY_PORT))
        for target, nm in ((self.httpd.serve_forever, "http"), (lambda: discovery_loop(node), "udp"),
                           (lambda: maintenance_loop(node), "maint")):
            th = threading.Thread(target=target, name="landrop-" + nm, daemon=True)
            th.start()
            self.threads.append(th)
        return self

    def banner(self):
        node = self.node
        return "\n".join([
            "=" * 60,
            "  LanDrop %s is running:  %s  (%s)" % (APP_VERSION, node.name, node.os),
            "  Open on this computer:   %s" % self.local_url,
            "  Phone / browser drop:    %s://%s:%d" % (node.scheme(), node.ip, node.port),
            "  Received files go to:    %s" % node.save_dir,
            "  Settings + history:      %s" % os.path.join(node.cfg_dir, "config.json"),
            "=" * 60])

    def stop(self):
        """Clean shutdown: stop accepting, say goodbye over UDP, close sockets."""
        if self._stopped.is_set():
            return
        self._stopped.set()
        self.node.running = False
        if self.httpd is not None:
            try:
                self.httpd.shutdown()
            except Exception:
                pass
            try:
                self.httpd.server_close()
            except Exception:
                pass
        for th in self.threads:
            th.join(timeout=3)


# --------------------------------------------------------------------------- #
# Main (CLI)
# --------------------------------------------------------------------------- #

def ensure_stdio():
    """PyInstaller --windowed apps have no stdout/stderr; give them a log file instead."""
    if sys.stdout is None or sys.stderr is None:
        try:
            log = open(os.path.join(os.path.expanduser("~"), "LanDropNative.log"), "a",
                       buffering=1, encoding="utf-8")
        except OSError:
            log = open(os.devnull, "w")
        if sys.stdout is None:
            sys.stdout = log
        if sys.stderr is None:
            sys.stderr = log


_instance_lock = {"fh": None}


def acquire_single_instance(cfg_dir):
    """One LanDrop per settings folder. Two copies share one device id, one save folder and the same
    .part files, so they fight over ports and over half-received videos. Returns False if another
    copy already runs (LANDROP_ALLOW_MULTIPLE=1 turns the guard off)."""
    if os.environ.get("LANDROP_ALLOW_MULTIPLE"):
        return True
    try:
        os.makedirs(cfg_dir, exist_ok=True)
        fh = open(os.path.join(cfg_dir, "instance.lock"), "a+")
        try:
            if sys.platform.startswith("win"):
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        _instance_lock["fh"] = fh
    except (OSError, ImportError):
        pass          # cannot lock (read-only folder...): do not block startup
    return True


def already_running_message(cfg_dir):
    return ("LanDrop is already running on this computer (settings folder %s). Use the window or tray "
            "icon that is already open, or quit it first. Running two copies makes transfers fail." % cfg_dir)


def add_common_args(ap):
    ap.add_argument("--port", type=int, default=DEFAULT_HTTP_PORT,
                    help="preferred HTTP port (default %d; the next free port is used if busy)" %
                    DEFAULT_HTTP_PORT)
    ap.add_argument("--name", default=None, help="device name shown to others (default: saved setting / computer name)")
    ap.add_argument("--os", dest="os_name", default=None, help="OS label shown to others")
    ap.add_argument("--save-dir", default=None,
                    help="folder for received files (default: saved setting, else ~/Downloads/LanDrop)")
    ap.add_argument("--config-dir", default=None,
                    help="settings + history folder (default: $LANDROP_CONFIG_DIR or the per-user config folder)")
    ap.add_argument("--version", action="version", version="LanDrop " + APP_VERSION)


# @@MAIN@@
def main():
    ensure_stdio()
    ap = argparse.ArgumentParser(description="LanDrop - AirDrop-style LAN file transfer")
    add_common_args(ap)
    ap.add_argument("--no-browser", action="store_true", help="don't open the web UI automatically")
    args = ap.parse_args()

    cdir = os.path.abspath(os.path.expanduser(args.config_dir)) if args.config_dir else config_dir()
    if not acquire_single_instance(cdir):
        print("[LanDrop] " + already_running_message(cdir))
        sys.exit(1)
    try:
        srv = LanDropServer(args.port, args.name, args.os_name, args.save_dir, args.config_dir).start()
    except OSError as e:
        print("[LanDrop] Could not start: %s" % e)
        sys.exit(1)
    print(srv.banner())
    print("  Press Ctrl+C to quit.")
    sys.stdout.flush()

    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(srv.local_url)).start()
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[LanDrop] Shutting down.")
    finally:
        srv.stop()


if __name__ == "__main__":
    main()
