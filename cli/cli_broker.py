#!/usr/bin/env python3
"""
example.com CLI PTY broker.

A tiny loopback-only HTTP service that owns persistent PTY sessions running
/bin/bash. The public-facing PHP layer (/cli/io.php) proxies plain GET/POST
JSON to this broker -- no websockets, so the traffic looks like ordinary AJAX
and survives Cloudflare's proxy timeouts (each long-poll returns within
`wait` seconds).

End-to-end encryption (E2E)
---------------------------
The browser and THIS broker share an AES-256-GCM key established by an
ephemeral ECDH (P-256) handshake. Everything between them -- keystrokes AND
terminal output -- is sealed, so Cloudflare, the .50 PHP layer and the
plain-HTTP LAN hop only ever see ciphertext. Keys are ephemeral and dropped
when the session is reaped, so a recorded transcript cannot be decrypted
later (forward secrecy). The broker's ephemeral key is signed by a long-term
key whose PUBLIC half is pinned in the page, so a man-in-the-middle (e.g. a
malicious edge) cannot swap keys.

Endpoints (all require header `X-CLI-Token: <token>`):

  POST /hello   {"sid": <id>, "client_pub": <b64 raw P-256 point>}
       -> {"server_pub": <b64 raw point>, "sig": <b64 r||s over server||client>}
       Establishes (or replaces) the session's E2E keys. The browser verifies
       `sig` against the pinned long-term public key, never against anything
       the broker returns.

  GET  /read?sid=<id>&s=<offset>&wait=<sec>
       Long-poll. Returns {"s": <new_offset>, "data": <b64 sealed>, "alive": bool}
       where <data> is nonce||AES-GCM(output). Returns {"rekey": true} if the
       session has no keys yet (e.g. broker restarted) -> browser re-handshakes.

  POST /input   {"sid": <id>, "data": <b64 nonce||AES-GCM(keystrokes)>}
  POST /resize  {"sid": <id>, "cols": <n>, "rows": <n>}   (cols/rows in clear)
  POST /close   {"sid": <id>}

Bind address / port / token come from the environment:
  CLI_BROKER_TOKEN     (required)
  CLI_BROKER_ADDR      (default 127.0.0.1)
  CLI_BROKER_PORT      (default 8766)
  CLI_BROKER_SHELL     (default /bin/bash)
  CLI_BROKER_IDLE      (idle-session reap seconds, default 1800)
  CLI_BROKER_SIGN_KEY  (path to the long-term ECDSA P-256 signing key PEM;
                        auto-generated on first start if absent. Default:
                        <script dir>/.cli_broker_sign.key)
"""

import base64
import hashlib
import json
import os
import pty
import signal
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import fcntl
import termios

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

TOKEN = os.environ.get("CLI_BROKER_TOKEN", "")
ADDR = os.environ.get("CLI_BROKER_ADDR", "127.0.0.1")
PORT = int(os.environ.get("CLI_BROKER_PORT", "8766"))
SHELL = os.environ.get("CLI_BROKER_SHELL", "/bin/bash")
# When set, the PTY runs this program (a login wrapper) instead of a bare
# shell -- giving a second, real Unix-login auth factor.
LOGIN = os.environ.get("CLI_BROKER_LOGIN", "")
IDLE = int(os.environ.get("CLI_BROKER_IDLE", "1800"))
SIGN_KEY_PATH = os.environ.get("CLI_BROKER_SIGN_KEY",
                               os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                            ".cli_broker_sign.key"))
MAXBUF = 1 << 20  # 1 MiB scrollback ring per session

# ---------------------------------------------------------------------------
# E2E crypto
# ---------------------------------------------------------------------------
CURVE = ec.SECP256R1()
HS_CONTEXT = b"httpty-hs v1"   # signed-handshake domain separator
KDF_INFO = b"httpty-e2e v1"    # HKDF info / domain separator
AAD_C2S = b"c2s"                       # browser -> broker frames
AAD_S2C = b"s2c"                       # broker -> browser frames

SIGN_PRIV = None       # long-term ECDSA P-256 private key (broker identity)
SIGN_PUB_B64 = ""      # its public raw point, base64 -- the value to pin

# sid -> {"c2s": bytes32, "s2c": bytes32, "last": ts}. Kept SEPARATE from the
# PTY SESSIONS so a shell restart keeps the transport keys; dropped by the
# reaper (forward secrecy) and on re-handshake.
CRYPTO = {}
CLOCK = threading.Lock()


def _pub_raw(pub):
    return pub.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.UncompressedPoint)


def load_or_create_sign_key(path):
    """Long-term ECDSA P-256 signing key. Generated + persisted (0600) once."""
    global SIGN_PRIV, SIGN_PUB_B64
    if os.path.isfile(path):
        with open(path, "rb") as f:
            SIGN_PRIV = serialization.load_pem_private_key(f.read(), password=None)
    else:
        SIGN_PRIV = ec.generate_private_key(CURVE)
        pem = SIGN_PRIV.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
    SIGN_PUB_B64 = base64.b64encode(_pub_raw(SIGN_PRIV.public_key())).decode()
    return SIGN_PRIV


def handshake(sid, client_pub_raw):
    """Run the broker side of the ECDH handshake; store keys under sid.

    Returns (server_pub_raw, sig_raw_r_s)."""
    eph = ec.generate_private_key(CURVE)
    server_pub_raw = _pub_raw(eph.public_key())
    shared = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(
        CURVE, client_pub_raw))
    # salt binds the derived keys to the exact pubkeys exchanged.
    salt = hashlib.sha256(client_pub_raw + server_pub_raw).digest()
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
               info=KDF_INFO).derive(shared)
    with CLOCK:
        CRYPTO[sid] = {"c2s": okm[:32], "s2c": okm[32:], "last": time.time()}
    der = SIGN_PRIV.sign(HS_CONTEXT + server_pub_raw + client_pub_raw,
                         ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")  # raw r||s for WebCrypto
    return server_pub_raw, sig


def get_keys(sid):
    with CLOCK:
        k = CRYPTO.get(sid)
        if k is not None:
            k["last"] = time.time()
        return k


def drop_crypto(sid):
    with CLOCK:
        CRYPTO.pop(sid, None)  # drops the key material -> forward secrecy


def seal(key, plaintext, aad):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key, blob, aad):
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


if not TOKEN:
    sys.stderr.write("CLI_BROKER_TOKEN not set; refusing to start.\n")
    sys.exit(1)


class Session:
    def __init__(self, sid, cols=80, rows=24):
        self.sid = sid
        self.cond = threading.Condition()
        self.buf = bytearray()
        self.base = 0          # absolute offset of buf[0]
        self.total = 0         # base + len(buf): absolute bytes ever produced
        self.last = time.time()
        self.alive = True

        env = dict(os.environ)
        env["TERM"] = "xterm-256color"
        # Don't leak the broker token into the shell environment.
        for k in ("CLI_BROKER_TOKEN", "CLI_BROKER_ADDR", "CLI_BROKER_PORT",
                  "CLI_BROKER_SHELL", "CLI_BROKER_LOGIN", "CLI_BROKER_IDLE",
                  "CLI_BROKER_SIGN_KEY"):
            env.pop(k, None)

        pid, master = pty.fork()
        if pid == 0:
            # Child: pty.fork() already gave us a controlling tty + new session.
            # With a login wrapper configured, exec it (real Unix-login factor);
            # otherwise become the shell directly.
            try:
                if LOGIN:
                    os.execvpe(LOGIN, [LOGIN], env)
                else:
                    os.execvpe(SHELL, [SHELL, "-il"], env)
            except Exception:
                os._exit(127)
        self.pid = pid
        self.master = master
        self.set_size(cols, rows)

        t = threading.Thread(target=self._reader, daemon=True)
        t.start()

    def _reader(self):
        while True:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                data = b""
            if not data:
                break
            with self.cond:
                self.buf.extend(data)
                self.total += len(data)
                if len(self.buf) > MAXBUF:
                    drop = len(self.buf) - MAXBUF
                    del self.buf[:drop]
                    self.base += drop
                self.last = time.time()
                self.cond.notify_all()
        with self.cond:
            self.alive = False
            self.cond.notify_all()

    def read(self, since, wait):
        deadline = time.time() + wait
        with self.cond:
            while True:
                if since < self.base:
                    since = self.base   # client fell behind the ring; resync
                if self.total > since:
                    chunk = bytes(self.buf[since - self.base:])
                    self.last = time.time()
                    return self.total, chunk, self.alive
                if not self.alive:
                    return self.total, b"", False
                remaining = deadline - time.time()
                if remaining <= 0:
                    return self.total, b"", self.alive
                self.cond.wait(timeout=remaining)

    def write(self, data):
        if self.alive:
            try:
                os.write(self.master, data)
                self.last = time.time()
            except OSError:
                pass

    def set_size(self, cols, rows):
        cols = max(1, min(1000, int(cols)))
        rows = max(1, min(1000, int(rows)))
        try:
            ws = struct.pack("HHHH", rows, cols, 0, 0)
            fcntl.ioctl(self.master, termios.TIOCSWINSZ, ws)
        except OSError:
            pass

    def kill(self):
        self.alive = False
        try:
            os.kill(self.pid, signal.SIGHUP)
        except OSError:
            pass
        try:
            os.close(self.master)
        except OSError:
            pass


SESSIONS = {}
SLOCK = threading.Lock()


def get_or_create(sid, cols=80, rows=24):
    with SLOCK:
        s = SESSIONS.get(sid)
        if s is None or not s.alive:
            if s is not None:
                s.kill()
            s = Session(sid, cols, rows)
            SESSIONS[sid] = s
        return s


def drop(sid):
    with SLOCK:
        s = SESSIONS.pop(sid, None)
    if s is not None:
        s.kill()


def reaper():
    while True:
        time.sleep(60)
        now = time.time()
        for sid, s in list(SESSIONS.items()):
            if not s.alive or (now - s.last) > IDLE:
                drop(sid)
        # Drop stale key material too -> forward secrecy once a browser is gone.
        with CLOCK:
            for sid, k in list(CRYPTO.items()):
                if (now - k["last"]) > IDLE:
                    del CRYPTO[sid]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass  # stay quiet

    def _authed(self):
        return self.headers.get("X-CLI-Token", "") == TOKEN

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _body(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        if n <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, OSError):
            return {}

    def do_GET(self):
        if not self._authed():
            return self._send(403, {"error": "forbidden"})
        u = urlparse(self.path)
        if u.path != "/read":
            return self._send(404, {"error": "not found"})
        q = parse_qs(u.query)
        sid = (q.get("sid", [""])[0])
        if not sid:
            return self._send(400, {"error": "sid required"})
        keys = get_keys(sid)
        if keys is None:
            # No E2E session (fresh broker / reaped). Ask the browser to re-handshake.
            return self._send(200, {"rekey": True})
        since = int(q.get("s", ["0"])[0] or 0)
        wait = max(0, min(60, int(q.get("wait", ["25"])[0] or 25)))
        s = get_or_create(sid)
        total, data, alive = s.read(since, wait)
        if not alive and since >= total:
            drop(sid)  # consumed a dead shell; next read starts fresh
        out = base64.b64encode(seal(keys["s2c"], data, AAD_S2C)).decode() if data else ""
        self._send(200, {"s": total, "data": out, "alive": alive})

    def do_POST(self):
        if not self._authed():
            return self._send(403, {"error": "forbidden"})
        u = urlparse(self.path)
        body = self._body()
        sid = body.get("sid", "")
        if not sid:
            return self._send(400, {"error": "sid required"})
        if u.path == "/hello":
            try:
                client_pub = base64.b64decode(body.get("client_pub", "") or "")
                server_pub, sig = handshake(sid, client_pub)
            except Exception:
                return self._send(400, {"error": "bad handshake"})
            return self._send(200, {
                "server_pub": base64.b64encode(server_pub).decode(),
                "sig": base64.b64encode(sig).decode(),
            })
        if u.path == "/input":
            keys = get_keys(sid)
            if keys is None:
                return self._send(200, {"rekey": True})
            raw = base64.b64decode(body.get("data", "") or "")
            if raw:
                try:
                    data = open_sealed(keys["c2s"], raw, AAD_C2S)
                except Exception:
                    return self._send(200, {"rekey": True})  # stale/forged -> rehandshake
                get_or_create(sid).write(data)
            return self._send(200, {"ok": True})
        if u.path == "/resize":
            get_or_create(sid, body.get("cols", 80), body.get("rows", 24)).set_size(
                body.get("cols", 80), body.get("rows", 24))
            return self._send(200, {"ok": True})
        if u.path == "/close":
            drop(sid)
            drop_crypto(sid)
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})


def main():
    load_or_create_sign_key(SIGN_KEY_PATH)
    threading.Thread(target=reaper, daemon=True).start()
    srv = ThreadingHTTPServer((ADDR, PORT), Handler)
    srv.daemon_threads = True
    sys.stderr.write("cli_broker listening on %s:%d\n" % (ADDR, PORT))
    sys.stderr.write("cli_broker pin (set broker_sign_pub in .cli_config.php): %s\n"
                     % SIGN_PUB_B64)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
