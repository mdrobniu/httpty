#!/usr/bin/env python3
"""Live end-to-end test: spawns the real cli_broker HTTP server and drives the
full browser flow (handshake -> sealed input -> long-poll read -> decrypt) plus
the rekey signal, over actual HTTP. Validates the server wiring + PTY, not just
the crypto primitives.

    python3 tests/cli/test_e2e_live.py
"""
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
BROKER = os.path.normpath(os.path.join(HERE, "..", "..", "cli", "cli_broker.py"))
CURVE = ec.SECP256R1()
HS_CONTEXT = b"httpty-hs v1"
KDF_INFO = b"httpty-e2e v1"
PORT = 18766
TOKEN = "live-test-token"
fails = []
total = []


def check(name, cond):
    total.append(name)
    print(("ok   " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)


def pub_raw(pub):
    return pub.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.UncompressedPoint)


def call(method, path, body=None):
    url = "http://127.0.0.1:%d%s" % (PORT, path)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"X-CLI-Token": TOKEN,
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


# Pre-generate the broker's long-term key so we know the pin up front.
tmp = tempfile.mkdtemp()
signkey_path = os.path.join(tmp, "sign.key")
sign_priv = ec.generate_private_key(CURVE)
with open(signkey_path, "wb") as f:
    f.write(sign_priv.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
PIN = sign_priv.public_key()

env = dict(os.environ)
env.update({"CLI_BROKER_TOKEN": TOKEN, "CLI_BROKER_ADDR": "127.0.0.1",
            "CLI_BROKER_PORT": str(PORT), "CLI_BROKER_SIGN_KEY": signkey_path,
            "CLI_BROKER_SHELL": "/bin/bash", "CLI_BROKER_LOGIN": ""})
proc = subprocess.Popen([sys.executable, BROKER], env=env,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    # wait for listen
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.1)

    # 1. fresh sid with no handshake -> server asks us to rekey
    check("read before handshake -> rekey", call("GET", "/read?sid=newsid&s=0&wait=0").get("rekey") is True)

    # 2. handshake
    eph = ec.generate_private_key(CURVE)
    client_pub = pub_raw(eph.public_key())
    sid = "live-sid"
    hello = call("POST", "/hello", {"sid": sid, "client_pub": base64.b64encode(client_pub).decode()})
    server_pub = base64.b64decode(hello["server_pub"])
    sig = base64.b64decode(hello["sig"])
    r = int.from_bytes(sig[:32], "big"); s = int.from_bytes(sig[32:], "big")
    sig_ok = True
    try:
        PIN.verify(asym_utils.encode_dss_signature(r, s),
                   HS_CONTEXT + server_pub + client_pub, ec.ECDSA(hashes.SHA256()))
    except Exception:
        sig_ok = False
    check("live handshake signed by pinned key", sig_ok)

    shared = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(CURVE, server_pub))
    salt = hashlib.sha256(client_pub + server_pub).digest()
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=KDF_INFO).derive(shared)
    c2s, s2c = okm[:32], okm[32:]

    # 3. create the PTY, then send a sealed command
    call("POST", "/resize", {"sid": sid, "cols": 100, "rows": 30})
    marker = "E2E_MARKER_%d" % os.getpid()
    cmd = ("echo %s\n" % marker).encode()
    nonce = os.urandom(12)
    sealed = base64.b64encode(nonce + AESGCM(c2s).encrypt(nonce, cmd, b"c2s")).decode()
    call("POST", "/input", {"sid": sid, "data": sealed})

    # 4. long-poll read, decrypt, look for the echoed marker
    seen = ""
    offset = 0
    deadline = time.time() + 10
    while time.time() < deadline and marker not in seen:
        j = call("GET", "/read?sid=%s&s=%d&wait=2" % (sid, offset))
        if j.get("data"):
            blob = base64.b64decode(j["data"])
            seen += AESGCM(s2c).decrypt(blob[:12], blob[12:], b"s2c").decode("utf-8", "replace")
        if isinstance(j.get("s"), int):
            offset = j["s"]
    check("sealed command round-trips through PTY, output decrypts", marker in seen)

    # 5. a forged keystroke (wrong key) -> server rejects -> rekey
    bad_nonce = os.urandom(12)
    forged = base64.b64encode(bad_nonce + AESGCM(os.urandom(32)).encrypt(bad_nonce, b"x", b"c2s")).decode()
    check("forged keystroke -> rekey", call("POST", "/input", {"sid": sid, "data": forged}).get("rekey") is True)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()

print()
if fails:
    print("FAILED: %d/%d" % (len(fails), len(total)))
    sys.exit(1)
print("ALL PASS (%d/%d)" % (len(total), len(total)))
