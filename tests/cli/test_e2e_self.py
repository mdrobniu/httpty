#!/usr/bin/env python3
"""Self-test of the real broker E2E crypto in cli_broker.py.

Simulates the browser side in Python (independent ECDH + HKDF) and drives the
ACTUAL cli_broker.handshake / seal / open_sealed functions, asserting both
directions round-trip, the handshake signature verifies against the broker's
pinned key, tampering is rejected, and forward-secrecy drop works.

    python3 tests/cli/test_e2e_self.py
"""
import base64
import hashlib
import importlib.util
import os
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
BROKER = os.path.normpath(os.path.join(HERE, "..", "..", "cli", "cli_broker.py"))

# cli_broker refuses to import without a token; give it one + a throwaway keyfile.
os.environ["CLI_BROKER_TOKEN"] = "test-token"
os.environ["CLI_BROKER_SIGN_KEY"] = os.path.join(tempfile.mkdtemp(), "sign.key")

spec = importlib.util.spec_from_file_location("cli_broker", BROKER)
cb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cb)
cb.load_or_create_sign_key(os.environ["CLI_BROKER_SIGN_KEY"])

CURVE = ec.SECP256R1()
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


# --- browser side, done independently of the broker code ---
client = ec.generate_private_key(CURVE)
client_pub_raw = pub_raw(client.public_key())
sid = "selftest-sid"

server_pub_raw, sig = cb.handshake(sid, client_pub_raw)

# 1. signature over (ctx||server||client) verifies against the broker's pin
r = int.from_bytes(sig[:32], "big")
s = int.from_bytes(sig[32:], "big")
der = asym_utils.encode_dss_signature(r, s)
sig_ok = True
try:
    cb.SIGN_PRIV.public_key().verify(
        der, cb.HS_CONTEXT + server_pub_raw + client_pub_raw,
        ec.ECDSA(hashes.SHA256()))
except Exception:
    sig_ok = False
check("handshake signature verifies against pinned key", sig_ok)

# 2. independently derived keys match what the broker stored
server_pub = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, server_pub_raw)
shared = client.exchange(ec.ECDH(), server_pub)
salt = hashlib.sha256(client_pub_raw + server_pub_raw).digest()
okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
           info=cb.KDF_INFO).derive(shared)
c2s, s2c = okm[:32], okm[32:]
check("derived c2s matches broker", c2s == cb.CRYPTO[sid]["c2s"])
check("derived s2c matches broker", s2c == cb.CRYPTO[sid]["s2c"])

# 3. browser -> broker: client seals c2s, broker opens it
msg_up = b"sudo cat /etc/shadow\n"
blob_up = cb.seal(c2s, msg_up, cb.AAD_C2S)           # (same primitive both sides)
check("broker decrypts client keystrokes (c2s)",
      cb.open_sealed(cb.CRYPTO[sid]["c2s"], blob_up, cb.AAD_C2S) == msg_up)

# 4. broker -> browser: broker seals s2c, client opens it
msg_down = b"root:$6$deadbeef:19000:0:99999:7:::\r\n"
blob_down = cb.seal(cb.CRYPTO[sid]["s2c"], msg_down, cb.AAD_S2C)
check("client decrypts terminal output (s2c)",
      cb.open_sealed(s2c, blob_down, cb.AAD_S2C) == msg_down)

# 5. tampered ciphertext is rejected (GCM auth tag)
bad = bytearray(blob_down)
bad[-1] ^= 1
tamper_rejected = False
try:
    cb.open_sealed(s2c, bytes(bad), cb.AAD_S2C)
except Exception:
    tamper_rejected = True
check("tampered ciphertext rejected", tamper_rejected)

# 6. wrong-direction AAD is rejected (c2s blob can't open as s2c)
crossed_rejected = False
try:
    cb.open_sealed(cb.CRYPTO[sid]["s2c"], blob_up, cb.AAD_S2C)
except Exception:
    crossed_rejected = True
check("direction-crossed frame rejected", crossed_rejected)

# 7. forward secrecy: dropping the session erases the keys
cb.drop_crypto(sid)
check("drop_crypto erases key material", cb.get_keys(sid) is None)

print()
if fails:
    print("FAILED: %d/%d" % (len(fails), len(total)))
    sys.exit(1)
print("ALL PASS (%d/%d)" % (len(total), len(total)))
