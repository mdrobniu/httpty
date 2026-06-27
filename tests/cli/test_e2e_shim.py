#!/usr/bin/env python3
"""Thin CLI over the REAL cli_broker crypto, so the Node 'browser' interop test
(test_e2e_interop.mjs) exercises the exact production functions.

Usage:
  test_e2e_shim.py <signkey> <statefile> hello     <client_pub_b64>
  test_e2e_shim.py <signkey> <statefile> open_c2s  <blob_b64>     -> plaintext
  test_e2e_shim.py <signkey> <statefile> seal_s2c  <plaintext>    -> blob_b64
"""
import base64
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BROKER = os.path.normpath(os.path.join(HERE, "..", "..", "cli", "cli_broker.py"))

signkey, statef, cmd = sys.argv[1], sys.argv[2], sys.argv[3]
os.environ["CLI_BROKER_TOKEN"] = "test-token"
os.environ["CLI_BROKER_SIGN_KEY"] = signkey

spec = importlib.util.spec_from_file_location("cli_broker", BROKER)
cb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cb)
cb.load_or_create_sign_key(signkey)

SID = "interop-sid"
b64e = lambda b: base64.b64encode(b).decode()
b64d = base64.b64decode

if cmd == "hello":
    server_pub, sig = cb.handshake(SID, b64d(sys.argv[4]))
    k = cb.CRYPTO[SID]
    with open(statef, "w") as f:
        json.dump({"c2s": b64e(k["c2s"]), "s2c": b64e(k["s2c"])}, f)
    print(json.dumps({"pin": cb.SIGN_PUB_B64,
                      "server_pub": b64e(server_pub),
                      "sig": b64e(sig)}))
elif cmd == "open_c2s":
    st = json.load(open(statef))
    sys.stdout.buffer.write(cb.open_sealed(b64d(st["c2s"]), b64d(sys.argv[4]), cb.AAD_C2S))
elif cmd == "seal_s2c":
    st = json.load(open(statef))
    print(b64e(cb.seal(b64d(st["s2c"]), sys.argv[4].encode(), cb.AAD_S2C)))
