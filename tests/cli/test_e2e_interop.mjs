// Cross-runtime interop: the browser side (the EXACT WebCrypto path app.js
// uses, here under Node 20's identical WebCrypto) against the REAL broker
// crypto in cli_broker.py (via test_e2e_shim.py). Proves the wire formats --
// raw P-256 points, DER->r||s signatures, nonce||ct||tag frames, HKDF salt --
// line up across the two languages that run in production.
//
//   node tests/cli/test_e2e_interop.mjs
import { webcrypto as wc } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const subtle = wc.subtle;
const HERE = dirname(fileURLToPath(import.meta.url));
const SHIM = join(HERE, 'test_e2e_shim.py');
const tmp = mkdtempSync(join(tmpdir(), 'cli-e2e-'));
const SIGNKEY = join(tmp, 'sign.key');
const STATE = join(tmp, 'state.json');
const py = (...a) => execFileSync('python3', [SHIM, SIGNKEY, STATE, ...a]);

const HS_CONTEXT = new TextEncoder().encode('httpty-hs v1');
const KDF_INFO = new TextEncoder().encode('httpty-e2e v1');
const AAD_C2S = new TextEncoder().encode('c2s');
const AAD_S2C = new TextEncoder().encode('s2c');
const b64e = (b) => Buffer.from(b).toString('base64');
const b64d = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const cat = (...as) => { let n = 0; for (const a of as) n += a.length; const o = new Uint8Array(n); let p = 0; for (const a of as) { o.set(a, p); p += a.length; } return o; };

let fails = 0;
const check = (name, cond) => { console.log((cond ? 'ok   ' : 'FAIL ') + name); if (!cond) fails++; };

async function main() {
  // --- handshake (browser side, identical to app.js) ---
  const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const clientPub = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const hello = JSON.parse(py('hello', b64e(clientPub)).toString());
  const pinRaw = b64d(hello.pin), serverPub = b64d(hello.server_pub), sig = b64d(hello.sig);

  const pinKey = await subtle.importKey('raw', pinRaw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const sigOk = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pinKey, sig, cat(HS_CONTEXT, serverPub, clientPub));
  check('broker handshake signature verifies against pin', sigOk);

  const serverKey = await subtle.importKey('raw', serverPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: serverKey }, eph.privateKey, 256));
  const salt = new Uint8Array(await subtle.digest('SHA-256', cat(clientPub, serverPub)));
  const hk = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
  const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: KDF_INFO }, hk, 512));
  const c2s = await subtle.importKey('raw', okm.slice(0, 32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const s2c = await subtle.importKey('raw', okm.slice(32, 64), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

  const seal = async (key, pt, aad) => {
    const nonce = wc.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, key, pt));
    return b64e(cat(nonce, ct));
  };
  const open = async (key, blobB64, aad) => {
    const b = b64d(blobB64);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12), additionalData: aad, tagLength: 128 }, key, b.slice(12)));
  };

  // --- browser -> broker keystrokes ---
  const up = 'ssh user@broker-host\n';
  check('broker decrypts browser keystrokes (c2s)', py('open_c2s', await seal(c2s, new TextEncoder().encode(up), AAD_C2S)).toString() === up);

  // --- broker -> browser output ---
  const down = "Last login: from 203.0.113.10\r\n[user@host ~]#";
  check('browser decrypts terminal output (s2c)', new TextDecoder().decode(await open(s2c, py('seal_s2c', down).toString().trim(), AAD_S2C)) === down);

  // --- tamper + bad-pin rejection ---
  let tamper = false;
  try { const b = b64d(py('seal_s2c', down).toString().trim()); b[b.length - 1] ^= 1; await open(s2c, b64e(b), AAD_S2C); } catch { tamper = true; }
  check('tampered output rejected', tamper);

  const wrongPin = await subtle.importKey('raw', new Uint8Array(await subtle.exportKey('raw', (await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])).publicKey)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  check('forged pin fails signature check', !(await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, wrongPin, sig, cat(HS_CONTEXT, serverPub, clientPub))));

  console.log();
  if (fails) { console.log(`FAILED: ${fails}`); process.exit(1); }
  console.log('ALL PASS (5/5)');
}
main().catch((e) => { console.error('FAIL:', e.stack || e.message); process.exit(1); });
