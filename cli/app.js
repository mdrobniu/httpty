(function () {
  var term = new Terminal({
    cursorBlink: true,
    fontFamily: "'JetBrains Mono', ui-monospace, monospace",
    fontSize: 14,
    scrollback: 5000,
    allowProposedApi: true,
    theme: {
      background: '#0a0e14', foreground: '#b3b1ad', cursor: '#e6b450',
      selectionBackground: '#273747',
      black: '#01060e', red: '#ea6c73', green: '#91b362', yellow: '#f9af4f',
      blue: '#53bdfa', magenta: '#fae994', cyan: '#90e1c6', white: '#c7c7c7',
      brightBlack: '#686868', brightRed: '#f07178', brightGreen: '#c2d94c',
      brightYellow: '#ffb454', brightBlue: '#59c2ff', brightMagenta: '#ffee99',
      brightCyan: '#95e6cb', brightWhite: '#ffffff'
    }
  });
  var fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(document.getElementById('term'));
  fit.fit();
  term.focus();

  var statusDot = document.getElementById('status');
  var statusTxt = document.getElementById('statustxt');
  function setStatus(ok, txt) {
    statusDot.className = 'dot' + (ok ? ' ok' : '');
    statusTxt.textContent = txt;
  }

  // ---- byte/base64 helpers ----
  var enc = new TextEncoder();
  function b64FromBytes(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function fromB64(b64) {
    var bin = atob(b64), bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  function concat() {
    var n = 0, i;
    for (i = 0; i < arguments.length; i++) n += arguments[i].length;
    var out = new Uint8Array(n), o = 0;
    for (i = 0; i < arguments.length; i++) { out.set(arguments[i], o); o += arguments[i].length; }
    return out;
  }
  var sleep = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };

  // ===========================================================================
  // End-to-end encryption: ephemeral ECDH (P-256) -> HKDF -> AES-256-GCM, with
  // the broker's ephemeral key signed by the long-term key PINNED in the page.
  // io.php / Cloudflare only ever see ciphertext. Keys live for this page load
  // and are not exportable, so a recorded transcript can't be decrypted later.
  // ===========================================================================
  var HS_CONTEXT = enc.encode('httpty-hs v1');
  var KDF_INFO = enc.encode('httpty-e2e v1');
  var AAD_C2S = enc.encode('c2s');   // browser -> broker
  var AAD_S2C = enc.encode('s2c');   // broker -> browser
  var subtle = (window.crypto && window.crypto.subtle) || null;

  var pinKey = null;   // CryptoKey: pinned long-term ECDSA public key (verify)
  var keys = null;     // { c2s: CryptoKey, s2c: CryptoKey } for this session
  var hsInflight = null;

  async function importPin() {
    var meta = document.querySelector('meta[name="cli-pin"]');
    var b64 = meta && meta.getAttribute('content');
    if (!b64) throw new Error('no pin');
    pinKey = await subtle.importKey('raw', fromB64(b64),
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  }

  async function doHandshake() {
    var eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    var clientPub = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));

    var r = await fetch('io.php?op=hello', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_pub: b64FromBytes(clientPub) }),
      cache: 'no-store'
    });
    var j = await r.json();
    if (!j || !j.server_pub || !j.sig) throw new Error('handshake rejected');
    var serverPub = fromB64(j.server_pub), sig = fromB64(j.sig);

    // The broker's key is trusted ONLY if the pinned long-term key signed it.
    var ok = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pinKey, sig,
      concat(HS_CONTEXT, serverPub, clientPub));
    if (!ok) throw new Error('bad handshake signature');

    var serverKey = await subtle.importKey('raw', serverPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    var shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: serverKey }, eph.privateKey, 256));
    var salt = new Uint8Array(await subtle.digest('SHA-256', concat(clientPub, serverPub)));
    var hk = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
    var okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: salt, info: KDF_INFO }, hk, 512));
    keys = {
      c2s: await subtle.importKey('raw', okm.slice(0, 32), { name: 'AES-GCM' }, false, ['encrypt']),
      s2c: await subtle.importKey('raw', okm.slice(32, 64), { name: 'AES-GCM' }, false, ['decrypt'])
    };
  }

  // Establish keys if needed; dedupe concurrent callers onto one handshake.
  function ensureKeys() {
    if (keys) return Promise.resolve();
    if (!hsInflight) {
      hsInflight = doHandshake().then(
        function () { hsInflight = null; },
        function (e) { hsInflight = null; keys = null; throw e; }
      );
    }
    return hsInflight;
  }
  function rekey() { keys = null; return ensureKeys(); }

  // Keys are passed in explicitly (snapshotted at the call site) so a
  // concurrent rekey() can't null `keys` mid-operation.
  async function seal(c2s, plaintext) {      // -> b64(nonce || ct||tag)
    var nonce = window.crypto.getRandomValues(new Uint8Array(12));
    var ct = new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: AAD_C2S, tagLength: 128 }, c2s, plaintext));
    return b64FromBytes(concat(nonce, ct));
  }
  async function open(s2c, b64) {            // b64(nonce || ct||tag) -> bytes
    var blob = fromB64(b64);
    var pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: blob.slice(0, 12), additionalData: AAD_S2C, tagLength: 128 },
      s2c, blob.slice(12));
    return new Uint8Array(pt);
  }

  // ---- input: keystrokes -> broker (serialized to preserve order) ----
  var sendChain = Promise.resolve();
  async function sendInput(bytes, retry) {
    await ensureKeys();
    var k = keys;
    if (!k) { if (retry) return; await rekey(); return sendInput(bytes, true); }
    var blob = await seal(k.c2s, bytes);
    var r = await fetch('io.php?op=input', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ data: blob }),
      keepalive: true
    });
    try {
      var j = await r.json();
      if (j && j.rekey && !retry) { await rekey(); return sendInput(bytes, true); }
    } catch (e) { /* no/!json body -- nothing to act on */ }
  }
  term.onData(function (d) {
    var bytes = enc.encode(d);
    sendChain = sendChain.then(function () { return sendInput(bytes, false); }).catch(function () {});
  });

  // ---- resize: tell the PTY (cols/rows are not secret) ----
  function doResize() {
    try { fit.fit(); } catch (e) {}
    fetch('io.php?op=resize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cols: term.cols, rows: term.rows })
    }).catch(function () {});
  }
  var rzTimer;
  window.addEventListener('resize', function () {
    clearTimeout(rzTimer); rzTimer = setTimeout(doResize, 150);
  });

  // ---- copy / paste ----
  term.attachCustomKeyEventHandler(function (e) {
    if (e.type !== 'keydown') return true;
    if (e.ctrlKey && e.shiftKey && e.code === 'KeyC') {
      var sel = term.getSelection();
      if (sel) { navigator.clipboard.writeText(sel).catch(function () {}); return false; }
    }
    if (e.ctrlKey && e.shiftKey && e.code === 'KeyV') {
      navigator.clipboard.readText().then(function (t) { term.paste(t); }).catch(function () {});
      return false;
    }
    return true;
  });

  // ---- output: long-poll loop ----
  var offset = 0;
  async function pump() {
    while (true) {
      try {
        await ensureKeys();
        var r = await fetch('io.php?op=read&s=' + offset, { cache: 'no-store' });
        if (r.status !== 200) { setStatus(false, 'reconnecting...'); await sleep(1500); continue; }
        var j = await r.json();
        if (j.rekey) { await rekey(); offset = 0; continue; }   // broker lost our keys
        setStatus(true, 'connected');
        if (j.data) { var k = keys; if (k) term.write(await open(k.s2c, j.data)); }
        if (typeof j.s === 'number') offset = j.s;
        if (j.alive === false) {
          term.write('\r\n\x1b[2m[session ended -- starting a new shell]\x1b[0m\r\n');
          offset = 0;
          await sleep(800);
          doResize();
        }
      } catch (e) {
        setStatus(false, 'reconnecting...');
        await sleep(1500);
      }
    }
  }

  (async function init() {
    if (!subtle) {
      setStatus(false, 'no WebCrypto');
      term.write('\r\n\x1b[31m[secure context required -- WebCrypto unavailable]\x1b[0m\r\n');
      return;
    }
    try {
      await importPin();
      await ensureKeys();          // fail closed: handshake before any I/O
    } catch (e) {
      setStatus(false, 'handshake failed');
      term.write('\r\n\x1b[31m[E2E handshake failed -- refusing to send plaintext]\x1b[0m\r\n');
      return;
    }
    doResize();   // creates the PTY at the right size
    pump();
  })();
})();
