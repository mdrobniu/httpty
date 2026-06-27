# httpty

A basic-auth-protected, copy/paste **web terminal** with a real PTY (vim, top,
tab-completion, colors, ctrl-c) — and **no websockets**. Output is an HTTP
long-poll; input/resize are short POSTs. On the wire it looks like ordinary
AJAX, so it rides through a CDN/proxy (e.g. Cloudflare) without websocket
upgrades or timeouts.

Keystrokes **and** terminal output are **end-to-end encrypted between the
browser and the loopback broker** (ephemeral ECDH P-256 + AES-256-GCM). The PHP
relay, any CDN/edge, and the origin→broker hop only ever see ciphertext, and the
keys are ephemeral — so a recorded transcript can't be decrypted later (forward
secrecy). The broker's long-term key is **pinned in the page**, so a malicious
edge can't MITM the handshake. See [End-to-end encryption](#end-to-end-encryption-e2e).

```
xterm.js ──GET/POST JSON (AES-256-GCM bodies)──► io.php (basic auth, blind relay)
   │                                                  │ curl (still ciphertext)
   │  ◄── ephemeral ECDH P-256, broker key pinned ──► ▼
   └──────────────── shared key ────────────────► cli_broker.py (loopback)
                                                       pty.fork() -> bash -il
```

Why it exists: a real terminal you can reach from any browser, that survives a
CDN in front of it, and whose traffic your CDN/host can't read.

## Layout

```
cli/          the web terminal + broker (deploy this dir behind your web server)
tests/cli/    the E2E crypto test suite (Python self-test, Node<->Python interop, live broker)
```

| File | Role |
|---|---|
| `cli/index.php` | Auth gate + xterm.js terminal UI (serves the pinned key) |
| `cli/io.php` | Long-poll read / input / resize / handshake relay to the broker |
| `cli/cli_auth.php` | Basic-auth + file-based brute-force lockout |
| `cli/cli_broker.py` | Loopback PTY broker (one shell per browser session) + E2E crypto |
| `cli/cli_login.sh` | Optional second factor: getty-style Unix login wrapper |
| `cli/cli-broker.service` | systemd unit for the broker |
| `cli/setup.php` | Generates `.cli_config.php` + `.cli_broker.env` (token + password hash) |
| `cli/vendor/` | Vendored xterm.js (MIT) — kept local for strict CSP |
| `cli/.cli_config.php` | **secret** — users, broker token, broker pin (chmod 640) |
| `cli/.cli_broker.env` | **secret** — broker token/port/sign-key path (chmod 640) |
| `cli/.cli_broker_sign.key` | **secret** — broker long-term ECDSA key, auto-generated (chmod 600) |

Secrets are `.gitignore`d and are **never** committed. `setup.php` generates the
first two; the broker generates the signing key on first start.

## Requirements

- **Edge/PHP host:** nginx + PHP-FPM (8.x), `curl` + `openssl` PHP extensions.
- **Broker host:** Python 3.8+ with the [`cryptography`](https://pypi.org/project/cryptography/)
  package (`pip install cryptography`). The broker can run on the same host
  (loopback) or a separate LAN host.
- **Browser:** any modern browser over **HTTPS** (WebCrypto needs a secure context).

## Deploy

```bash
# 1. Push the directory to your server
scp -r cli you@edge-host:/tmp/cli
ssh you@edge-host 'sudo cp -r /tmp/cli /var/www/httpty/ && sudo chown -R nginx:nginx /var/www/httpty/cli'

# 2. Generate secrets (writes both dotfiles, chmod 640)
ssh -t you@edge-host 'cd /var/www/httpty/cli && sudo -u nginx php setup.php admin'

# 3. Install + start the broker
ssh you@edge-host 'sudo cp /var/www/httpty/cli/cli-broker.service /etc/systemd/system/ \
  && sudo systemctl daemon-reload && sudo systemctl enable --now cli-broker'
ssh you@edge-host 'systemctl status cli-broker --no-pager'
```

### Pin the broker key (one-time, after first broker start)

The broker logs its public pin on startup. Copy it into `.cli_config.php` so the
page can serve it:

```bash
# Read the pin the broker logged...
ssh you@edge-host 'journalctl -u cli-broker --no-pager | grep -o "pin.*: .*" | tail -1'
# ...then set  'broker_sign_pub' => '<that base64>'  in /var/www/httpty/cli/.cli_config.php
```

Until `broker_sign_pub` is set, the page serves an empty pin and the browser
**fails the handshake closed** (it shows "handshake failed" rather than sending
plaintext). The signing key persists across restarts, so this is a one-time step.

### nginx: forward the Authorization header

PHP-FPM only sees Basic credentials if nginx passes the header. Add to the PHP
`location` block (or a `location /cli/` specific one):

```nginx
fastcgi_param HTTP_AUTHORIZATION $http_authorization;
```

`cli_auth.php` also parses `HTTP_AUTHORIZATION`/`REDIRECT_HTTP_AUTHORIZATION`
itself, so this one line is all that's needed. Then `sudo nginx -t && sudo
systemctl reload nginx`. Make sure the `.cli_*` dotfiles are blocked from the web
(a standard "deny hidden files" rule).

## Double auth (Basic + real Unix login)

After the HTTP Basic gate, the PTY can run `cli_login.sh` instead of a bare shell
(set `CLI_BROKER_LOGIN=/var/www/httpty/cli/cli_login.sh` in `.cli_broker.env`).
It shows `hostname login:` and authenticates via setuid `su`, so a real machine
account password (PAM / `/etc/shadow`) is required as a second factor. The broker
stays unprivileged — `su` does the root-level auth. Failed logins loop back to
the prompt, getty-style. Unset `CLI_BROKER_LOGIN` to drop straight into
`CLI_BROKER_SHELL` instead.

## End-to-end encryption (E2E)

Everything between the browser and the loopback broker — keystrokes **and**
terminal output — is sealed with **AES-256-GCM** under a key established by an
**ephemeral ECDH (P-256)** handshake. `io.php`, any CDN/edge and the plain-HTTP
origin→broker hop only ever see ciphertext; none of them holds the key.

What each piece buys:

- **Confidentiality from the middle.** TLS already protects browser→edge, but the
  edge terminates it and would otherwise see every command in clear (base64 is
  not encryption). E2E removes the CDN/edge, the PHP relay and the LAN hop from
  the trust base — they relay opaque blobs.
- **Forward secrecy.** The ECDH keys are ephemeral (fresh per page load,
  non-extractable in the browser, dropped by the broker reaper) so a *recorded*
  transcript cannot be decrypted later, even if every long-term secret leaks.
- **MITM resistance via a pin.** The broker's ephemeral key is signed by a
  long-term ECDSA key whose public half is **pinned in the page**
  (`<meta name="cli-pin">`, from `broker_sign_pub`). The browser accepts the
  handshake only if the pin signed it, so a malicious edge can't swap keys.

Handshake (one `op=hello` round-trip, then every frame is sealed):

```
browser: gen ephemeral ECDH keypair (non-extractable)
  -> POST io.php?op=hello {client_pub}              (io.php proxies to broker /hello)
broker:  gen ephemeral ECDH keypair; ECDH -> HKDF-SHA256 -> {c2s,s2c} AES keys
  -> sign(server_pub || client_pub) with the pinned long-term key
  <- {server_pub, sig}
browser: verify sig against the page pin; ECDH -> same {c2s,s2c}
frames:  input  = b64( nonce(12) || AES-GCM_c2s(keystrokes) )
         output = b64( nonce(12) || AES-GCM_s2c(pty output)  )
```

If the broker restarts (or reaps an idle session) it has no key for that session
and replies `{"rekey": true}`; the browser transparently re-runs the handshake.
A frame that fails to decrypt (stale/forged) triggers the same.

**Crypto:** WebCrypto in the browser ↔ the `cryptography` package in the broker.
Public keys are raw uncompressed P-256 points; the handshake signature is
converted DER→raw `r||s` for WebCrypto; AES-GCM frames are `nonce(12)||ct||tag`
with a per-direction AAD tag.

**Not covered.** Resize (cols/rows) rides in clear — it's terminal geometry, not
transcript content. E2E hides *content*, not *traffic shape*: request timing and
ciphertext sizes still leak that a session is active. The edge also still sees
your HTTP Basic header (that authenticates you; it is **not** used as key
material — a page-injected/header secret can't hide from the edge that serves the
page, and forward secrecy needs ephemeral keys regardless).

## Tests

```bash
bash tests/cli/run.sh
```

17 checks: PHP lint + a Python self-test of the real broker crypto, a
**Node(browser)↔Python(broker)** interop test proving the wire formats match
across the two runtimes used in production, and a **live** test that boots the
real broker and round-trips a sealed command through a PTY. Requires `python3`
(with `cryptography`), `node` (>=18, for WebCrypto), and `php`.

## Security notes

- **Run the broker as a low-privilege user.** Pointing `CLI_BROKER_SHELL`/login
  at a sudo-capable account exposes a privileged shell behind only the web auth.
- Broker binds **loopback (or a token-gated LAN address)** and requires a 64-hex
  shared token; it is not meant to be internet-reachable directly.
- Basic-auth brute force: 8 failures / 15 min per IP → `429` lockout
  (`/tmp/httpty_cli_auth/`).
- Each browser session gets its own shell; idle sessions are reaped after
  `CLI_BROKER_IDLE` seconds (default 1800).
- Serve only over **HTTPS** (WebCrypto + secure cookies). Consider an nginx
  `allow <your-ip>; deny all;` on the terminal location for extra belt-and-suspenders.

## Use

Visit `https://your-domain/cli/`, authenticate, and you get a live shell.
Copy: select + **Ctrl+Shift+C**. Paste: **Ctrl+Shift+V** (or middle-click).
Resize the window and the PTY follows.

## License

MIT — see [LICENSE](LICENSE). Bundles [xterm.js](https://github.com/xtermjs/xterm.js) (MIT) under `cli/vendor/`.
