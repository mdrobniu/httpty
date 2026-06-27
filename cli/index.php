<?php
require __DIR__ . '/cli_auth.php';
$cliUser = cli_require_auth();
$cfg = cli_config();
// Pinned long-term public key of the loopback broker. The browser trusts the
// E2E handshake only if this key signed it -- so a middlebox (even Cloudflare)
// can't swap keys. Logged by the broker at startup; copy it into .cli_config.php.
$pin = (string) ($cfg['broker_sign_pub'] ?? '');
header('X-Robots-Tag: noindex, nofollow');
?><!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<meta name="robots" content="noindex, nofollow">
<meta name="cli-pin" content="<?php echo htmlspecialchars($pin, ENT_QUOTES); ?>">
<title>httpty</title>
<link rel="stylesheet" href="vendor/xterm.min.css">
<style>
  html, body { height: 100%; margin: 0; background: #0a0e14; color: #b3b1ad; }
  body { font-family: 'JetBrains Mono', ui-monospace, monospace; display: flex; flex-direction: column; }
  #bar {
    flex: 0 0 auto; display: flex; align-items: center; gap: 12px;
    padding: 6px 12px; font-size: 12px; color: #5c6773;
    border-bottom: 1px solid #1c2230; background: #0d1117; user-select: none;
  }
  #bar .dot { width: 9px; height: 9px; border-radius: 50%; background: #f0524d; }
  #bar .dot.ok { background: #7fd962; }
  #bar .grow { flex: 1; }
  #bar a, #bar span { color: #5c6773; text-decoration: none; }
  #wrap { flex: 1 1 auto; padding: 6px 8px; min-height: 0; }
  #term { width: 100%; height: 100%; }
  .xterm .xterm-viewport::-webkit-scrollbar { width: 10px; }
  .xterm .xterm-viewport::-webkit-scrollbar-thumb { background: #1c2230; border-radius: 5px; }
</style>
</head>
<body>
  <div id="bar">
    <span class="dot" id="status"></span>
    <span id="statustxt">connecting...</span>
    <span class="grow"></span>
    <span>user: <?php echo htmlspecialchars($cliUser, ENT_QUOTES); ?></span>
    <span>&middot;</span>
    <span>Ctrl+Shift+C / Ctrl+Shift+V to copy / paste</span>
  </div>
  <div id="wrap"><div id="term"></div></div>

  <script src="vendor/xterm.min.js"></script>
  <script src="vendor/xterm-addon-fit.min.js"></script>
  <script src="app.js?v=2-e2e"></script>
</body>
</html>
