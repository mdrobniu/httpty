<?php
/**
 * Shared auth + config helpers for /cli/.
 * Included by index.php and io.php. Enforces HTTP Basic auth at the PHP layer
 * with file-based brute-force lockout (same style as the chat rate limiter).
 */

function cli_config()
{
    static $cfg = null;
    if ($cfg !== null) {
        return $cfg;
    }
    $path = __DIR__ . '/.cli_config.php';
    if (!is_file($path)) {
        http_response_code(500);
        header('Content-Type: text/plain');
        echo 'CLI not configured.';
        exit;
    }
    $cfg = require $path;
    return $cfg;
}

function cli_client_ip()
{
    // Browser -> Cloudflare -> edge-host (edge) -> origin. Prefer the real client IP.
    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'] as $k) {
        if (!empty($_SERVER[$k])) {
            return trim(explode(',', $_SERVER[$k])[0]);
        }
    }
    return '0.0.0.0';
}

function cli_basic_credentials()
{
    // PHP-FPM populates PHP_AUTH_* only when nginx forwards the header. Fall back
    // to parsing Authorization ourselves (see nginx snippet in README).
    if (isset($_SERVER['PHP_AUTH_USER'])) {
        return [$_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] ?? ''];
    }
    $hdr = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (stripos($hdr, 'Basic ') === 0) {
        $decoded = base64_decode(substr($hdr, 6), true);
        if ($decoded !== false && strpos($decoded, ':') !== false) {
            return explode(':', $decoded, 2);
        }
    }
    return [null, null];
}

function cli_unauthorized($msg = 'Authentication required.')
{
    header('WWW-Authenticate: Basic realm="Restricted"');
    http_response_code(401);
    header('Content-Type: text/plain');
    echo $msg;
    exit;
}

/**
 * Require a valid Basic-auth user. Returns the username on success, otherwise
 * emits 401/429 and exits. Brute-force: N failures per IP within a window
 * triggers a temporary lockout.
 */
function cli_require_auth()
{
    $cfg = cli_config();
    $ip = cli_client_ip();

    $lockDir = '/tmp/httpty_cli_auth';
    if (!is_dir($lockDir)) {
        @mkdir($lockDir, 0700, true);
    }
    $lockFile = $lockDir . '/' . substr(hash('sha256', $ip), 0, 32) . '.json';
    $maxFails = 8;
    $windowSec = 900; // 8 failures / 15 minutes -> locked out
    $now = time();

    $state = ['fails' => 0, 'first' => $now];
    if (is_file($lockFile)) {
        $d = json_decode(@file_get_contents($lockFile), true);
        if (is_array($d)) {
            $state = array_merge($state, $d);
        }
    }
    // Window expired -> reset.
    if (($now - ($state['first'] ?? $now)) >= $windowSec) {
        $state = ['fails' => 0, 'first' => $now];
    }
    if (($state['fails'] ?? 0) >= $maxFails) {
        http_response_code(429);
        header('Retry-After: ' . ($windowSec - ($now - $state['first'])));
        header('Content-Type: text/plain');
        echo 'Too many failed attempts. Try again later.';
        exit;
    }

    list($user, $pass) = cli_basic_credentials();
    $ok = false;
    if ($user !== null && isset($cfg['users'][$user])) {
        $ok = password_verify((string) $pass, $cfg['users'][$user]);
    }

    if (!$ok) {
        $state['fails'] = ($state['fails'] ?? 0) + 1;
        @file_put_contents($lockFile, json_encode($state), LOCK_EX);
        cli_unauthorized();
    }

    // Success: clear the failure record.
    if (is_file($lockFile)) {
        @unlink($lockFile);
    }
    return $user;
}
