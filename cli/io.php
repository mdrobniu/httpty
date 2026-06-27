<?php
/**
 * /cli/io.php -- plain HTTP transport between the xterm.js frontend and the
 * loopback PTY broker. No websockets: read is a long-poll, input/resize are
 * short POSTs. Every response is JSON, so on the wire it looks like ordinary
 * AJAX.
 *
 * Bodies are end-to-end encrypted between the browser and the loopback broker
 * (ephemeral ECDH + AES-GCM); this layer never holds the key, so the <data>
 * blobs below are opaque ciphertext to it -- it only relays them.
 *
 *   POST ?op=hello  body {"client_pub":<b64>} -> {"server_pub":<b64>,"sig":<b64>}
 *   GET  ?op=read&s=<offset>   -> {"s":<offset>,"data":<b64 sealed>,"alive":bool}
 *   POST ?op=input  body {"data":<b64 sealed keystrokes>}
 *   POST ?op=resize body {"cols":<n>,"rows":<n>}
 */

require __DIR__ . '/cli_auth.php';
cli_require_auth();

$cfg    = cli_config();
$broker = rtrim($cfg['broker_url'], '/');
$token  = $cfg['broker_token'];
$poll   = (int) ($cfg['poll_seconds'] ?? 25);

// Per-browser session id, bound to the PHP session so one authed user can't
// drive another's PTY. Read it, then release the session lock immediately so a
// long-poll never blocks a concurrent input POST.
session_start();
if (empty($_SESSION['cli_sid'])) {
    $_SESSION['cli_sid'] = bin2hex(random_bytes(16));
}
$sid = $_SESSION['cli_sid'];
session_write_close();

header('Content-Type: application/json');
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex');

function broker_call($url, $method, $payload, $token, $timeout)
{
    $ch = curl_init($url);
    $headers = ['X-CLI-Token: ' . $token];
    if ($payload !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_TIMEOUT        => $timeout,
        CURLOPT_CONNECTTIMEOUT => 3,
    ]);
    if ($payload !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($payload));
    }
    $res  = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err  = curl_error($ch);
    curl_close($ch);
    return [$code, $res, $err];
}

$op = $_GET['op'] ?? 'read';

if ($op === 'hello') {
    // Establish the browser<->broker E2E session. We only carry the public
    // keys + signature; the shared secret never exists on this host.
    $body = json_decode(file_get_contents('php://input'), true) ?: [];
    list($code, $res, $err) = broker_call(
        $broker . '/hello',
        'POST',
        ['sid' => $sid, 'client_pub' => (string) ($body['client_pub'] ?? '')],
        $token,
        8
    );
    http_response_code($code === 200 ? 200 : 502);
    echo ($code === 200 && $res !== false) ? $res : json_encode(['error' => 'broker']);
    exit;
}

if ($op === 'read') {
    $s = (int) ($_GET['s'] ?? 0);
    set_time_limit($poll + 15);
    $url = $broker . '/read?sid=' . urlencode($sid) . '&s=' . $s . '&wait=' . $poll;
    list($code, $res, $err) = broker_call($url, 'GET', null, $token, $poll + 8);
    if ($code === 200 && $res !== false) {
        echo $res;
    } else {
        http_response_code(502);
        echo json_encode(['error' => 'broker_unreachable', 'code' => $code]);
    }
    exit;
}

if ($op === 'input') {
    $body = json_decode(file_get_contents('php://input'), true) ?: [];
    list($code, $res, $err) = broker_call(
        $broker . '/input',
        'POST',
        ['sid' => $sid, 'data' => (string) ($body['data'] ?? '')],
        $token,
        8
    );
    http_response_code($code === 200 ? 200 : 502);
    echo ($code === 200 && $res !== false) ? $res : json_encode(['error' => 'broker']);
    exit;
}

if ($op === 'resize') {
    $body = json_decode(file_get_contents('php://input'), true) ?: [];
    list($code, $res, $err) = broker_call(
        $broker . '/resize',
        'POST',
        ['sid' => $sid, 'cols' => (int) ($body['cols'] ?? 80), 'rows' => (int) ($body['rows'] ?? 24)],
        $token,
        8
    );
    http_response_code($code === 200 ? 200 : 502);
    echo ($code === 200 && $res !== false) ? $res : json_encode(['error' => 'broker']);
    exit;
}

http_response_code(400);
echo json_encode(['error' => 'bad_op']);
