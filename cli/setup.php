<?php
/**
 * Interactive secret generator for httpty.
 * Usage:  php cli/setup.php [username]
 *
 * Prompts for a password, then writes .cli_config.php and .cli_broker.env
 * (in the cli/ directory) with a freshly generated shared broker token and a
 * bcrypt password hash. Run it locally or on the server, then deploy/secure
 * the two dotfiles (chmod 640, owned by your web user, e.g. www-data/nginx).
 *
 * The broker's long-term signing key is generated automatically on first
 * start; copy the pin it logs into broker_sign_pub below (see README).
 */

$dir  = __DIR__;
$user = $argv[1] ?? 'admin';

fwrite(STDERR, "Password for '$user': ");
// Hide input if we have a tty.
$hidden = @shell_exec('stty -echo 2>/dev/null');
$pass = trim(fgets(STDIN));
@shell_exec('stty echo 2>/dev/null');
fwrite(STDERR, "\n");

if ($pass === '') {
    fwrite(STDERR, "Empty password, aborting.\n");
    exit(1);
}

$hash  = password_hash($pass, PASSWORD_DEFAULT);
$token = bin2hex(random_bytes(32)); // 64 hex chars

$configPhp = "<?php\nreturn [\n"
    . "    'users' => [\n"
    . "        " . var_export($user, true) . " => " . var_export($hash, true) . ",\n"
    . "    ],\n"
    . "    'broker_url'   => 'http://127.0.0.1:8766',\n"
    . "    'broker_token' => " . var_export($token, true) . ",\n"
    . "    // Paste the pin the broker logs on first start (see README):\n"
    . "    'broker_sign_pub' => '',\n"
    . "    'poll_seconds' => 25,\n"
    . "];\n";

$envFile = "CLI_BROKER_TOKEN=$token\n"
    . "CLI_BROKER_ADDR=127.0.0.1\n"
    . "CLI_BROKER_PORT=8766\n"
    . "CLI_BROKER_SHELL=/bin/bash\n"
    . "CLI_BROKER_IDLE=1800\n";

file_put_contents("$dir/.cli_config.php", $configPhp);
chmod("$dir/.cli_config.php", 0640);
file_put_contents("$dir/.cli_broker.env", $envFile);
chmod("$dir/.cli_broker.env", 0640);

fwrite(STDERR, "Wrote:\n  $dir/.cli_config.php\n  $dir/.cli_broker.env\n");
fwrite(STDERR, "Next: start the broker, then copy its logged pin into broker_sign_pub.\n");
fwrite(STDERR, "Remember to chown the two dotfiles to your web user on the server.\n");
