<?php
declare(strict_types=1);

// Release smoke test. Run as a non-root user in an isolated --network none container.
final class GatewaySmokeFailure extends RuntimeException
{
}

function checkGateway(bool $condition, string $check): void
{
    if (!$condition) {
        throw new GatewaySmokeFailure($check);
    }
}

function gatewayEnvironment(): int
{
    checkGateway(PHP_OS_FAMILY === 'Linux' && PHP_VERSION_ID >= 80300 && PHP_INT_SIZE === 8
        && extension_loaded('curl') && extension_loaded('openssl') && function_exists('proc_open'),
        'Expected 64-bit Linux PHP 8.3+ CLI with curl, OpenSSL and proc_open');
    $status = (string) @file_get_contents('/proc/self/status');
    checkGateway(preg_match('/^Uid:[ \t]+([1-9][0-9]*)(?:[ \t]+\1){3}$/m', $status, $uid) === 1,
        'The test requires a non-root Linux user');
    $devices = (string) @file_get_contents('/proc/self/net/dev');
    preg_match_all('/^[ \t]*([^\s:]+):/m', $devices, $interfaces);
    checkGateway($interfaces[1] === ['lo'] && realpath('/tmp') === '/tmp',
        'The test requires a loopback-only network namespace and local /tmp');
    return (int) $uid[1];
}

function checkGatewayPath(string $path, int $uid, int $mode, bool $directory): void
{
    clearstatcache(true, $path);
    $info = @lstat($path);
    checkGateway($info !== false && realpath($path) === $path && $info['uid'] === $uid
        && ($info['mode'] & 0177777) === (($directory ? 0040000 : 0100000) | $mode)
        && ($directory || ($info['nlink'] === 1 && $info['size'] > 0)),
        'Prepared release ownership, mode or file type is invalid');
}

function checkGatewayInputs(string $release, string $sha256, string $bridge, int $uid): void
{
    checkGateway(str_starts_with($release, '/tmp/') && realpath($release) === $release
        && preg_match('/\A[0-9a-f]{64}\z/', $sha256) === 1
        && str_starts_with($bridge, '/kit/') && basename($bridge) === 'frontera_bridge.php'
        && realpath($bridge) === $bridge && is_file($bridge) && is_readable($bridge),
        'Expected a canonical /tmp release, lowercase executable SHA256 and bridge source under /kit');
    for ($parent = dirname($release); $parent !== '/tmp'; $parent = dirname($parent)) {
        $info = @lstat($parent);
        checkGateway($info !== false && ($info['mode'] & 0170022) === 0040000
            && in_array($info['uid'], [0, $uid], true), 'Release parents must prevent writes by other users');
    }
    foreach ([$release, $release . '/web', $release . '/web/dist'] as $directory) {
        checkGatewayPath($directory, $uid, 0700, true);
    }
    checkGateway(@scandir($release) === ['.', '..', 'frontera', 'web']
        && @scandir($release . '/web') === ['.', '..', 'dist']
        && @scandir($release . '/web/dist') === ['.', '..', 'managed-relay.js', 'managed.css', 'managed.js'],
        'The prepared directory must have exactly the four release files');
    foreach (['managed.js', 'managed-relay.js', 'managed.css'] as $name) {
        checkGatewayPath($release . '/web/dist/' . $name, $uid, 0600, false);
    }
    $binary = $release . '/frontera';
    checkGatewayPath($binary, $uid, 0700, false);
    checkGateway(is_executable($binary) && @file_get_contents($binary, false, null, 0, 4) === "\x7fELF",
        'The prepared gateway must be an executable Linux binary');
    $actual = @hash_file('sha256', $binary);
    checkGateway(is_string($actual) && hash_equals($sha256, $actual), 'Gateway executable does not match its independent SHA256');
}

function gatewayRequest(string $origin, string $path, array $headers = [], ?string $body = null, bool $head = false): array
{
    $curl = curl_init($origin . $path);
    $response = '';
    $options = [
        CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*', CURLOPT_PROTOCOLS => CURLPROTO_HTTP,
        CURLOPT_FOLLOWLOCATION => false, CURLOPT_CONNECTTIMEOUT_MS => 250, CURLOPT_TIMEOUT_MS => 800,
        CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1, CURLOPT_HTTPHEADER => $headers,
        CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$response): int {
            if (strlen($response) + strlen($chunk) > 1048576) {
                return 0;
            }
            $response .= $chunk;
            return strlen($chunk);
        },
    ];
    if ($body !== null) {
        $options[CURLOPT_POST] = true;
        $options[CURLOPT_POSTFIELDS] = $body;
    } elseif ($head) {
        $options[CURLOPT_NOBODY] = true;
    }
    try {
        if ($curl === false || !curl_setopt_array($curl, $options) || curl_exec($curl) !== true) {
            return [0, ''];
        }
        return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $response];
    } finally {
        if ($curl !== false) {
            curl_close($curl);
        }
    }
}

function reserveGatewayPorts(array &$reservations): array
{
    $listeners = [];
    foreach (['admin', 'staff', 'employee'] as $role) {
        $socket = @stream_socket_server('tcp://127.0.0.1:0');
        checkGateway(is_resource($socket), 'Could not reserve three loopback ports');
        $reservations[] = $socket;
        $address = stream_socket_get_name($socket, false);
        checkGateway(is_string($address) && preg_match('/\A127\.0\.0\.1:[1-9][0-9]{0,4}\z/', $address) === 1,
            'Could not read the reserved loopback port');
        $listeners[$role] = $address;
    }
    return $listeners;
}

function closeGatewayReservations(array &$reservations): void
{
    foreach ($reservations as $socket) {
        fclose($socket);
    }
    $reservations = [];
}

/** The released reservations give way to the gateway's exact kernel listeners, never a colliding process. */
function gatewayOwnsListeners(int $pid, array $listeners): bool
{
    $fd = "/proc/$pid/fd";
    $inodes = [];
    foreach (@scandir($fd) ?: [] as $number) {
        if (preg_match('/\A[0-9]+\z/', $number) === 1 && preg_match('/\Asocket:\[([0-9]+)\]\z/', (string) @readlink("$fd/$number"), $match) === 1) {
            $inodes[$match[1]] = true;
        }
    }
    $expected = [];
    foreach ($listeners as $address) {
        $expected[sprintf('0100007F:%04X', (int) substr($address, strlen('127.0.0.1:')))] = true;
    }
    foreach (@file('/proc/self/net/tcp', FILE_IGNORE_NEW_LINES) ?: [] as $row) {
        $fields = preg_split('/\s+/', trim($row));
        if (($fields[3] ?? null) === '0A' && isset($inodes[$fields[9] ?? ''])) {
            unset($expected[$fields[1]]);
        }
    }
    return $expected === [];
}

function awaitGateway($process, array $listeners): void
{
    $deadline = hrtime(true) + 6_000_000_000;
    do {
        $child = proc_get_status($process);
        checkGateway($child['running'], 'The packaged gateway exited during startup');
        if (gatewayOwnsListeners($child['pid'], $listeners)) {
            [$status, $body] = gatewayRequest('http://' . $listeners['staff'], '/ready');
            if ($status === 200 && json_decode($body, true) === ['ready' => true]) {
                return;
            }
        }
        usleep(40_000);
    } while (hrtime(true) < $deadline);
    throw new GatewaySmokeFailure('The packaged gateway did not make all three owned listeners ready');
}

function stopGateway($process): bool
{
    if (!is_resource($process)) {
        return true;
    }
    if (!proc_get_status($process)['running']) {
        proc_close($process);
        return false;
    }
    foreach ([15 => 3_000_000_000, 9 => 1_000_000_000] as $signal => $budget) {
        @proc_terminate($process, $signal);
        $deadline = hrtime(true) + $budget;
        do {
            $child = proc_get_status($process);
            if (!$child['running']) {
                $exit = proc_close($process);
                return $signal === 15 && ($child['exitcode'] === 0 || $exit === 0);
            }
            usleep(25_000);
        } while (hrtime(true) < $deadline);
    }
    return false;
}

function linkedGatewayOrigins(array $listeners): array
{
    // The driver learns the already-owned backend ports and returns only the
    // three listening link ports. Credentials never enter this exchange.
    $backend = array_map(static fn(string $address): int => (int) substr($address, strlen('127.0.0.1:')), $listeners);
    $ready = json_encode($backend, JSON_THROW_ON_ERROR) . "\n";
    checkGateway(fwrite(STDOUT, $ready) === strlen($ready) && fflush(STDOUT)
        && stream_set_blocking(STDIN, false), 'Could not open the local link readiness exchange');
    $deadline = hrtime(true) + 30_000_000_000;
    $line = '';
    while (!str_contains($line, "\n")) {
        $remaining = $deadline - hrtime(true);
        checkGateway($remaining > 0 && strlen($line) < 256, 'Link readiness response timed out or exceeded its bound');
        $read = [STDIN];
        $write = $except = null;
        $selected = @stream_select($read, $write, $except, intdiv($remaining, 1_000_000_000),
            intdiv($remaining % 1_000_000_000, 1_000));
        checkGateway($selected === 1, 'Link readiness response timed out');
        $chunk = fread(STDIN, 256 - strlen($line));
        checkGateway(is_string($chunk) && $chunk !== '', 'Link driver exited before readiness');
        $line .= $chunk;
    }
    $ports = json_decode($line, true, 2);
    checkGateway(is_array($ports) && array_keys($ports) === ['admin', 'staff', 'employee']
        && json_encode($ports, JSON_THROW_ON_ERROR) . "\n" === $line, 'Invalid link readiness map');
    foreach ($ports as $port) {
        checkGateway(is_int($port) && $port >= 1024 && $port <= 65535, 'Invalid local link port');
    }
    checkGateway(count(array_unique($ports, SORT_NUMERIC)) === 3 && array_intersect($ports, $backend) === [],
        'Link ports must be distinct from each other and the gateway');
    return array_map(static fn(int $port): string => 'http://127.0.0.1:' . $port, $ports);
}

function testGatewayLinkedSocket(string $link, string $origin, string $host): void
{
    $socket = @stream_socket_client('tcp://' . substr($link, strlen('http://')), $errno, $error, 0.8);
    checkGateway(is_resource($socket), 'Could not open the linked WebSocket');
    try {
        checkGateway(stream_set_timeout($socket, 2), 'Could not bound the linked WebSocket');
        $key = base64_encode(random_bytes(16));
        $request = "GET /ws HTTP/1.1\r\nHost: $host\r\nOrigin: $origin\r\nConnection: Upgrade\r\n"
            . "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: $key\r\n\r\n";
        checkGateway(fwrite($socket, $request) === strlen($request)
            && fgets($socket, 1024) === "HTTP/1.1 101 Switching Protocols\r\n", 'Linked WebSocket did not switch protocols');
        $deadline = hrtime(true) + 2_000_000_000;
        $accept = [];
        $length = 0;
        while (true) {
            $line = fgets($socket, 2048);
            checkGateway(is_string($line) && str_ends_with($line, "\r\n") && hrtime(true) < $deadline,
                'Incomplete linked WebSocket headers');
            $length += strlen($line);
            checkGateway($length <= 8192, 'Linked WebSocket headers exceeded their bound');
            if ($line === "\r\n") {
                break;
            }
            if (stripos($line, 'Sec-WebSocket-Accept:') === 0) {
                $accept[] = trim(substr($line, strlen('Sec-WebSocket-Accept:')));
            }
        }
        checkGateway($accept === [base64_encode(sha1($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', true))],
            'Linked WebSocket accept value differs');
        // Masked normal Close. This verifies attachment transport without joining a session.
        $mask = random_bytes(4);
        $close = "\x88\x82" . $mask . (pack('n', 1000) ^ substr($mask, 0, 2));
        checkGateway(fwrite($socket, $close) === strlen($close), 'Could not close the linked WebSocket');
    } finally {
        fclose($socket);
    }
}

function testGatewayRoutes(array $origins, string $dist, ?array $links = null): void
{
    foreach (['staff' => 'bindManagedRelayViewer', 'employee' => 'bindManagedEmployeeViewer'] as $role => $binding) {
        $origin = $origins[$role];
        $target = $links === null ? $origin : $links[$role];
        $host = substr($origin, strlen('http://'));
        $hostHeaders = $links === null ? [] : ['Host: ' . $host];
        $headers = [...$hostHeaders, 'Origin: ' . $origin];
        $args = json_encode([$origin, '127.0.0.1'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $bootstrap = "import { $binding } from '/frontera/managed-relay.js';\n"
            . "export const startManagedViewer = $binding(...$args);\n";
        checkGateway(gatewayRequest($target, '/frontera/managed.js', $headers) === [200, $bootstrap],
            "Packaged $role bootstrap did not bind its exact relay origin");
        foreach (['managed-relay.js', 'managed.css'] as $asset) {
            $expected = @file_get_contents($dist . '/' . $asset, false, null, 0, 1048577);
            checkGateway(is_string($expected) && gatewayRequest($target, '/frontera/' . $asset, $headers) === [200, $expected],
                "Packaged $role runtime asset differs from the prepared bytes");
        }
        checkGateway(gatewayRequest($target, '/v1/milepost', [...$hostHeaders, 'Content-Type: application/json'], '{}')[0] === 404,
            "The $role listener must not expose the private broker");
        $other = $role === 'staff' ? $origins['employee'] : $origins['staff'];
        checkGateway(gatewayRequest($target, '/ws', [...$hostHeaders, 'Origin: ' . $other, 'Connection: Upgrade',
            'Upgrade: websocket', 'Sec-WebSocket-Version: 13', 'Sec-WebSocket-Key: ' . base64_encode(random_bytes(16))])[0] === 403,
            "The $role signaling listener accepted the other portal's origin");
        if ($links !== null) {
            checkGateway(gatewayRequest($target, '/ready', $headers)[0] === 404
                && gatewayRequest($target, '/frontera/managed.js', $headers, '{}')[0] === 404,
                "The $role link served a non-viewer request");
            foreach (['managed.js', 'managed-relay.js', 'managed.css'] as $asset) {
                checkGateway(gatewayRequest($target, '/frontera/' . $asset, $headers, null, true) === [200, ''],
                    "The $role link did not serve asset HEAD");
            }
            testGatewayLinkedSocket($target, $origin, $host);
        }
    }
    $admin = $links === null ? $origins['admin'] : $links['admin'];
    checkGateway(($links === null ? gatewayRequest($origins['employee'], '/ready')[0] === 404
            : gatewayRequest($admin, '/v1/milepost')[0] === 404)
        && gatewayRequest($admin, '/frontera/managed.js')[0] === 404
        && gatewayRequest($admin, '/v1/milepost', ['Content-Type: application/json'], '{}')[0] === 401
        && gatewayRequest($admin, '/v1/milepost', ['Content-Type: application/json', 'Origin: ' . $origins['staff']], '{}')[0] === 403,
        'Employee readiness or private admin isolation failed');
}

function gatewaySignature(string $challenge, OpenSSLAsymmetricKey $key): string
{
    checkGateway(openssl_sign(hex2bin($challenge), $der, $key, OPENSSL_ALGO_SHA256),
        'Could not sign the synthetic device challenge');
    // OpenSSL encodes the two P-256 integers as DER. The bridge sends fixed-width r || s.
    checkGateway(strlen($der) >= 8 && strlen($der) <= 72 && $der[0] === "\x30"
        && ord($der[1]) === strlen($der) - 2, 'Unexpected synthetic signature sequence');
    $raw = '';
    $offset = 2;
    for ($part = 0; $part < 2; ++$part) {
        $width = ord($der[$offset + 1] ?? "\0");
        checkGateway(($der[$offset] ?? null) === "\x02" && $width >= 1 && $width <= 33
            && $offset + 2 + $width <= strlen($der), 'Unexpected synthetic signature integer');
        $integer = ltrim(substr($der, $offset + 2, $width), "\0");
        checkGateway($integer !== '' && strlen($integer) <= 32, 'Unexpected synthetic signature width');
        $raw .= str_pad($integer, 32, "\0", STR_PAD_LEFT);
        $offset += 2 + $width;
    }
    checkGateway($offset === strlen($der), 'Unexpected trailing signature data');
    return bin2hex($raw);
}

function testGatewayBridge(array $config, array $scope, string $openssl): void
{
    $key = @openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'private_key_bits' => 2048,
        'curve_name' => 'prime256v1', 'config' => $openssl]);
    $details = $key === false ? false : openssl_pkey_get_details($key);
    $ec = $details['ec'] ?? [];
    checkGateway($details !== false && $details['type'] === OPENSSL_KEYTYPE_EC && $details['bits'] === 256
        && ($ec['curve_oid'] ?? null) === '1.2.840.10045.3.1.7' && isset($ec['x'], $ec['y']),
        'Could not generate the synthetic P-256 enrollment key');
    $point = "\x04" . str_pad($ec['x'], 32, "\0", STR_PAD_LEFT) . str_pad($ec['y'], 32, "\0", STR_PAD_LEFT);
    checkGateway(strlen($point) === 65, 'Unexpected synthetic public key width');
    $poll = ['public_key' => bin2hex($point)];
    $device = array_diff_key($scope, ['staff_user_id' => true]) + ['generation' => 101];
    $staff = ['user_id' => $scope['staff_user_id'], 'role' => 'tech'];
    $employee = ['authority' => bin2hex(random_bytes(32)), 'expires_at' => time() + 120];
    $call = static fn(string $op, array $fields): array => mp_frontera_bridge_call($config, $op, $device + $fields);
    $unavailable = ['state' => 'unavailable'];

    $otherSecret = (str_starts_with($config['secret'], '0') ? '1' : '0') . substr($config['secret'], 1);
    checkGateway(mp_frontera_bridge_call(['secret' => $otherSecret] + $config, 'poll', $device + $poll) === $unavailable
        && mp_frontera_bridge_call($config, 'poll', ['client_id' => $scope['client_id'] + 1] + $device + $poll) === $unavailable
        && $call('status', ['user_id' => $scope['staff_user_id'] + 1] + $staff) === $unavailable
        && $call('status', $staff) === ['state' => 'waiting'], 'Private broker secret, staff and device scope');
    checkGateway($call('poll', $poll) === ['state' => 'registered']
        && $call('status', $staff) === ['state' => 'ready', 'binding' => hash('sha256', $point)],
        'Staff-visible enrolled device and pinned key binding');

    $start = $staff + ['binding' => hash('sha256', $point)];
    $pending = $call('connect', $start);
    checkGateway(($pending['state'] ?? null) === 'pending' && isset($pending['attempt']), 'Staff Connect');
    $selection = $start + ['attempt' => $pending['attempt']];
    checkGateway($call('progress', $selection) === ['state' => 'pending']
        && $call('viewer', $selection) === $unavailable, 'Staff viewer requires a signed proof');
    $challenge = $call('poll', $poll);
    checkGateway(($challenge['state'] ?? null) === 'challenge' && ($challenge['user_id'] ?? null) === $staff['user_id'],
        'Staff poll returned no matching validated transcript');
    $staffProof = $staff + $poll + ['signature' => gatewaySignature($challenge['challenge'], $key)];
    $host = $call('prove_media', $staffProof);
    checkGateway(($host['state'] ?? null) === 'authorized' && $call('progress', $selection) === ['state' => 'authorized']
        && $call('prove_media', $staffProof) === $unavailable, 'Staff authorization and proof replay');
    checkGateway($call('viewer', ['role' => 'admin'] + $selection) === $unavailable
        && $call('wfh_viewer', $employee + ['attempt' => $selection['attempt']]) === $unavailable,
        'Staff grant is bound to the nominated role and cannot be claimed by an employee operation');
    $viewer = $call('viewer', $selection);
    checkGateway(($viewer['state'] ?? null) === 'authorized' && $viewer['session'] === $host['session']
        && $viewer['viewer_key'] !== $host['host_key'] && $call('viewer', $selection) === $unavailable,
        'Staff viewer grant is single-use with a distinct key');
    checkGateway($call('stop', $selection) === ['state' => 'stop_unconfirmed']
        && $call('progress', $selection) === $unavailable && $call('stop', $selection) === $unavailable,
        'Staff Stop before attachment revokes without endpoint confirmation');

    checkGateway($call('wfh_connect', $employee) === $unavailable
        && $call('wfh_poll', $poll) === ['state' => 'registered'],
        'The same enrolled key explicitly registers for assigned access');
    $pending = $call('wfh_connect', $employee);
    checkGateway(($pending['state'] ?? null) === 'pending' && isset($pending['attempt']), 'Assigned Connect');
    $selection = $employee + ['attempt' => $pending['attempt']];
    checkGateway($call('wfh_progress', $selection) === ['state' => 'pending']
        && $call('wfh_viewer', $selection) === $unavailable, 'Assigned viewer requires a signed proof');
    $challenge = $call('wfh_poll', $poll);
    checkGateway(($challenge['state'] ?? null) === 'challenge' && ($challenge['authority'] ?? null) === $employee['authority'],
        'Assigned poll returned no matching validated transcript');
    $proof = $poll + ['authority' => $challenge['authority']];
    checkGateway($call('wfh_prove_media', $proof + ['signature' => $staffProof['signature']]) === $unavailable,
        'An assigned grant rejects a staff signature');
    $proof['signature'] = gatewaySignature($challenge['challenge'], $key);
    $assignedHost = $call('wfh_prove_media', $proof);
    checkGateway(($assignedHost['state'] ?? null) === 'authorized' && $assignedHost['session'] !== $host['session']
        && $call('wfh_progress', $selection) === ['state' => 'authorized']
        && $call('wfh_prove_media', $proof) === $unavailable, 'Assigned authorization and proof replay');
    checkGateway($call('wfh_viewer', ['authority' => bin2hex(random_bytes(32))] + $selection) === $unavailable
        && $call('viewer', $start + ['attempt' => $selection['attempt']]) === $unavailable,
        'Assigned grant is bound to its authority and cannot be claimed by staff');
    $viewer = $call('wfh_viewer', $selection);
    checkGateway(($viewer['state'] ?? null) === 'authorized' && $viewer['session'] === $assignedHost['session']
        && $viewer['viewer_key'] !== $assignedHost['host_key'] && $call('wfh_viewer', $selection) === $unavailable,
        'Assigned viewer grant is single-use with a distinct key');
    checkGateway($call('wfh_stop', $selection) === ['state' => 'stop_unconfirmed']
        && $call('wfh_progress', $selection) === $unavailable && $call('wfh_stop', $selection) === $unavailable,
        'Assigned Stop before attachment revokes without endpoint confirmation');

    $pending = $call('connect', $start);
    checkGateway(($pending['state'] ?? null) === 'pending' && isset($pending['attempt']), 'New request after Stop');
    $selection = $start + ['attempt' => $pending['attempt']];
    checkGateway($call('stop', $selection) === ['state' => 'stopped'] && $call('viewer', $selection) === $unavailable,
        'An unproved request is cancelled and receives no viewer grant');
}

function gatewaySmokeMain(array $args): void
{
    $scratch = null;
    $process = null;
    $reservations = [];
    $failure = null;
    $clean = true;
    $linked = count($args) === 5 && $args[4] === '--links';
    try {
        $uid = gatewayEnvironment();
        checkGateway(count($args) === 4 || $linked,
            'Usage: php test_gateway_milepost.php /tmp/<prepared> <sha256> /kit/<path>/frontera_bridge.php [--links]');
        [, $release, $sha256, $bridge] = $args;
        checkGatewayInputs($release, $sha256, $bridge, $uid);
        require $bridge;
        checkGateway(function_exists('mp_frontera_bridge_call'), 'Missing real Milepost bridge');
        umask(0077);
        $candidate = '/tmp/frontera-release-smoke-' . bin2hex(random_bytes(12));
        checkGateway(@mkdir($candidate, 0700), 'Could not create exclusive private test scratch');
        $scratch = $candidate;
        $secret = bin2hex(random_bytes(32));
        $secretFile = $scratch . '/bridge-secret';
        $openssl = $scratch . '/openssl.cnf';
        checkGateway(@file_put_contents($secretFile, $secret . "\n") === 65
            && @file_put_contents($openssl, "# Disposable P-256 test\n") !== false, 'Could not write the owner-only test inputs');
        checkGatewayPath($secretFile, $uid, 0600, false);

        $scope = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'staff_user_id' => 42];
        $listeners = reserveGatewayPorts($reservations);
        $origins = array_map(static fn(string $listen): string => 'http://' . $listen, $listeners);
        $dist = $release . '/web/dist';
        $command = [$release . '/frontera', '-pilot', '-pilot-relay', 'loopback-test', '-web', $dist,
            '-pilot-admin-listen', $listeners['admin'], '-pilot-signal-listen', $listeners['staff'],
            '-pilot-viewer-origin', $origins['staff'], '-pilot-employee-signal-listen', $listeners['employee'],
            '-pilot-employee-origin', $origins['employee'], '-pilot-secret-file', $secretFile,
            '-pilot-scope', json_encode($scope, JSON_THROW_ON_ERROR)];
        closeGatewayReservations($reservations);
        $process = @proc_open($command, [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']],
            $pipes, $scratch, ['HOME' => $scratch, 'TMPDIR' => $scratch, 'LANG' => 'C']);
        checkGateway(is_resource($process), 'Could not start the exact packaged gateway');
        awaitGateway($process, $listeners);
        testGatewayRoutes($origins, $dist);
        $admin = $origins['admin'];
        if ($linked) {
            $links = linkedGatewayOrigins($listeners);
            $child = proc_get_status($process);
            checkGateway($child['running'] && gatewayOwnsListeners($child['pid'], $listeners),
                'The packaged gateway stopped owning its original listeners during link setup');
            testGatewayRoutes($origins, $dist, $links);
            $admin = $links['admin'];
        }
        testGatewayBridge(['origin' => $admin, 'secret' => $secret, 'managed_preview' => true, 'wfh_sessions' => true],
            $scope, $openssl);
    } catch (GatewaySmokeFailure $error) {
        $failure = $error->getMessage();
    } catch (Throwable) {
        $failure = 'Unexpected local test error';
    } finally {
        closeGatewayReservations($reservations);
        $clean = stopGateway($process);
        if ($scratch !== null) {
            foreach (['bridge-secret', 'openssl.cnf'] as $name) {
                $path = $scratch . '/' . $name;
                if (is_file($path) || is_link($path)) {
                    $clean = @unlink($path) && $clean;
                }
            }
            $clean = @rmdir($scratch) && $clean;
        }
    }
    if ($failure !== null || !$clean) {
        if ($failure !== null) {
            fwrite(STDERR, "FAIL $failure\n");
        }
        if (!$clean) {
            fwrite(STDERR, "FAIL gateway exit or private scratch cleanup\n");
        }
        exit(1);
    }
    $label = $linked ? 'linked ' : '';
    fwrite(STDOUT, "PASS {$label}packaged gateway assets, private routes, staff and assigned proofs, one-use grants and pre-attachment Stop\n");
}

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit(1);
}
ini_set('display_errors', '0');
ini_set('log_errors', '0');
gatewaySmokeMain($argv);
