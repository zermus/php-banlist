<?php
declare(strict_types=1);

require_once __DIR__ . '/../private/functions.php';

$failures = [];

function expect_same(string $label, $expected, $actual): void {
    global $failures;
    if ($actual !== $expected) {
        $failures[] = $label . ': expected ' . var_export($expected, true)
            . ', got ' . var_export($actual, true);
    }
}

$defaults = cidr_guardrails([
    'ipv4_warning_prefix' => '24',
    'ipv4_hard_prefix' => '0',
    'ipv6_warning_prefix' => '64',
    'ipv6_hard_prefix' => '0',
    'allow_whole_family_targets' => '0',
]);

$cases = [
    '203.0.113.7'   => 'allow',
    '10.0.0.0/25'  => 'allow',
    '10.0.0.0/24'  => 'warn',
    '10.0.0.0/1'   => 'warn',
    '10.0.0.0/0'   => 'reject',
    '0.0.0.0'       => 'reject',
    '0.0.0.0/32'    => 'reject',
    '2001:db8::1'   => 'allow',
    '2001:db8::/65' => 'allow',
    '2001:db8::/64' => 'warn',
    '2001:db8::/1'  => 'warn',
    '2001:db8::/0'  => 'reject',
    '::'             => 'reject',
    '::/128'         => 'reject',
];
foreach ($cases as $input => $status) {
    expect_same("policy {$input}", $status, ip_ban_policy($input, $defaults)['status']);
}
expect_same('non-canonical IPv4 /0 rejected', 'reject', ip_ban_policy('203.0.113.7/0', $defaults)['status']);
expect_same('non-canonical IPv6 /0 rejected', 'reject', ip_ban_policy('2001:db8::1/0', $defaults)['status']);
expect_same('legacy /0 remains normalizable for removal', '203.0.113.7/0', normalize_ip_or_cidr('203.0.113.7/0'));

$whole_family_enabled = cidr_guardrails([
    'ipv4_warning_prefix' => '24',
    'ipv4_hard_prefix' => '0',
    'ipv6_warning_prefix' => '64',
    'ipv6_hard_prefix' => '0',
    'allow_whole_family_targets' => '1',
]);
foreach (['0.0.0.0', '0.0.0.0/32', '203.0.113.7/0', '::', '::/128', '2001:db8::1/0'] as $input) {
    expect_same("enabled dangerous target {$input} requires confirmation", 'warn',
        ip_ban_policy($input, $whole_family_enabled)['status']);
    expect_same("enabled dangerous target {$input} is feed-safe", true,
        ip_ban_feed_target($input, $whole_family_enabled) !== null);
    expect_same("disabled dangerous target {$input} suppressed from feed", null,
        ip_ban_feed_target($input, $defaults));
}
foreach ([null, '', 'true', 'yes', '01', 1, true] as $value) {
    $rails = cidr_guardrails(['allow_whole_family_targets' => $value]);
    expect_same('malformed whole-family setting is disabled: ' . var_export($value, true), false,
        $rails['allow_whole_family_targets']);
}
expect_same('exact whole-family setting enabled', true, $whole_family_enabled['allow_whole_family_targets']);

$malformed = cidr_guardrails([
    'ipv4_warning_prefix' => 'garbage',
    'ipv4_hard_prefix' => '-1',
    'ipv6_warning_prefix' => '999',
    'ipv6_hard_prefix' => '80',
]);
expect_same('malformed IPv4 warning defaults', 24, $malformed['ipv4_warning_prefix']);
expect_same('malformed IPv4 hard preserves /0 floor', 0, $malformed['ipv4_hard_prefix']);
expect_same('IPv6 warning clamps to family maximum', 128, $malformed['ipv6_warning_prefix']);
expect_same('valid IPv6 hard retained', 80, $malformed['ipv6_hard_prefix']);
$conflict = cidr_guardrails([
    'ipv4_warning_prefix' => '8',
    'ipv4_hard_prefix' => '16',
    'ipv6_warning_prefix' => '32',
    'ipv6_hard_prefix' => '64',
]);
expect_same('IPv4 warning cannot conflict with hard cutoff', 16, $conflict['ipv4_warning_prefix']);
expect_same('IPv6 warning cannot conflict with hard cutoff', 64, $conflict['ipv6_warning_prefix']);

$bulk = ip_ban_preflight(['203.0.113.5', '10.0.0.0/24', '0.0.0.0/0', '::', 'bad'], $defaults);
expect_same('mixed bulk has two writable entries', 2, count($bulk['entries']));
expect_same('mixed bulk detects warning before writes', ['10.0.0.0/24'], $bulk['warnings']);
expect_same('mixed bulk detects all policy rejects before writes', ['0.0.0.0/0', '::'], $bulk['rejected']);
expect_same('mixed bulk detects invalid before writes', ['bad'], $bulk['invalid']);
$enabled_bulk = ip_ban_preflight(['203.0.113.5', '0.0.0.0', '::/0'], $whole_family_enabled);
expect_same('enabled mixed bulk retains every entry', 3, count($enabled_bulk['entries']));
expect_same('enabled mixed bulk requires confirmation for dangerous entries', ['0.0.0.0', '::/0'],
    $enabled_bulk['warnings']);
expect_same('enabled mixed bulk has no rejects', [], $enabled_bulk['rejected']);

expect_same('exact API override accepted', true, broad_subnet_override_requested(['confirm_broad_subnets' => 'yes']));
foreach (['1', 'true', 'YES', 'yes '] as $override) {
    expect_same("inexact API override {$override} rejected", false,
        broad_subnet_override_requested(['confirm_broad_subnets' => $override]));
}
expect_same('missing API override rejected', false, broad_subnet_override_requested([]));

$_SESSION = [];
$confirmation_preflight = ip_ban_preflight(['10.0.0.0/24'], $defaults);
$payload = [
    'ip' => '10.0.0.0/24',
    'reason' => 'test',
    'duration' => '1h',
    'warnings' => $confirmation_preflight['warnings'],
    'guardrails' => $defaults,
];
expect_same('exact confirmation remains current', true,
    broad_add_confirmation_is_current($payload, $confirmation_preflight, $defaults));
$changed_guardrails = $defaults;
$changed_guardrails['ipv4_warning_prefix'] = 20;
expect_same('changed guardrails make confirmation stale', false,
    broad_add_confirmation_is_current($payload, $confirmation_preflight, $changed_guardrails));
$changed_guardrails = $defaults;
$changed_guardrails['allow_whole_family_targets'] = true;
expect_same('changed whole-family policy makes confirmation stale', false,
    broad_add_confirmation_is_current($payload, $confirmation_preflight, $changed_guardrails));
$changed_preflight = ip_ban_preflight(['10.0.0.0/25'], $defaults);
expect_same('altered warnings make confirmation stale', false,
    broad_add_confirmation_is_current($payload, $changed_preflight, $defaults));
$token = broad_add_confirmation_issue($payload);
expect_same('one-use confirmation accepts issued token', $payload, broad_add_confirmation_consume($token));
expect_same('one-use confirmation rejects replay', null, broad_add_confirmation_consume($token));
$token = broad_add_confirmation_issue($payload);
expect_same('confirmation rejects bypass token', null, broad_add_confirmation_consume($token . 'x'));
expect_same('failed confirmation also consumes token', null, broad_add_confirmation_consume($token));
$token = broad_add_confirmation_issue($payload);
$_SESSION['broad_add_confirmation']['expires'] = time() - 1;
expect_same('expired confirmation rejected', null, broad_add_confirmation_consume($token));

$valid = [
    '203.0.113.7'       => '203.0.113.7',
    '10.0.0.0/8'       => '10.0.0.0/8',
    '2001:0db8::1'      => '2001:db8::1',
    '2001:db8::/32'     => '2001:db8::/32',
    '255.255.255.255/1' => '255.255.255.255/1',
    'ffff::/1'          => 'ffff::/1',
];
foreach ($valid as $input => $normalized) {
    expect_same("normalize {$input}", $normalized, normalize_ip_or_cidr($input));
}

expect_same('IPv4 ACL match', true, ip_in_cidr('10.1.2.3', '10.0.0.0/8'));
expect_same('IPv6 ACL match', true, ip_in_cidr('2001:db8::1', '2001:db8::/32'));
foreach (['10.0.0.0/-1', '10.0.0.0/33', '10.0.0.0/nope'] as $cidr) {
    expect_same("reject ACL {$cidr}", false, ip_in_cidr('10.1.2.3', $cidr));
}
expect_same('reject IPv6 ACL /129', false, ip_in_cidr('2001:db8::1', '2001:db8::/129'));

// Client address behind proxies: only the right-hand end of the header counts.
$proxies = ['10.0.0.0/8', '2001:db8:ffff::/48'];
$xff_cases = [
    'no proxies configured ignores header' => ['10.0.0.1', '10.0.0.1', '198.51.100.9', []],
    'untrusted peer ignores header'        => ['198.51.100.9', '198.51.100.9', '203.0.113.1', $proxies],
    'trusted peer without header'          => ['10.0.0.1', '10.0.0.1', '', $proxies],
    'single proxy'                         => ['198.51.100.9', '10.0.0.1', '198.51.100.9', $proxies],
    'client-supplied prefix is ignored'    => ['198.51.100.9', '10.0.0.1', '203.0.113.1, 198.51.100.9', $proxies],
    'forged internal prefix is ignored'    => ['198.51.100.9', '10.0.0.1', '10.0.0.7, 198.51.100.9', $proxies],
    'chain of trusted proxies'             => ['198.51.100.9', '10.0.0.1', '203.0.113.1, 198.51.100.9, 10.0.0.2', $proxies],
    'malformed last entry keeps the peer'  => ['10.0.0.1', '10.0.0.1', '198.51.100.9, nonsense', $proxies],
    'malformed entry behind a proxy'       => ['10.0.0.2', '10.0.0.1', 'nonsense, 10.0.0.2', $proxies],
    'IPv6 client and proxy'                => ['2001:db8::5', '2001:db8:ffff::1', '::1, 2001:db8::5', $proxies],
];
foreach ($xff_cases as $label => [$expected, $remote, $header, $trusted]) {
    expect_same("client ip: {$label}", $expected, resolve_client_ip($remote, $header, $trusted));
}

// CSRF: empty or missing on either side never validates.
expect_same('csrf matching token', true, csrf_token_valid('abc123', 'abc123'));
foreach ([['', ''], [null, null], [null, ''], ['', 'abc'], ['abc', ''], ['abc', null], ['abc', 'abd'], ['abc', ['abc']]] as $i => [$expected, $supplied]) {
    expect_same("csrf rejects case {$i}", false, csrf_token_valid($expected, $supplied));
}

// Lockout times are UTC whatever the PHP timezone.
$tz_before = date_default_timezone_get();
$now = 1767225600; // 2026-01-01 00:00:00 UTC
foreach (['UTC', 'America/Chicago', 'Asia/Tokyo'] as $tz) {
    date_default_timezone_set($tz);
    expect_same("lockout active in {$tz}", true, lockout_active('2026-01-01 00:15:00', $now));
    expect_same("lockout over in {$tz}", false, lockout_active('2025-12-31 23:59:59', $now));
}
date_default_timezone_set($tz_before);
expect_same('no lockout', false, lockout_active(null, $now));

// Durations stay inside what the database can store.
foreach (['30m', '7d', '1mo', '100y', '1200mo', '36525d'] as $ok) {
    expect_same("duration {$ok} accepted", true, parse_duration($ok) !== null);
}
foreach (['101y', '9999y', '1201mo', '99999999999s', '9999999999y', '99999999999999999999d', '-1d'] as $bad) {
    expect_same("duration {$bad} rejected", null, parse_duration($bad));
}
expect_same('duration seconds', 7 * 86400, parse_duration('7d')['seconds']);
expect_same('permanent still accepted', true, parse_duration('p')['permanent']);

// Setup key
$key = str_repeat('k', PBL_SETUP_KEY_MIN);
expect_same('setup key match', true, setup_key_valid($key, $key));
foreach ([[$key, ''], [$key, null], [$key, $key . 'x'], ['', ''], [null, null], ['short', 'short'], [$key, [$key]]] as $i => [$configured, $supplied]) {
    expect_same("setup key rejects case {$i}", false, setup_key_valid($configured, $supplied));
}

// Version strings agree
$root = dirname(__DIR__);
expect_same('version constants agree', PBL_VERSION, PHPBANLIST_VERSION);
expect_same('build script version', true,
    strpos((string)file_get_contents($root . '/build-release.sh'), 'VERSION="' . PBL_VERSION . '"') !== false);
expect_same('README version', true,
    strpos((string)file_get_contents($root . '/README.txt'), 'Version ' . PBL_VERSION . '.') !== false);
expect_same('changelog entry', true,
    strpos((string)file_get_contents($root . '/CHANGELOG.txt'), '[' . PBL_VERSION . '] - ') !== false);

if ($failures) {
    fwrite(STDERR, implode(PHP_EOL, $failures) . PHP_EOL);
    exit(1);
}

echo "validation checks passed\n";
