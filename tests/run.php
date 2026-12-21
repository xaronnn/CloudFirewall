<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use CF\CloudFirewall;
use CF\RateLimit;
use CF\RequestBlocked;

error_reporting(E_ALL);
set_error_handler(static function ($level, $message, $file, $line): never {
    throw new ErrorException($message, 0, $level, $file, $line);
});

$count = 0;
function check(bool $ok, string $name): void
{
    global $count;
    if (!$ok) {
        throw new RuntimeException($name);
    }
    ++$count;
}

function raises(string $type, callable $call): Throwable
{
    try {
        $call();
    } catch (Throwable $error) {
        check($error instanceof $type, "$type expected, got " . get_class($error));
        return $error;
    }
    throw new RuntimeException("Expected $type");
}

final class Fixture extends CloudFirewall
{
    public array $requests = [];
    public array $response = [200, '{"success":true,"result":{}}'];

    protected function send(string $url, array $options): array
    {
        $this->requests[] = [$url, $options];
        return $this->response;
    }
}

$zone = str_repeat('a', 32);
$rule = str_repeat('b', 32);
$base = "https://api.cloudflare.com/client/v4/zones/$zone";
$api = Fixture::withToken('test-token', $zone);
check(session_status() === PHP_SESSION_NONE, 'No implicit session');
check($api->benchmark() >= 0, 'Timer');
check(!str_contains(print_r($api, true), 'test-token'), 'Redacted debug output');
raises(LogicException::class, fn() => serialize($api));
raises(InvalidArgumentException::class, fn() => Fixture::withToken("bad\nkey", $zone));
raises(InvalidArgumentException::class, fn() => $api->deleteAccessRule('../'));
raises(InvalidArgumentException::class, fn() => $api->listAccessRules(0));
check(!$api->createAccessRule('invalid', 'block'), 'IP validation');
check(!$api->createAccessRule('192.0.2.1', 'invalid'), 'Mode validation');
check(!$api->changeSecurityLevel('invalid'), 'Level validation');
check(!$api->requests, 'No invalid network calls');

foreach (['192.0.2.1' => 'ip', '2001:db8::1' => 'ip6'] as $addr => $target) {
    foreach (['block', 'managed_challenge', 'challenge', 'js_challenge', 'whitelist'] as $mode) {
        $api->createAccessRule($addr, $mode);
        [$url, $options] = array_pop($api->requests);
        $body = json_decode($options[CURLOPT_POSTFIELDS], true);
        check($url === "$base/firewall/access_rules/rules", 'Scoped endpoint');
        check($options[CURLOPT_CUSTOMREQUEST] === 'POST', 'Create');
        check($options[CURLOPT_HTTPHEADER][0] === 'Authorization: Bearer test-token', 'Token');
        check($body['configuration'] === ['target' => $target, 'value' => $addr], 'Address family');
        check($body['mode'] === $mode, 'Action');
        check(!$options[CURLOPT_FOLLOWLOCATION] && $options[CURLOPT_SSL_VERIFYPEER]
            && $options[CURLOPT_SSL_VERIFYHOST] === 2 && $options[CURLOPT_TIMEOUT] > 0, 'TLS and timeout');
    }
}
$legacy = new Fixture('user@example.org', 'test-key');
$legacy->changeSecurityLevel('medium', $zone);
[$url, $options] = array_pop($legacy->requests);
check($options[CURLOPT_HTTPHEADER][1] === 'X-Auth-Key: test-key', 'Global key');
check($url === "$base/settings/security_level", 'Zone override');
foreach ([1 => 'under_attack', 0 => 'essentially_off'] as $enabled => $level) {
    $api->underAttack((bool) $enabled);
    [, $options] = array_pop($api->requests);
    check($options[CURLOPT_CUSTOMREQUEST] === 'PATCH', 'Settings method');
    check(json_decode($options[CURLOPT_POSTFIELDS], true)['value'] === $level, 'Setting');
}
$api->securityLevel();
$api->listAccessRules(2);
$api->deleteAccessRule($rule);
check($api->requests[0][0] === "$base/settings/security_level", 'Read setting');
check($api->requests[1][0] === "$base/firewall/access_rules/rules?page=2", 'Pagination');
check($api->requests[2][0] === "$base/firewall/access_rules/rules/$rule", 'Rule path');
check($api->requests[2][1][CURLOPT_CUSTOMREQUEST] === 'DELETE', 'Delete');
foreach ([[403, '{"success":false}'], [429, ''], [200, 'bad'], [200, '{"success":false}']] as $response) {
    $api->response = $response;
    raises(RuntimeException::class, fn() => $api->securityLevel());
}

$fw = (new CloudFirewall())->throwOnBlock();
$_SERVER['REMOTE_ADDR'] = '192.0.2.130';
$_SERVER['HTTP_CF_CONNECTING_IP'] = '2001:db8::2';
check($fw->clientIp() === '192.0.2.130', 'Untrusted proxy');
$fw->trustCloudflare(['192.0.2.128/25']);
check($fw->clientIp() === '2001:db8::2', 'Trusted peer');
$_SERVER['REMOTE_ADDR'] = '192.0.2.127';
check($fw->clientIp() === '192.0.2.127', 'CIDR boundary');
$fw->trustCloudflare(['2001:db8::/48']);
$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
check($fw->clientIp() === '2001:db8::2', 'IPv6 proxy');
unset($_SERVER['HTTP_CF_CONNECTING_IP']);
raises(UnexpectedValueException::class, fn() => $fw->clientIp());
raises(InvalidArgumentException::class, fn() => $fw->trustCloudflare(['0.0.0.0/0']));
check($fw->inspectInput(["O'Connor", 'community union', 'union selection', 'onion', '<3']) === [], 'Ordinary text');
check($fw->inspectInput([['<b>formatted</b>'], ['SELECT * FROM']]) === ['XSS', 'SQL'], 'Nested input');
foreach (['_GET', '_POST', '_COOKIE'] as $source) {
    $GLOBALS[$source] = ['nested' => ['<b>markup</b>', 'SELECT * FROM']];
    raises(RequestBlocked::class, fn() => $fw->xssInjectionBlock());
    raises(RequestBlocked::class, fn() => $fw->sqlInjectionBlock());
    $GLOBALS[$source] = [];
}
check($fw->legacySignatures()->inspectInput(['onion']) === ['SQL'], 'Legacy signatures');
$fw->legacySignatures(false);
$api->requests = [];
$api->throwOnBlock();
$_POST = ['message' => '<b>message</b>'];
raises(RequestBlocked::class, fn() => $api->xssInjectionBlock());
check($api->requests === [], 'No implicit ban');
$_SERVER['REMOTE_ADDR'] = '1.1.1.1';
$api->response = [200, '{"success":true}'];
raises(RequestBlocked::class, fn() => $api->xssInjectionBlock(ban: true));
check(count($api->requests) === 1, 'Explicit remote block via test transport');
$_POST = [];
$state = [];
foreach ([10 => 0, 11 => 0] as $time => $expected) {
    check(RateLimit::consume($state, $time, 2, 2, 5) === $expected, 'Window');
}
check(RateLimit::consume($state, 11, 2, 2, 5) === 0, 'Budget');
check(RateLimit::consume($state, 11, 2, 2, 5) === 0, 'Grace');
check(RateLimit::consume($state, 11, 2, 2, 5) === 5, 'Cooldown');
check(RateLimit::consume($state, 13, 2, 2, 5) === 3, 'Cooldown unchanged');
check(RateLimit::consume($state, 16, 2, 2, 5) === 0, 'Recovery');
session_save_path(sys_get_temp_dir());
$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
$fw->cookieStealBlock();
for ($i = 0; $i < 4; ++$i) {
    try {
        $fw->antiFlood(1, 1);
    } catch (RequestBlocked $event) {
        break;
    }
}
check(isset($event) && $event->getCode() === 429, 'Rate response');
$_SERVER['REMOTE_ADDR'] = '192.0.2.2';
$next = (new CloudFirewall())->throwOnBlock();
check(raises(RequestBlocked::class, fn() => $next->cookieStealBlock())->getCode() === 403, 'IP binding');
check(session_status() === PHP_SESSION_NONE, 'Invalid session destroyed');
echo PHP_VERSION . " / $count checks passed\n";
