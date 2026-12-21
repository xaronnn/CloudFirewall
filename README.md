# CloudFirewall · PHP rate limiting and Cloudflare API v4

[![PHP tests](https://github.com/xaronnn/CloudFirewall/actions/workflows/test.yml/badge.svg)](https://github.com/xaronnn/CloudFirewall/actions/workflows/test.yml)
[![Composer installation](https://github.com/xaronnn/CloudFirewall/actions/workflows/package.yml/badge.svg)](https://github.com/xaronnn/CloudFirewall/actions/workflows/package.yml)
[![Packagist](https://img.shields.io/packagist/v/xaron/cloud-firewall)](https://packagist.org/packages/xaron/cloud-firewall)
[![PHP 8.5 and 8.6](https://img.shields.io/badge/PHP-8.5%20%7C%208.6-777BB4)](https://www.php.net/supported-versions.php)
[![MIT](https://img.shields.io/badge/license-MIT-227855)](LICENSE)

Protect PHP routes with session rate limits and input checks. Manage Cloudflare IP Access rules for IPv4 and IPv6, or install the standalone **WHMCS client area rate limiter**.

| Choose your installation | Runtime | Get started |
| --- | --- | --- |
| PHP library | PHP 8.5 or 8.6 · Composer 2 | [Install with Composer](#install) |
| WHMCS addon | Self-hosted WHMCS 9.1 · PHP 8.2–8.4 | [Download the addon ZIP](https://github.com/xaronnn/CloudFirewall/releases/download/v2.0.1/CloudFirewall-WHMCS-2.0.0.zip) · [Setup](#whmcs-addon) |

[Input checks](#inspect-input) · [Rate limiting](#session-rate-limiting) · [Cloudflare API](#cloudflare-api) · [Proxy setup](#client-ip-behind-cloudflare) · [Migration](#upgrade-from-0x)

## WHMCS addon

Monitor bursts of client area page views by session. In **Monitor** mode, review threshold events in the WHMCS Activity Log. **Enforce** returns HTTP 429 with a retry interval. **Off** pauses checks. The admin dashboard displays the effective policy and optional read-only Cloudflare Under Attack status.

1. Download **CloudFirewall-WHMCS-2.0.0.zip** from [GitHub Releases](https://github.com/xaronnn/CloudFirewall/releases/tag/v2.0.1). Use the named asset. The automatic source archives contain the PHP library.
2. Back up your installation. Deactivate any legacy addon and move its directory outside the web root before copying the new files.
3. Extract the package locally and copy `modules/addons/cloudfirewall/` into the same path in your WHMCS staging installation.
4. Go to **System Settings → Addon Modules**, activate CloudFirewall, grant access to the appropriate admin roles and save the configuration.
5. Open **Addons → CloudFirewall**. Start in Monitor with logging enabled. The defaults allow 30 GET page views per session in 10 seconds, with a 30-second cooldown.

For optional zone status, set `CLOUDFIREWALL_ZONE_ID` and `CLOUDFIREWALL_API_TOKEN` in the PHP runtime with Zone Settings Read permission. The addon needs no Composer installation and never changes remote firewall rules.

> [!NOTE]
> Only GET requests reaching the [ClientAreaPage hook](https://developers.whmcs.com/hooks-reference/client-area-interface/#clientareapage) with an active session before output count. This does not protect API endpoints or prevent work already done by WHMCS. The addon targets [WHMCS 9.1](https://docs.whmcs.com/9-1/installation-guide/system-requirements/). Tests used simulated WHMCS interfaces. Follow the included `INSTALL.md` and check login, checkout and rollback on staging.

## PHP library

| Task | Method | Effect |
| --- | --- | --- |
| Review a parsed payload | `inspectInput()` | Returns signal names without blocking |
| Enforce a plain-text input policy | `sqlInjectionBlock()`, `xssInjectionBlock()` | HTTP 403 on a match |
| Slow repeated requests | `antiFlood()` | HTTP 429 and a retry interval |
| Bind a session to its first IP | `cookieStealBlock()` | Ends the session on an address change |
| Manage IP Access rules | `listAccessRules()`, `createAccessRule()`, `deleteAccessRule()` | Reads or changes one zone |
| Manage incident settings | `securityLevel()`, `underAttack()` | Reads or changes the zone security level |

## Install

The following sections cover the PHP library only.

Requires PHP 8.5 or 8.6, Composer 2 and the curl, filter and session extensions. No third-party PHP runtime packages.

```sh
composer require "xaron/cloud-firewall:^2.0"
```

For a source checkout, run `composer install` and then `php examples.php`. The example runs offline and makes no changes to your Cloudflare account.

## Inspect input

Start with a local check on a form that expects plain text. The inspector walks nested array values and returns unique signal names. Pass decoded JSON explicitly if your application accepts JSON bodies.

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use CF\CloudFirewall;

$firewall = new CloudFirewall();
$signals = $firewall->inspectInput(['comment' => '<b>Hello</b>']);
// ['XSS'] because this field contains HTML
```

A match is a policy signal. Legitimate HTML, technical articles and SQL examples can trigger it. Scope enforcement to appropriate routes. Use [parameterized queries](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) and [context-specific output encoding](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) regardless of the results.

### Enforce a policy

Call guards before sending output. Both input guards inspect string values in GET, POST and cookies. By default, a denial ends the request with a short plain-text response. Local checks do not call Cloudflare.

```php
$firewall->sqlInjectionBlock();
$firewall->xssInjectionBlock();
```

For middleware, enable exceptions and return your framework's response. Preserve the retry interval on a 429.

```php
$firewall->throwOnBlock();
try {
    $firewall->xssInjectionBlock();
    $firewall->antiFlood(10, 2, 5);
} catch (CF\RequestBlocked $blocked) {
    http_response_code($blocked->getCode());
    if ($blocked->retryAfter > 0) {
        header('Retry-After: ' . $blocked->retryAfter);
    }
    exit;
}
```

## Session rate limiting

```php
$firewall->antiFlood(requestPerSecond: 10, badRequestChance: 2, badRequestReset: 5);
```

The first ten requests in a clock second pass. Each additional request adds a strike. The second strike triggers a five-second cooldown. Quiet periods reset strikes. Requests during cooldown do not extend the timer.

The counter belongs to a writable PHP session. New sessions have separate budgets. Use edge rate limiting for distributed traffic. Only call the limiter once per request.

`cookieStealBlock()` records the initial client address and destroys the session if it changes. Use it only where clients have stable addresses. Mobile networks and VPNs can change legitimate users' IPs. Both session guards reuse an active session or open one on demand.

## Cloudflare API

Create a [scoped API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) for the intended zone. Grant permissions only for the operations you use. Check the endpoint permissions for [IP Access rules](https://developers.cloudflare.com/api/resources/firewall/subresources/access_rules/methods/create/) and [zone settings](https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/edit/). Store the token and zone ID in your application's secret provider or environment.

```php
$api = CF\CloudFirewall::withToken(
    (string) getenv('CF_API_TOKEN'),
    (string) getenv('CF_ZONE_ID')
);

$page = json_decode($api->listAccessRules(1), true, flags: JSON_THROW_ON_ERROR);
foreach ($page['result'] as $rule) {
    echo $rule['id'], ' ', $rule['mode'], PHP_EOL;
}
```

Access rule calls use the configured zone. Existing Global API Key integrations can still use `new CF\CloudFirewall($email, $key, $zoneId)`. Never pass credentials from request parameters.

### Add and remove a rule

Run write operations from a trusted administrative process. Supply a validated address you control. Save the returned rule ID for removal.

```php
$result = $api->createAccessRule($ip, 'managed_challenge');
if ($result === false) {
    throw new InvalidArgumentException('Check the address and action.');
}
$ruleId = json_decode($result, true, flags: JSON_THROW_ON_ERROR)['result']['id'];

// Later, when the rule is no longer needed
// $api->deleteAccessRule($ruleId);
```

Supported modes are `block`, `managed_challenge`, `challenge`, `js_challenge` and `whitelist`. Allow rules can bypass other controls. Cloudflare [recommends WAF custom rules](https://developers.cloudflare.com/waf/tools/ip-access-rules/) for new IP filtering policies. These methods manage the separate IP Access rules API.

### Under Attack mode

```php
$current = $api->securityLevel();
// $api->underAttack(true);   // Enable during an incident
// $api->underAttack(false);  // Return to normal protection
```

Cloudflare's [Security Level](https://developers.cloudflare.com/waf/tools/security-level/) now controls Under Attack mode. The older `changeSecurityLevel($value, $zone)` method passes legacy values through for compatibility. Do not rely on distinct low, medium and high protection tiers.

### Failures and diagnostics

- Successful API reads and writes return JSON strings. Invalid access rule inputs or unsupported security levels return `false`.
- Invalid IDs raise `InvalidArgumentException`. Transport errors and unsuccessful Cloudflare responses raise `RuntimeException`. Check rule state before repeating a timed-out write.
- `debug(true)` logs denial reasons to the PHP error log. `benchmark()` returns elapsed seconds since construction.

## Client IP behind Cloudflare

The default client address is `REMOTE_ADDR`. To use [CF-Connecting-IP](https://developers.cloudflare.com/fundamentals/reference/http-headers/), supply the current [Cloudflare proxy ranges](https://www.cloudflare.com/ips/) from a reviewed local file with one CIDR per line.

```php
$ranges = file('/etc/cloudfirewall/proxies.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
if (!$ranges) {
    throw new RuntimeException('Missing trusted proxy ranges.');
}
$firewall->trustCloudflare($ranges);
$address = $firewall->clientIp();
```

Only headers received from configured peers are used. A missing or invalid visitor address from a trusted peer raises an exception. If your web server already restores the visitor IP, keep the default. Review multi-proxy deployments separately.

> [!WARNING]
> Passing `ban: true` to an enforcement method requests a persistent Cloudflare IP block. Verify client IP handling first. Shared addresses can affect multiple visitors. A failed remote ban does not cancel the local denial. The session cooldown does not expire a Cloudflare rule.

## Upgrade from 0.x

1. Upgrade the PHP runtime and install through Composer. Replace direct source includes with the Composer autoloader.
2. Keep the `CF\CloudFirewall` namespace. Supply a zone ID for IP rules. The library no longer sends user-wide writes.
3. Start sessions explicitly if your own code relied on the old constructor. Global error handlers and branding headers are no longer installed.
4. Review the new local-only defaults. For the old substring checks, call `$firewall->legacySignatures()` before inspection. These additional checks can flag ordinary apostrophes and words.
5. Handle API exceptions and HTTP 429. Check proxy settings before enabling session binding.

## Development

```sh
composer install
composer validate --strict
composer test
bash tests/http.sh
```

The HTTP suite starts a temporary PHP server on loopback. Cloudflare transport tests use simulated responses. CI also installs the exported package into a clean consumer application.

[Changelog](CHANGELOG.md) · [MIT license](LICENSE) · [Report an issue](https://github.com/xaronnn/CloudFirewall/issues)

Independent project. Cloudflare is a trademark of Cloudflare, Inc.
