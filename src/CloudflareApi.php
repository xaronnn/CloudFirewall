<?php

declare(strict_types=1);

namespace CF;

use InvalidArgumentException;
use RuntimeException;
use SensitiveParameter;

class CloudflareApi
{
    private const BASE = 'https://api.cloudflare.com/client/v4/zones/';
    private const RULES = '/firewall/access_rules/rules';

    public function __construct(
        private readonly string $email = '',
        #[SensitiveParameter] private readonly string $key = '',
        private readonly ?string $zone = null,
    ) {
        if (($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL))
            || ($key !== '' && !preg_match('/^[!-~]+$/D', $key))) {
            throw new InvalidArgumentException('Invalid Cloudflare credentials.');
        }
    }

    public static function withToken(#[SensitiveParameter] string $token, string $zone): static
    {
        if ($token === '') {
            throw new InvalidArgumentException('Missing API token.');
        }
        return new static('', $token, self::id($zone));
    }

    public function __debugInfo(): array
    {
        return ['zone' => $this->zone, 'authenticated' => $this->key !== ''];
    }

    public function __serialize(): array
    {
        throw new \LogicException('Do not serialize Cloudflare credentials.');
    }

    private static function id(string $id): string
    {
        if (!preg_match('/^[a-f0-9]{32}$/iD', $id)) {
            throw new InvalidArgumentException('Expected a 32-character hexadecimal Cloudflare ID.');
        }
        return $id;
    }

    private function endpoint(string $path, ?string $zone = null): string
    {
        return self::BASE . self::id($zone ?? $this->zone ?? '') . $path;
    }

    public function changeSecurityLevel(string $value = 'low', ?string $zone = null)
    {
        if (!in_array($value, ['off', 'essentially_off', 'low', 'medium', 'high', 'under_attack'], true)) {
            return false;
        }
        return $this->connect($this->endpoint('/settings/security_level', $zone), 'PATCH', ['value' => $value]);
    }

    public function securityLevel(): string
    {
        return $this->connect($this->endpoint('/settings/security_level'), 'GET', []);
    }

    public function underAttack(bool $enabled, ?string $zone = null): string
    {
        return $this->changeSecurityLevel($enabled ? 'under_attack' : 'essentially_off', $zone);
    }

    public function createAccessRule(string $value, string $action)
    {
        if (!filter_var($value, FILTER_VALIDATE_IP)
            || !in_array($action, ['block', 'challenge', 'whitelist', 'js_challenge', 'managed_challenge'], true)) {
            return false;
        }
        return $this->connect($this->endpoint(self::RULES), 'POST', [
            'mode' => $action,
            'configuration' => ['target' => str_contains($value, ':') ? 'ip6' : 'ip', 'value' => $value],
            'notes' => 'Created by CloudFirewall',
        ]);
    }

    public function listAccessRules(int $page = 1): string
    {
        if ($page < 1) {
            throw new InvalidArgumentException('Page numbers start at 1.');
        }
        return $this->connect($this->endpoint(self::RULES . '?page=' . $page), 'GET', []);
    }

    public function deleteAccessRule(string $ruleId): string
    {
        return $this->connect($this->endpoint(self::RULES . '/' . self::id($ruleId)), 'DELETE', []);
    }

    protected function connect(string $url, string $request, array $fields)
    {
        if ($this->key === '') {
            throw new \LogicException('Cloudflare API credentials are required.');
        }
        if (!str_starts_with($url, self::BASE)) {
            throw new InvalidArgumentException('Unexpected API endpoint.');
        }
        $headers = $this->email === ''
            ? ['Authorization: Bearer ' . $this->key]
            : ['X-Auth-Email: ' . $this->email, 'X-Auth-Key: ' . $this->key];
        $headers[] = 'Content-Type: application/json';
        $options = [
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_CUSTOMREQUEST => $request,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 8,
        ];
        if ($fields !== []) {
            $options[CURLOPT_POSTFIELDS] = json_encode($fields, JSON_THROW_ON_ERROR);
        }
        [$status, $raw] = $this->send($url, $options);
        if ($status === 204 && $request === 'DELETE') {
            return '{"success":true,"result":null}';
        }
        $body = json_decode($raw, true);
        if ($status < 200 || $status >= 300 || ($body['success'] ?? null) !== true) {
            $code = (int) ($body['errors'][0]['code'] ?? 0);
            throw new RuntimeException("Cloudflare API failed (HTTP $status, code $code).", $status);
        }
        return $raw;
    }

    protected function send(string $url, #[SensitiveParameter] array $options): array
    {
        $handle = curl_init($url);
        if (!$handle || !curl_setopt_array($handle, $options)) {
            throw new RuntimeException('Unable to initialize Cloudflare transport.');
        }
        $raw = curl_exec($handle);
        if ($raw === false) {
            throw new RuntimeException('Cloudflare transport failed, cURL code ' . curl_errno($handle));
        }
        return [curl_getinfo($handle, CURLINFO_RESPONSE_CODE), $raw];
    }
}
