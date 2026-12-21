<?php

declare(strict_types=1);

namespace CF;

final class ClientIp
{
    private array $ranges = [];

    public function __construct(array $trustedProxies = [])
    {
        foreach ($trustedProxies as $range) {
            [$ip, $bits] = array_pad(explode('/', $range, 2), 2, null);
            $packed = inet_pton($ip);
            $max = $packed === false ? 0 : strlen($packed) * 8;
            $bits ??= (string) $max;
            if (!$max || !preg_match('/^[1-9][0-9]{0,2}$/D', $bits) || (int) $bits > $max) {
                throw new \InvalidArgumentException('Expected a trusted IPv4 or IPv6 address or CIDR.');
            }
            $this->ranges[] = [$packed, (int) $bits];
        }
    }

    public function resolve(array $server): string
    {
        $peer = self::address($server['REMOTE_ADDR'] ?? '');
        $packed = inet_pton($peer);
        foreach ($this->ranges as [$network, $bits]) {
            $bytes = intdiv($bits, 8);
            $rest = $bits % 8;
            if (strlen($packed) !== strlen($network)
                || substr($packed, 0, $bytes) !== substr($network, 0, $bytes)) {
                continue;
            }
            if ($rest && ((ord($packed[$bytes]) ^ ord($network[$bytes])) >> (8 - $rest)) !== 0) {
                continue;
            }
            return self::address($server['HTTP_CF_CONNECTING_IP'] ?? '');
        }
        return $peer;
    }

    private static function address(string $ip): string
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new \UnexpectedValueException('Missing or invalid client address.');
        }
        return inet_ntop(inet_pton($ip));
    }
}
