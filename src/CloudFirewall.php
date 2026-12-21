<?php

declare(strict_types=1);

namespace CF;

class CloudFirewall extends CloudflareApi
{
    private int|float $started;
    private bool $legacy = false;
    private bool $debug = false;
    private bool $exceptions = false;
    private ClientIp $addresses;

    public function __construct(
        string $email = '',
        #[\SensitiveParameter] string $key = '',
        ?string $zone = null,
    ) {
        parent::__construct($email, $key, $zone);
        $this->started = hrtime(true);
        $this->addresses = new ClientIp();
    }

    public function legacySignatures(bool $enabled = true): static
    {
        $this->legacy = $enabled;
        return $this;
    }

    public function trustCloudflare(array $ranges): static
    {
        $this->addresses = new ClientIp($ranges);
        return $this;
    }

    public function throwOnBlock(bool $enabled = true): static
    {
        $this->exceptions = $enabled;
        return $this;
    }

    public function clientIp(): string
    {
        return $this->getIP();
    }

    protected function getIP()
    {
        return $this->addresses->resolve($_SERVER);
    }

    public function debug(bool $debug = false)
    {
        $this->debug = $debug;
    }

    public function benchmark()
    {
        return (hrtime(true) - $this->started) / 1e9;
    }

    public function sqlInjectionBlock(bool $ban = false)
    {
        $this->inspect('SQL', $ban);
    }

    public function xssInjectionBlock(bool $ban = false)
    {
        $this->inspect('XSS', $ban);
    }

    /** Inspect parsed JSON or form data without emitting a response. */
    public function inspectInput(array $input): array
    {
        $signals = [];
        foreach ($this->values($input) as $value) {
            foreach (['SQL', 'XSS'] as $type) {
                if (!isset($signals[$type]) && $this->matches($type, $value)) {
                    $signals[$type] = true;
                }
            }
        }
        return array_keys($signals);
    }

    private function values(array $input): \Generator
    {
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveArrayIterator($input, \RecursiveArrayIterator::CHILD_ARRAYS_ONLY)
        );
        $iterator->setMaxDepth(64);
        foreach ($iterator as $value) {
            if (is_array($value)) {
                throw new \LengthException('Request exceeds the nesting limit.');
            }
            if (is_string($value)) {
                yield $value;
            }
        }
    }

    private function matches(string $type, string $value): bool
    {
        if ($this->legacy && LegacySignatures::matches($type, $value)) {
            return true;
        }
        if ($type === 'XSS') {
            $value = str_replace('<3', ':heart:', $value);
            return $value !== strip_tags($value)
                || preg_match('~(?:javascript\s*:|document\.cookie\b|on(?:error|load|click|mouseover)\s*=|<\s*(?:script|svg|iframe|img)\b)~i', $value) !== 0;
        }
        $pattern = '~\b(?:union\s+(?:all\s+)?select\b|select\s+(?:\*\s+)?from\b'
            . '|(?:drop|truncate)\s+table\b|insert\s+into\b|update\s+\w+\s+set\b'
            . '|unhex\s*\(\s*hex\s*\()~i';
        return preg_match($pattern, $value) !== 0;
    }

    private function inspect(string $type, bool $ban): void
    {
        foreach ($this->values([$_GET, $_POST, $_COOKIE]) as $value) {
            if ($this->matches($type, $value)) {
                $this->reject(new RequestBlocked($type . ' input policy'), $ban);
            }
        }
    }

    private function session(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE && (headers_sent() || !session_start())) {
            throw new \RuntimeException('Start a writable session before sending output.');
        }
    }

    public function cookieStealBlock(bool $ban = false)
    {
        $this->session();
        $ip = $this->clientIp();
        $key = 'CloudFirewall-Client-IP';
        $_SESSION[$key] ??= $ip;
        if ($_SESSION[$key] !== $ip) {
            $_SESSION = [];
            session_destroy();
            $this->reject(new RequestBlocked('Session IP changed'), $ban);
        }
    }

    public function antiFlood(
        int $requestPerSecond = 2,
        int $badRequestChance = 3,
        int $badRequestReset = 5,
        bool $ban = false,
    ) {
        $this->session();
        $_SESSION['CloudFirewall-rate'] ??= [];
        $state = &$_SESSION['CloudFirewall-rate'];
        $now = time();
        $wasBlocked = ($state['until'] ?? 0) > $now;
        $retry = RateLimit::consume($state, $now, $requestPerSecond, $badRequestChance, $badRequestReset);
        if ($retry > 0) {
            $this->reject(new RequestBlocked('Session rate limit', 429, $retry), $ban && !$wasBlocked);
        }
    }

    private function reject(RequestBlocked $event, bool $ban): never
    {
        if ($this->debug) {
            error_log('CloudFirewall: ' . $event->getMessage());
        }
        if ($ban) {
            try {
                $ip = $this->clientIp();
                // Never submit the edge address as the visitor when a proxy header was ignored.
                if (isset($_SERVER['HTTP_CF_CONNECTING_IP']) && $ip === $_SERVER['REMOTE_ADDR']) {
                    throw new \LogicException('Proxy trust required.');
                }
                if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)) {
                    throw new \LogicException('Public address required.');
                }
                $this->createAccessRule($ip, 'block');
            } catch (\Exception) {
                error_log('CloudFirewall: remote block failed or skipped. Local denial retained.');
            }
        }
        if ($this->exceptions) {
            throw $event;
        }
        if (!headers_sent()) {
            http_response_code($event->getCode());
            header('Cache-Control: no-store');
            header('Content-Type: text/plain; charset=utf-8');
            if ($event->retryAfter) {
                header('Retry-After: ' . $event->retryAfter);
            }
        }
        exit($event->retryAfter ? 'Too many requests' : 'Forbidden');
    }
}
