<?php

declare(strict_types=1);

namespace CF;

/** One-second request windows with a separate, bounded strike lifetime. */
final class RateLimit
{
    public static function consume(array &$state, int $now, int $limit, int $strikes, int $reset): int
    {
        if (min($limit, $strikes, $reset) < 1) {
            throw new \InvalidArgumentException('Rate limit values must be positive.');
        }
        if (($state['until'] ?? 0) > $now) {
            return $state['until'] - $now;
        }
        if (($state['second'] ?? null) !== $now) {
            $state['second'] = $now;
            $state['count'] = 0;
        }
        if (($state['expires'] ?? 0) <= $now) {
            $state['strikes'] = 0;
        }
        if (++$state['count'] <= $limit) {
            return 0;
        }
        $state['expires'] = $now + $reset;
        if (++$state['strikes'] < $strikes) {
            return 0;
        }
        $state['until'] = $now + $reset;
        return $reset;
    }
}
