<?php

declare(strict_types=1);

namespace CF;

final class RequestBlocked extends \RuntimeException
{
    public function __construct(string $reason, int $status = 403, public readonly int $retryAfter = 0)
    {
        parent::__construct($reason, $status);
    }
}
