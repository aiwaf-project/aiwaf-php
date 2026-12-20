<?php

declare(strict_types=1);

namespace AIWAF\Frameworks\Psr15;

/**
 * Internal control-flow exception thrown when the PSR-15 adapter intercepts
 * a block/throttle/unavailable response so it can return a PSR-7 response
 * instead of terminating the PHP process with exit().
 */
final class BlockedRequestException extends \RuntimeException
{
    /** @var array<string, mixed> */
    public array $payload;
    public int $statusCode;

    /**
     * @param array<string, mixed> $payload
     */
    public function __construct(array $payload, int $statusCode)
    {
        parent::__construct((string) ($payload['message'] ?? $payload['error'] ?? 'blocked'), $statusCode);
        $this->payload = $payload;
        $this->statusCode = $statusCode;
    }
}
