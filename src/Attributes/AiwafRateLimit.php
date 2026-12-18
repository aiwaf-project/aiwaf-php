<?php

namespace AIWAF\Attributes;

#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final class AiwafRateLimit
{
    public ?int $maxRequests;
    public ?int $windowSeconds;
    public ?int $floodThreshold;

    public function __construct(?int $maxRequests = null, ?int $windowSeconds = null, ?int $floodThreshold = null)
    {
        $this->maxRequests = $maxRequests;
        $this->windowSeconds = $windowSeconds;
        $this->floodThreshold = $floodThreshold;
    }
}
