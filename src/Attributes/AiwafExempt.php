<?php

namespace AIWAF\Attributes;

#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final class AiwafExempt
{
    public string $reason;

    public function __construct(string $reason = '')
    {
        $this->reason = $reason;
    }
}
