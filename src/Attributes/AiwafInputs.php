<?php

declare(strict_types=1);

namespace AIWAF\Attributes;

/** Declares request fields read by a route action for manifest generation. */
#[\Attribute(\Attribute::TARGET_METHOD | \Attribute::TARGET_FUNCTION)]
final class AiwafInputs
{
    /** @param array<string, string> $fields */
    public function __construct(public array $fields, public bool $complete = true)
    {
    }
}
