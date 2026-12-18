<?php

namespace AIWAF\Attributes;

#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final class AiwafRequire
{
    /** @var array<int, string> */
    public array $middlewares;

    /**
     * @param array<int, string> $middlewares
     */
    public function __construct(array $middlewares)
    {
        $this->middlewares = array_values(array_map('strval', $middlewares));
    }
}
