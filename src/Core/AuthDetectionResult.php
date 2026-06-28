<?php

namespace AIWAF\Core;

class AuthDetectionResult
{
    public bool $isAuth;
    public ?string $action;
    public float $confidence;
    public array $signals;

    public function __construct(
        bool $isAuth,
        ?string $action,
        float $confidence,
        array $signals
    ) {
        $this->isAuth = $isAuth;
        $this->action = $action;
        $this->confidence = $confidence;
        $this->signals = $signals;
    }
}
