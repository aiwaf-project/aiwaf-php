<?php

namespace AIWAF\Core;

class MethodDecision
{
    public const ACTION_ALLOW = 'allow';
    public const ACTION_BLOCK = 'block';

    public string $action;
    public ?string $reason;
    public int $statusCode;
    public ?string $message;

    public function __construct(string $action, ?string $reason = null, int $statusCode = 405, ?string $message = null)
    {
        $this->action = $action;
        $this->reason = $reason;
        $this->statusCode = $statusCode;
        $this->message = $message;
    }
}
