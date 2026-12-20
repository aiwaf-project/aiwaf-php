<?php

declare(strict_types=1);

namespace AIWAF\Frameworks\Symfony\Scheduler;

/**
 * Message dispatched by Symfony Scheduler (or Messenger) to run AIWAF model
 * and keyword retraining.
 */
final class TrainMessage
{
    public ?string $logPath;

    public function __construct(?string $logPath = null)
    {
        $this->logPath = $logPath;
    }
}
